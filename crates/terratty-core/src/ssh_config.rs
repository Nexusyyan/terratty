use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use ssh2_config::{ParseRule, RemoteForwardDestination, RemoteForwardListen, SshConfig};

use crate::error::{CoreError, CoreResult};
use crate::model::{AuthMethod, ForwardKind, ForwardRule, HostProfile, TagColor};

/// Port forward rule discovered while importing an OpenSSH config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedForward {
    pub kind: ForwardKind,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
}

impl ImportedForward {
    /// Materialize this imported forward into a persisted `ForwardRule` for `host_id`.
    pub fn into_rule(self, host_id: uuid::Uuid) -> ForwardRule {
        let label = match self.kind {
            ForwardKind::Local => format!(
                "L {}:{} -> {}:{}",
                self.bind_host,
                self.bind_port,
                self.target_host.as_deref().unwrap_or("127.0.0.1"),
                self.target_port.unwrap_or(0)
            ),
            ForwardKind::Remote => format!(
                "R {}:{} -> {}:{}",
                self.bind_host,
                self.bind_port,
                self.target_host.as_deref().unwrap_or("127.0.0.1"),
                self.target_port.unwrap_or(0)
            ),
            ForwardKind::DynamicSocks5 => {
                format!("D {}:{}", self.bind_host, self.bind_port)
            }
        };
        match self.kind {
            ForwardKind::Local => ForwardRule::new_local(
                host_id,
                label,
                self.bind_host,
                self.bind_port,
                self.target_host.unwrap_or_else(|| "127.0.0.1".to_string()),
                self.target_port.unwrap_or(0),
            ),
            ForwardKind::Remote => ForwardRule::new_remote(
                host_id,
                label,
                self.bind_host,
                self.bind_port,
                self.target_host.unwrap_or_else(|| "127.0.0.1".to_string()),
                self.target_port.unwrap_or(0),
            ),
            ForwardKind::DynamicSocks5 => {
                ForwardRule::new_socks5(host_id, label, self.bind_host, self.bind_port)
            }
        }
    }
}

/// Preview entry extracted from `~/.ssh/config` without mutating the source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedSshHost {
    pub alias: String,
    pub profile: HostProfile,
    pub forwards: Vec<ImportedForward>,
}

/// Resolve the default OpenSSH user configuration path (`~/.ssh/config`).
pub fn default_ssh_config_path() -> Option<PathBuf> {
    user_home_dir().map(|home| home.join(".ssh").join("config"))
}

/// Parse `~/.ssh/config` from the current user's home directory.
pub fn parse_default_ssh_config() -> CoreResult<Vec<ImportedSshHost>> {
    let path = default_ssh_config_path()
        .ok_or_else(|| CoreError::SshConfig("could not determine user home directory".into()))?;
    parse_ssh_config_file(&path, user_home_dir().as_deref())
}

/// Parse an OpenSSH configuration file at `path` (read-only).
pub fn parse_ssh_config_file(
    path: &Path,
    home_dir: Option<&Path>,
) -> CoreResult<Vec<ImportedSshHost>> {
    let mut file = File::open(path)?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    parse_ssh_config_str(&raw, home_dir)
}

/// Parse OpenSSH configuration text into import preview entries.
///
/// Bare `*` and wildcard/negated `Host` blocks are skipped as standalone profiles,
/// while their directives still cascade into concrete aliases via `ssh2_config::SshConfig::query`.
pub fn parse_ssh_config_str(
    content: &str,
    home_dir: Option<&Path>,
) -> CoreResult<Vec<ImportedSshHost>> {
    let sanitized = strip_match_blocks(content);

    let mut builder = SshConfig::default();
    if let Some(home) = home_dir {
        builder = builder.home_dir(home);
    }

    let mut reader = BufReader::new(sanitized.as_bytes());
    let config = builder
        .parse(
            &mut reader,
            ParseRule::ALLOW_UNKNOWN_FIELDS | ParseRule::ALLOW_UNSUPPORTED_FIELDS,
        )
        .map_err(|err| CoreError::SshConfig(err.to_string()))?;

    let extra_forwards_by_alias = collect_multi_forwards_from_raw(&sanitized);

    let mut seen_aliases = HashSet::new();
    let mut concrete_aliases = Vec::new();
    for host in config.get_hosts() {
        for clause in &host.pattern {
            if clause.negated || is_wildcard_pattern(&clause.pattern) {
                continue;
            }
            if seen_aliases.insert(clause.pattern.clone()) {
                concrete_aliases.push(clause.pattern.clone());
            }
        }
    }

    let default_user = current_username_fallback();
    let mut imported = Vec::with_capacity(concrete_aliases.len());

    for alias in concrete_aliases {
        let params = config.query(&alias);
        let hostname = params.host_name.clone().unwrap_or_else(|| alias.clone());
        let username = params.user.clone().unwrap_or_else(|| default_user.clone());
        let port = params.port.unwrap_or(22);

        let mut profile = HostProfile::new(&alias, hostname, username);
        profile.port = port;
        profile.tag_color = infer_tag_color(&alias);
        profile.forward_agent = params.forward_agent.unwrap_or(false);
        profile.keepalive_secs = params
            .server_alive_interval
            .and_then(|d| u32::try_from(d.as_secs()).ok())
            .filter(|&secs| secs > 0);

        if let Some(jumps) = params.proxy_jump {
            profile.proxy_jump = jumps
                .into_iter()
                .map(|j| j.trim().to_string())
                .filter(|j| !j.is_empty() && !j.eq_ignore_ascii_case("none"))
                .collect();
        }

        if let Some(identities) = params.identity_file
            && let Some(first_key) = identities.into_iter().next()
        {
            profile.auth = AuthMethod::PrivateKey {
                key_path: first_key.to_string_lossy().into_owned(),
                passphrase_secret_key: None,
            };
        }

        let mut forwards = Vec::new();

        // 1. RemoteForward parsed natively by ssh2-config.
        for rf in &params.remote_forward {
            if let Some(parsed) = convert_remote_forward(rf) {
                push_unique_forward(&mut forwards, parsed);
            }
        }

        // 2. LocalForward / DynamicForward preserved in unsupported_fields (covers Include files).
        for (field, args) in &params.unsupported_fields {
            if field.eq_ignore_ascii_case("localforward") {
                if let Some(parsed) = parse_local_forward_args(args) {
                    push_unique_forward(&mut forwards, parsed);
                }
            } else if field.eq_ignore_ascii_case("dynamicforward")
                && let Some(parsed) = parse_dynamic_forward_args(args)
            {
                push_unique_forward(&mut forwards, parsed);
            }
        }

        // 3. Multi-line LocalForward / DynamicForward supplement from raw text.
        if let Some(extra) = extra_forwards_by_alias.get(&alias) {
            for fwd in extra {
                push_unique_forward(&mut forwards, fwd.clone());
            }
        }

        imported.push(ImportedSshHost {
            alias,
            profile,
            forwards,
        });
    }

    Ok(imported)
}

/// Strip conditional OpenSSH `Match` sections before handing config text to `ssh2-config`.
///
/// `ssh2-config` ignores the `Match` keyword when `ALLOW_UNSUPPORTED_FIELDS` is enabled,
/// attaching directives inside conditional `Match` sections to the preceding `Host` block
/// (often `Host *` or the implicit top-level block) and poisoning every subsequent host.
fn strip_match_blocks(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut in_match_block = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if !trimmed.is_empty() {
            let parts = split_keyword_and_args(trimmed);
            if let Some(keyword) = parts.first() {
                if keyword.eq_ignore_ascii_case("match") {
                    in_match_block = true;
                    continue;
                } else if keyword.eq_ignore_ascii_case("host") {
                    in_match_block = false;
                }
            }
        }
        if !in_match_block {
            out.push_str(raw_line);
            out.push('\n');
        }
    }

    out
}

fn is_wildcard_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    trimmed.is_empty() || trimmed.contains('*') || trimmed.contains('?')
}

fn infer_tag_color(alias: &str) -> TagColor {
    let lower = alias.to_ascii_lowercase();
    if lower.contains("prod") {
        TagColor::Rose
    } else if lower.contains("stag") || lower.contains("qa") {
        TagColor::Butter
    } else if lower.contains("bastion") || lower.contains("jump") {
        TagColor::Lilac
    } else if lower.contains("db") || lower.contains("sql") || lower.contains("redis") {
        TagColor::Teal
    } else if lower.contains("edge") || lower.contains("cdn") {
        TagColor::Sky
    } else if lower.contains("home") || lower.contains("lab") || lower.contains("pve") {
        TagColor::Sage
    } else if lower.contains("tunnel") || lower.contains("relay") || lower.contains("vpn") {
        TagColor::Peach
    } else if lower.contains("local") || lower.contains("dev") {
        TagColor::Sand
    } else {
        TagColor::Gray
    }
}

fn convert_remote_forward(rf: &ssh2_config::RemoteForward) -> Option<ImportedForward> {
    let (bind_host, bind_port) = match &rf.listen {
        RemoteForwardListen::Port(port) => ("127.0.0.1".to_string(), *port),
        RemoteForwardListen::Host { host, port } => {
            let bind_host = if host.is_empty() || host == "*" {
                "0.0.0.0".to_string()
            } else {
                host.clone()
            };
            (bind_host, *port)
        }
        RemoteForwardListen::UnixSocket(_) => return None,
    };

    match &rf.destination {
        Some(RemoteForwardDestination::Host { host, port }) => Some(ImportedForward {
            kind: ForwardKind::Remote,
            bind_host,
            bind_port,
            target_host: Some(host.clone()),
            target_port: Some(*port),
        }),
        Some(RemoteForwardDestination::UnixSocket(_)) | None => None,
    }
}

fn parse_local_forward_args(args: &[String]) -> Option<ImportedForward> {
    if args.len() < 2 {
        return None;
    }
    let (bind_host, bind_port) = parse_bind_endpoint(&args[0])?;
    let (target_host, target_port) = parse_target_endpoint(&args[1])?;
    Some(ImportedForward {
        kind: ForwardKind::Local,
        bind_host,
        bind_port,
        target_host: Some(target_host),
        target_port: Some(target_port),
    })
}

fn parse_dynamic_forward_args(args: &[String]) -> Option<ImportedForward> {
    let first = args.first()?;
    let (bind_host, bind_port) = parse_bind_endpoint(first)?;
    Some(ImportedForward {
        kind: ForwardKind::DynamicSocks5,
        bind_host,
        bind_port,
        target_host: None,
        target_port: None,
    })
}

fn parse_bind_endpoint(spec: &str) -> Option<(String, u16)> {
    let spec = spec.trim();
    if let Ok(port) = spec.parse::<u16>() {
        return Some(("127.0.0.1".to_string(), port));
    }
    parse_host_port_pair(spec).map(|(host, port)| {
        let normalized = if host.is_empty() || host == "*" {
            "0.0.0.0".to_string()
        } else {
            host
        };
        (normalized, port)
    })
}

fn parse_target_endpoint(spec: &str) -> Option<(String, u16)> {
    parse_host_port_pair(spec.trim())
}

fn parse_host_port_pair(spec: &str) -> Option<(String, u16)> {
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        let port = after.parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port_str) = spec.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((host.to_string(), port))
}

fn collect_multi_forwards_from_raw(content: &str) -> HashMap<String, Vec<ImportedForward>> {
    let mut map: HashMap<String, Vec<ImportedForward>> = HashMap::new();
    let mut active_aliases: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = split_keyword_and_args(line);
        if parts.is_empty() {
            continue;
        }
        let keyword = parts.remove(0);
        if keyword.eq_ignore_ascii_case("host") {
            active_aliases = parts
                .into_iter()
                .filter(|p| !p.starts_with('!') && !is_wildcard_pattern(p))
                .collect();
            continue;
        }
        if active_aliases.is_empty() {
            continue;
        }

        let maybe_fwd = if keyword.eq_ignore_ascii_case("localforward") {
            parse_local_forward_args(&parts)
        } else if keyword.eq_ignore_ascii_case("dynamicforward") {
            parse_dynamic_forward_args(&parts)
        } else {
            None
        };

        if let Some(fwd) = maybe_fwd {
            for alias in &active_aliases {
                let entry = map.entry(alias.clone()).or_default();
                push_unique_forward(entry, fwd.clone());
            }
        }
    }

    map
}

fn split_keyword_and_args(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut tokens = line.split_whitespace();
    if let Some(first) = tokens.next() {
        if let Some((k, v)) = first.split_once('=') {
            if !k.is_empty() {
                out.push(k.to_string());
            }
            if !v.is_empty() {
                out.push(v.trim_matches('"').to_string());
            }
        } else {
            out.push(first.to_string());
        }
    }
    for token in tokens {
        out.push(token.trim_matches('"').to_string());
    }
    out
}

fn push_unique_forward(list: &mut Vec<ImportedForward>, candidate: ImportedForward) {
    if !list.iter().any(|existing| existing == &candidate) {
        list.push(candidate);
    }
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn current_username_fallback() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_forwards_proxyjump_and_skips_wildcards() {
        let fixture = r#"
Host bastion
    HostName 203.0.113.10
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_bastion
    ForwardAgent yes

Host prod-db
    HostName 10.20.0.42
    User postgres
    ProxyJump bastion
    LocalForward 15432 127.0.0.1:5432
    LocalForward 127.0.0.1:16379 127.0.0.1:6379
    RemoteForward 9090 localhost:9090
    DynamicForward 1080

Host *.internal
    User internal-user

Host *
    ServerAliveInterval 30
    IdentityFile ~/.ssh/id_ed25519
"#;

        let hosts = parse_ssh_config_str(fixture, Some(Path::new("/Users/tester"))).unwrap();
        assert_eq!(hosts.len(), 2);

        let bastion = &hosts[0];
        assert_eq!(bastion.alias, "bastion");
        assert_eq!(bastion.profile.hostname, "203.0.113.10");
        assert_eq!(bastion.profile.username, "ops");
        assert_eq!(bastion.profile.port, 2222);
        assert!(bastion.profile.forward_agent);
        assert_eq!(bastion.profile.keepalive_secs, Some(30));
        assert_eq!(bastion.profile.tag_color, TagColor::Lilac);
        assert_eq!(
            bastion.profile.auth,
            AuthMethod::PrivateKey {
                key_path: Path::new("/Users/tester")
                    .join(".ssh/id_bastion")
                    .to_string_lossy()
                    .into_owned(),
                passphrase_secret_key: None,
            }
        );

        let db = &hosts[1];
        assert_eq!(db.alias, "prod-db");
        assert_eq!(db.profile.hostname, "10.20.0.42");
        assert_eq!(db.profile.username, "postgres");
        assert_eq!(db.profile.port, 22);
        assert_eq!(db.profile.proxy_jump, vec!["bastion".to_string()]);
        assert_eq!(db.profile.keepalive_secs, Some(30));
        assert_eq!(db.forwards.len(), 4);

        assert!(db.forwards.contains(&ImportedForward {
            kind: ForwardKind::Local,
            bind_host: "127.0.0.1".to_string(),
            bind_port: 15432,
            target_host: Some("127.0.0.1".to_string()),
            target_port: Some(5432),
        }));
        assert!(db.forwards.contains(&ImportedForward {
            kind: ForwardKind::Local,
            bind_host: "127.0.0.1".to_string(),
            bind_port: 16379,
            target_host: Some("127.0.0.1".to_string()),
            target_port: Some(6379),
        }));
        assert!(db.forwards.contains(&ImportedForward {
            kind: ForwardKind::Remote,
            bind_host: "127.0.0.1".to_string(),
            bind_port: 9090,
            target_host: Some("localhost".to_string()),
            target_port: Some(9090),
        }));
        assert!(db.forwards.contains(&ImportedForward {
            kind: ForwardKind::DynamicSocks5,
            bind_host: "127.0.0.1".to_string(),
            bind_port: 1080,
            target_host: None,
            target_port: None,
        }));
    }

    #[test]
    fn strips_match_blocks_so_host_star_never_poisons_concrete_hosts() {
        let fixture = r#"
Host *
    ServerAliveInterval 30

Match host *.corp.example exec "test -f /tmp/proxy"
    HostName 198.51.100.99
    User fallback-proxy
    Port 2222

Host cloud-node-01
    HostName 198.51.100.10
    User ubuntu

Host router-gw-01
    HostName 198.51.100.11
    User root

Match canonical host router-gw-01
    HostName 203.0.113.55
"#;

        let hosts = parse_ssh_config_str(fixture, Some(Path::new("/Users/tester"))).unwrap();
        assert_eq!(hosts.len(), 2);

        assert_eq!(hosts[0].alias, "cloud-node-01");
        assert_eq!(hosts[0].profile.hostname, "198.51.100.10");
        assert_eq!(hosts[0].profile.username, "ubuntu");
        assert_eq!(hosts[0].profile.port, 22);
        assert_eq!(hosts[0].profile.keepalive_secs, Some(30));

        assert_eq!(hosts[1].alias, "router-gw-01");
        assert_eq!(hosts[1].profile.hostname, "198.51.100.11");
        assert_eq!(hosts[1].profile.username, "root");
        assert_eq!(hosts[1].profile.port, 22);
        assert_eq!(hosts[1].profile.keepalive_secs, Some(30));
    }
}
