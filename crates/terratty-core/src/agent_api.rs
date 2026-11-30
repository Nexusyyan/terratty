use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::model::{
    AuthMethod, ForwardKind, ForwardRule, HostGroup, HostOs, HostProfile, QuickScript, ScriptParam,
    TagColor,
};
use crate::vault::{VAULT_SCHEMA_VERSION, Vault};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Generate a ready-to-paste MCP client JSON snippet pointing at this TerraTTY executable.
pub fn mcp_config_snippet(executable: &Path) -> String {
    let snippet = json!({
        "mcpServers": {
            "terratty": {
                "command": executable.to_string_lossy(),
                "args": ["mcp"]
            }
        }
    });
    serde_json::to_string_pretty(&snippet).unwrap_or_else(|_| "{}".to_string())
}

/// Run the headless MCP JSON-RPC 2.0 server over stdin/stdout bound to `data_dir/vault.db`.
pub fn run_mcp_stdio(data_dir: PathBuf) -> CoreResult<()> {
    let db_path = data_dir.join("vault.db");
    let vault = Vault::open(&db_path)?;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    handle_mcp_stream(&vault, &data_dir, stdin.lock(), stdout.lock())
}

/// Process newline-delimited JSON-RPC 2.0 MCP messages against `vault`.
pub fn handle_mcp_stream<R: BufRead, W: Write>(
    vault: &Vault,
    data_dir: &Path,
    mut reader: R,
    mut writer: W,
) -> CoreResult<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let read_bytes = reader.read_line(&mut line)?;
        if read_bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(msg) => dispatch_jsonrpc_message(vault, data_dir, &msg),
            Err(err) => Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            )),
        };

        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)?;
            writeln!(writer, "{encoded}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn dispatch_jsonrpc_message(vault: &Vault, data_dir: &Path, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str);

    // JSON-RPC notifications omit `id` and must not receive a response.
    let Some(method_name) = method else {
        return id.map(|req_id| jsonrpc_error(req_id, -32600, "Missing JSON-RPC method"));
    };

    if id.is_none() || method_name.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    match method_name {
        "initialize" => {
            let result = json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "terratty",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Manage TerraTTY SSH hosts, host groups, Quick Scripts (with {{var}} placeholders), and Port Forwarding rules (-L/-R/-D). Changes persist to SQLite WAL and sync live into open TerraTTY windows. Plaintext passwords and private-key passphrases are never exposed."
            });
            Some(jsonrpc_ok(req_id, result))
        }
        "ping" => Some(jsonrpc_ok(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(
            req_id,
            json!({ "tools": mcp_tool_definitions() }),
        )),
        "tools/call" => {
            let params = msg.get("params").and_then(Value::as_object);
            let Some(params) = params else {
                return Some(jsonrpc_error(req_id, -32602, "Expected params object"));
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(req_id, -32602, "Missing tool name"));
            };
            let arguments = params
                .get("arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();

            let call_result = match execute_tool(vault, data_dir, tool_name, &arguments) {
                Ok(payload) => {
                    let text =
                        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": text
                            }
                        ],
                        "isError": false
                    })
                }
                Err(err) => {
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": err.to_string()
                            }
                        ],
                        "isError": true
                    })
                }
            };
            Some(jsonrpc_ok(req_id, call_result))
        }
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            format!("Method not found: {other}"),
        )),
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "vault_info",
            "description": "Inspect TerraTTY vault location, schema version, and record counts.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_hosts",
            "description": "List saved SSH host profiles (metadata only; passwords and passphrases are never returned).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive filter matching name, hostname, username, group, or OS."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "upsert_host",
            "description": "Create or update an SSH host profile by id or exact host name. Never accepts plaintext passwords.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "hostname"],
                "properties": {
                    "id": { "type": "string", "description": "Optional existing host UUID." },
                    "name": { "type": "string", "description": "Display alias name (e.g. prod-api-01)." },
                    "hostname": { "type": "string", "description": "DNS hostname or IP address." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 22 },
                    "username": { "type": "string", "default": "root" },
                    "group_name": { "type": "string", "description": "Optional group label." },
                    "os": {
                        "type": "string",
                        "enum": ["auto", "ubuntu", "debian", "windows", "macos", "openwrt", "alpine", "arch", "fedora", "rhel", "freebsd", "linux"]
                    },
                    "tag_color": {
                        "type": "string",
                        "enum": ["rose", "peach", "butter", "sage", "teal", "sky", "lilac", "sand", "gray"]
                    },
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "auth_kind": {
                        "type": "string",
                        "enum": ["agent", "private_key", "keyboard_interactive"],
                        "default": "agent"
                    },
                    "key_path": { "type": "string", "description": "Private key file path when auth_kind is private_key." },
                    "proxy_jump": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Ordered bastion hops."
                    },
                    "forward_agent": { "type": "boolean" },
                    "keepalive_secs": { "type": "integer", "minimum": 0, "maximum": 3600 },
                    "notes": { "type": "string" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "delete_host",
            "description": "Delete a saved SSH host profile and its cascading port forwards by UUID or exact name.",
            "inputSchema": {
                "type": "object",
                "required": ["host"],
                "properties": {
                    "host": { "type": "string", "description": "Host UUID or exact host alias name." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_groups",
            "description": "List saved host groups.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "upsert_group",
            "description": "Create or update a host group by id or exact name.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "color": {
                        "type": "string",
                        "enum": ["rose", "peach", "butter", "sage", "teal", "sky", "lilac", "sand", "gray"]
                    },
                    "sort_order": { "type": "integer" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_scripts",
            "description": "List saved TerraTTY Quick Scripts (reusable commands with {{var}} parameter placeholders).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": { "type": "string", "description": "Optional exact category filter." },
                    "query": { "type": "string", "description": "Optional substring filter on name, category, or body." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "upsert_script",
            "description": "Create or update a TerraTTY Quick Script by id or exact name. Automatically extracts {{var}} placeholders into script params when params is omitted.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "body"],
                "properties": {
                    "id": { "type": "string", "description": "Optional existing script UUID." },
                    "name": { "type": "string", "description": "Unique display name for the quick script." },
                    "category": { "type": "string", "default": "General", "description": "Category tab (e.g. Docker, Systemd, Network, Diagnostics)." },
                    "body": { "type": "string", "description": "Shell command template; supports {{var}} placeholders." },
                    "auto_run": { "type": "boolean", "default": false, "description": "Whether clicking Run immediately sends Enter." },
                    "params": {
                        "type": "array",
                        "description": "Optional explicit parameter metadata; auto-derived from {{var}} in body if omitted.",
                        "items": {
                            "type": "object",
                            "required": ["name"],
                            "properties": {
                                "name": { "type": "string" },
                                "label": { "type": "string" },
                                "default_value": { "type": "string" },
                                "required": { "type": "boolean" }
                            }
                        }
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "delete_script",
            "description": "Delete a Quick Script by UUID or exact name.",
            "inputSchema": {
                "type": "object",
                "required": ["script"],
                "properties": {
                    "script": { "type": "string", "description": "Script UUID or exact script name." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_forwards",
            "description": "List saved SSH port-forwarding rules (-L local, -R remote, -D socks5).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Optional host UUID or host alias name filter." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "upsert_forward",
            "description": "Create or update an SSH port-forwarding rule bound to a saved host (by host UUID or host alias name).",
            "inputSchema": {
                "type": "object",
                "required": ["host", "name", "kind", "bind_port"],
                "properties": {
                    "id": { "type": "string", "description": "Optional existing forward UUID." },
                    "host": { "type": "string", "description": "Saved host UUID or exact host alias name." },
                    "name": { "type": "string", "description": "Display name for the tunnel rule." },
                    "kind": {
                        "type": "string",
                        "enum": ["local", "remote", "socks5", "dynamic_socks5"]
                    },
                    "bind_host": { "type": "string", "default": "127.0.0.1" },
                    "bind_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "target_host": { "type": "string", "description": "Required for local and remote forwards (e.g. 127.0.0.1)." },
                    "target_port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Required for local and remote forwards." },
                    "auto_start": { "type": "boolean", "default": false },
                    "auto_reconnect": { "type": "boolean", "default": true }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "delete_forward",
            "description": "Delete a port-forwarding rule by UUID or by rule name (optionally scoped by host).",
            "inputSchema": {
                "type": "object",
                "required": ["forward"],
                "properties": {
                    "forward": { "type": "string", "description": "Forward rule UUID or exact rule name." },
                    "host": { "type": "string", "description": "Optional host UUID or name when deleting by rule name." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_known_hosts",
            "description": "List trusted SSH server host-key fingerprints stored in the TerraTTY vault (read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
    ]
}

fn execute_tool(
    vault: &Vault,
    data_dir: &Path,
    tool_name: &str,
    args: &Map<String, Value>,
) -> CoreResult<Value> {
    match tool_name {
        "vault_info" => tool_vault_info(vault, data_dir),
        "list_hosts" => tool_list_hosts(vault, args),
        "upsert_host" => tool_upsert_host(vault, args),
        "delete_host" => tool_delete_host(vault, args),
        "list_groups" => tool_list_groups(vault),
        "upsert_group" => tool_upsert_group(vault, args),
        "list_scripts" => tool_list_scripts(vault, args),
        "upsert_script" => tool_upsert_script(vault, args),
        "delete_script" => tool_delete_script(vault, args),
        "list_forwards" => tool_list_forwards(vault, args),
        "upsert_forward" => tool_upsert_forward(vault, args),
        "delete_forward" => tool_delete_forward(vault, args),
        "list_known_hosts" => tool_list_known_hosts(vault),
        other => Err(CoreError::InvalidInput(format!("unknown tool: {other}"))),
    }
}

fn tool_vault_info(vault: &Vault, data_dir: &Path) -> CoreResult<Value> {
    let hosts = vault.list_hosts()?;
    let groups = vault.list_groups()?;
    let scripts = vault.list_scripts()?;
    let forwards = vault.list_forwards()?;
    let known_hosts = vault.list_known_hosts()?;
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "schema_version": VAULT_SCHEMA_VERSION,
        "data_dir": data_dir.to_string_lossy(),
        "vault_path": data_dir.join("vault.db").to_string_lossy(),
        "data_version": vault.data_version().unwrap_or(0),
        "counts": {
            "hosts": hosts.len(),
            "groups": groups.len(),
            "scripts": scripts.len(),
            "forwards": forwards.len(),
            "known_hosts": known_hosts.len()
        }
    }))
}

fn host_to_safe_json(host: &HostProfile) -> Value {
    let (auth_kind, key_path) = match &host.auth {
        AuthMethod::Agent => ("agent", None),
        AuthMethod::PrivateKey { key_path, .. } => ("private_key", Some(key_path.clone())),
        AuthMethod::Password { .. } => ("password", None),
        AuthMethod::KeyboardInteractive => ("keyboard_interactive", None),
    };
    json!({
        "id": host.id,
        "name": host.name,
        "hostname": host.hostname,
        "port": host.port,
        "username": host.username,
        "group_name": host.group_name,
        "os": host.os.as_str(),
        "effective_os": host.effective_os().as_str(),
        "tag_color": host.tag_color.as_str(),
        "tags": host.tags,
        "auth_kind": auth_kind,
        "key_path": key_path,
        "proxy_jump": host.proxy_jump,
        "forward_agent": host.forward_agent,
        "keepalive_secs": host.keepalive_secs,
        "notes": host.notes,
        "updated_at": host.updated_at.to_rfc3339()
    })
}

fn tool_list_hosts(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let query = opt_str(args, "query").map(|q| q.to_ascii_lowercase());
    let hosts: Vec<Value> = vault
        .list_hosts()?
        .into_iter()
        .filter(|h| {
            let Some(ref q) = query else {
                return true;
            };
            h.name.to_ascii_lowercase().contains(q)
                || h.hostname.to_ascii_lowercase().contains(q)
                || h.username.to_ascii_lowercase().contains(q)
                || h.effective_os().as_str().contains(q)
                || h.group_name
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains(q)
        })
        .map(|h| host_to_safe_json(&h))
        .collect();
    Ok(json!({ "count": hosts.len(), "hosts": hosts }))
}

fn tool_upsert_host(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let name = req_str(args, "name")?;
    let hostname = req_str(args, "hostname")?;
    let existing = find_host_opt(vault, opt_str(args, "id"), Some(&name))?;

    let now = Utc::now();
    let mut profile = existing.clone().unwrap_or_else(|| {
        HostProfile::new(
            name.clone(),
            hostname.clone(),
            opt_str(args, "username").unwrap_or_else(|| "root".to_string()),
        )
    });

    profile.name = name;
    profile.hostname = hostname;
    if let Some(port) = opt_port(args, "port")? {
        profile.port = port;
    }
    if let Some(username) = opt_str(args, "username") {
        profile.username = username;
    }
    if args.contains_key("group_name") {
        profile.group_name = opt_str(args, "group_name");
    }
    if let Some(os_raw) = opt_str(args, "os") {
        profile.os = HostOs::from_str_lossy(&os_raw);
    }
    if let Some(color_raw) = opt_str(args, "tag_color") {
        profile.tag_color = TagColor::from_str_lossy(&color_raw);
    }
    if let Some(tags) = opt_string_vec(args, "tags")? {
        profile.tags = tags;
    }
    if let Some(auth_kind) = opt_str(args, "auth_kind") {
        match auth_kind.to_ascii_lowercase().as_str() {
            "agent" => profile.auth = AuthMethod::Agent,
            "private_key" | "key" => {
                let key_path = opt_str(args, "key_path").unwrap_or_else(|| match &profile.auth {
                    AuthMethod::PrivateKey { key_path, .. } => key_path.clone(),
                    _ => "~/.ssh/id_ed25519".to_string(),
                });
                let existing_pass = match &profile.auth {
                    AuthMethod::PrivateKey {
                        passphrase_secret_key,
                        ..
                    } => passphrase_secret_key.clone(),
                    _ => None,
                };
                profile.auth = AuthMethod::PrivateKey {
                    key_path,
                    passphrase_secret_key: existing_pass,
                };
            }
            "keyboard_interactive" | "kbd" => profile.auth = AuthMethod::KeyboardInteractive,
            other => {
                return Err(CoreError::InvalidInput(format!(
                    "unsupported auth_kind '{other}' (expected agent, private_key, or keyboard_interactive)"
                )));
            }
        }
    } else if let Some(key_path) = opt_str(args, "key_path") {
        profile.auth = AuthMethod::PrivateKey {
            key_path,
            passphrase_secret_key: None,
        };
    }
    if let Some(hops) = opt_string_vec(args, "proxy_jump")? {
        profile.proxy_jump = hops;
    }
    if let Some(fwd) = opt_bool(args, "forward_agent")? {
        profile.forward_agent = fwd;
    }
    if let Some(ka) = opt_u32(args, "keepalive_secs")? {
        profile.keepalive_secs = Some(ka);
    }
    if let Some(notes) = opt_str_allow_empty(args, "notes") {
        profile.notes = notes;
    }
    profile.updated_at = now;

    vault.upsert_host(&profile)?;
    Ok(json!({
        "action": if existing.is_some() { "updated" } else { "created" },
        "host": host_to_safe_json(&profile)
    }))
}

fn tool_delete_host(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let selector = req_str(args, "host")?;
    let host = resolve_host(vault, &selector)?;
    let deleted = vault.delete_host(host.id)?;
    Ok(json!({
        "deleted": deleted,
        "id": host.id,
        "name": host.name
    }))
}

fn tool_list_groups(vault: &Vault) -> CoreResult<Value> {
    let groups = vault.list_groups()?;
    Ok(json!({ "count": groups.len(), "groups": groups }))
}

fn tool_upsert_group(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let name = req_str(args, "name")?;
    let existing_groups = vault.list_groups()?;
    let existing = if let Some(id_raw) = opt_str(args, "id") {
        let id = Uuid::parse_str(&id_raw)
            .map_err(|e| CoreError::InvalidInput(format!("invalid group id: {e}")))?;
        existing_groups.into_iter().find(|g| g.id == id)
    } else {
        existing_groups
            .into_iter()
            .find(|g| g.name.eq_ignore_ascii_case(&name))
    };

    let mut group = existing
        .clone()
        .unwrap_or_else(|| HostGroup::new(name.clone(), TagColor::Sand));
    group.name = name;
    if let Some(color) = opt_str(args, "color") {
        group.color = TagColor::from_str_lossy(&color);
    }
    if let Some(order) = opt_i32(args, "sort_order")? {
        group.sort_order = order;
    }

    vault.upsert_group(&group)?;
    Ok(json!({
        "action": if existing.is_some() { "updated" } else { "created" },
        "group": group
    }))
}

fn tool_list_scripts(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let category = opt_str(args, "category").map(|c| c.to_ascii_lowercase());
    let query = opt_str(args, "query").map(|q| q.to_ascii_lowercase());
    let scripts: Vec<QuickScript> = vault
        .list_scripts()?
        .into_iter()
        .filter(|s| {
            if let Some(ref cat) = category
                && !s.category.eq_ignore_ascii_case(cat)
            {
                return false;
            }
            if let Some(ref q) = query {
                return s.name.to_ascii_lowercase().contains(q)
                    || s.category.to_ascii_lowercase().contains(q)
                    || s.body.to_ascii_lowercase().contains(q);
            }
            true
        })
        .collect();
    Ok(json!({ "count": scripts.len(), "scripts": scripts }))
}

fn tool_upsert_script(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let name = req_str(args, "name")?;
    let body = req_str(args, "body")?;
    let all_scripts = vault.list_scripts()?;
    let existing = if let Some(id_raw) = opt_str(args, "id") {
        let id = Uuid::parse_str(&id_raw)
            .map_err(|e| CoreError::InvalidInput(format!("invalid script id: {e}")))?;
        all_scripts.into_iter().find(|s| s.id == id)
    } else {
        all_scripts
            .into_iter()
            .find(|s| s.name.eq_ignore_ascii_case(&name))
    };

    let now = Utc::now();
    let mut script = existing
        .clone()
        .unwrap_or_else(|| QuickScript::new(name.clone(), "General", body.clone()));
    script.name = name;
    script.body = body;
    if let Some(cat) = opt_str(args, "category") {
        script.category = cat;
    }
    if let Some(auto_run) = opt_bool(args, "auto_run")? {
        script.auto_run = auto_run;
    }

    if let Some(raw_params) = args.get("params") {
        let arr = raw_params
            .as_array()
            .ok_or_else(|| CoreError::InvalidInput("params must be an array".to_string()))?;
        let mut parsed_params = Vec::with_capacity(arr.len());
        for item in arr {
            let obj = item.as_object().ok_or_else(|| {
                CoreError::InvalidInput("each param entry must be an object".to_string())
            })?;
            let p_name = req_str(obj, "name")?;
            let p_label = opt_str(obj, "label").unwrap_or_else(|| p_name.clone());
            let p_default = opt_str_allow_empty(obj, "default_value");
            let p_required = opt_bool(obj, "required")?.unwrap_or(true);
            parsed_params.push(ScriptParam {
                name: p_name,
                label: p_label,
                default_value: p_default,
                required: p_required,
            });
        }
        script.params = parsed_params;
    } else {
        script.params = QuickScript::extract_param_names(&script.body)
            .into_iter()
            .map(|p_name| ScriptParam {
                label: p_name.clone(),
                name: p_name,
                default_value: None,
                required: true,
            })
            .collect();
    }
    script.updated_at = now;

    vault.upsert_script(&script)?;
    Ok(json!({
        "action": if existing.is_some() { "updated" } else { "created" },
        "script": script
    }))
}

fn tool_delete_script(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let selector = req_str(args, "script")?;
    let scripts = vault.list_scripts()?;
    let target = if let Ok(id) = Uuid::parse_str(&selector) {
        scripts.into_iter().find(|s| s.id == id)
    } else {
        scripts
            .into_iter()
            .find(|s| s.name.eq_ignore_ascii_case(&selector))
    }
    .ok_or_else(|| CoreError::InvalidInput(format!("script not found: {selector}")))?;

    let deleted = vault.delete_script(target.id)?;
    Ok(json!({
        "deleted": deleted,
        "id": target.id,
        "name": target.name
    }))
}

fn tool_list_forwards(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let hosts = vault.list_hosts()?;
    let host_filter_id = if let Some(selector) = opt_str(args, "host") {
        Some(resolve_host(vault, &selector)?.id)
    } else {
        None
    };

    let forwards = match host_filter_id {
        Some(hid) => vault.list_forwards_for_host(hid)?,
        None => vault.list_forwards()?,
    };

    let enriched: Vec<Value> = forwards
        .into_iter()
        .map(|f| {
            let host_name = hosts
                .iter()
                .find(|h| h.id == f.host_id)
                .map(|h| h.name.clone())
                .unwrap_or_default();
            json!({
                "id": f.id,
                "host_id": f.host_id,
                "host_name": host_name,
                "name": f.name,
                "kind": f.kind.as_str(),
                "bind_host": f.bind_host,
                "bind_port": f.bind_port,
                "target_host": f.target_host,
                "target_port": f.target_port,
                "auto_start": f.auto_start,
                "auto_reconnect": f.auto_reconnect,
                "created_at": f.created_at.to_rfc3339()
            })
        })
        .collect();
    Ok(json!({ "count": enriched.len(), "forwards": enriched }))
}

fn tool_upsert_forward(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let host_selector = req_str(args, "host")?;
    let host = resolve_host(vault, &host_selector)?;
    let name = req_str(args, "name")?;
    let kind_raw = req_str(args, "kind")?;
    let kind = ForwardKind::parse(&kind_raw).ok_or_else(|| {
        CoreError::InvalidInput(format!(
            "invalid forward kind '{kind_raw}' (expected local, remote, or socks5)"
        ))
    })?;
    let bind_host = opt_str(args, "bind_host").unwrap_or_else(|| "127.0.0.1".to_string());
    let bind_port = opt_port(args, "bind_port")?
        .ok_or_else(|| CoreError::InvalidInput("missing required bind_port".to_string()))?;

    let (target_host, target_port) = match kind {
        ForwardKind::DynamicSocks5 => (None, None),
        ForwardKind::Local | ForwardKind::Remote => {
            let th = opt_str(args, "target_host").unwrap_or_else(|| "127.0.0.1".to_string());
            let tp = opt_port(args, "target_port")?.ok_or_else(|| {
                CoreError::InvalidInput(
                    "target_port is required for local and remote forwards".to_string(),
                )
            })?;
            (Some(th), Some(tp))
        }
    };

    let all_forwards = vault.list_forwards()?;
    let existing = if let Some(id_raw) = opt_str(args, "id") {
        let id = Uuid::parse_str(&id_raw)
            .map_err(|e| CoreError::InvalidInput(format!("invalid forward id: {e}")))?;
        all_forwards.into_iter().find(|f| f.id == id)
    } else {
        all_forwards
            .into_iter()
            .find(|f| f.host_id == host.id && f.name.eq_ignore_ascii_case(&name))
    };

    let auto_start = opt_bool(args, "auto_start")?
        .unwrap_or_else(|| existing.as_ref().is_some_and(|e| e.auto_start));
    let auto_reconnect = opt_bool(args, "auto_reconnect")?
        .unwrap_or_else(|| existing.as_ref().is_none_or(|e| e.auto_reconnect));

    let rule = ForwardRule {
        id: existing.as_ref().map(|e| e.id).unwrap_or_else(Uuid::new_v4),
        host_id: host.id,
        name,
        kind,
        bind_host,
        bind_port,
        target_host,
        target_port,
        auto_start,
        auto_reconnect,
        created_at: existing
            .as_ref()
            .map(|e| e.created_at)
            .unwrap_or_else(Utc::now),
    };

    vault.upsert_forward(&rule)?;
    Ok(json!({
        "action": if existing.is_some() { "updated" } else { "created" },
        "host_name": host.name,
        "forward": rule
    }))
}

fn tool_delete_forward(vault: &Vault, args: &Map<String, Value>) -> CoreResult<Value> {
    let selector = req_str(args, "forward")?;
    let host_filter_id = if let Some(host_sel) = opt_str(args, "host") {
        Some(resolve_host(vault, &host_sel)?.id)
    } else {
        None
    };

    let forwards = vault.list_forwards()?;
    let target = if let Ok(id) = Uuid::parse_str(&selector) {
        forwards.into_iter().find(|f| f.id == id)
    } else {
        forwards.into_iter().find(|f| {
            f.name.eq_ignore_ascii_case(&selector)
                && host_filter_id.is_none_or(|hid| f.host_id == hid)
        })
    }
    .ok_or_else(|| CoreError::InvalidInput(format!("forward rule not found: {selector}")))?;

    let deleted = vault.delete_forward(target.id)?;
    Ok(json!({
        "deleted": deleted,
        "id": target.id,
        "name": target.name
    }))
}

fn tool_list_known_hosts(vault: &Vault) -> CoreResult<Value> {
    let entries = vault.list_known_hosts()?;
    Ok(json!({ "count": entries.len(), "known_hosts": entries }))
}

fn find_host_opt(
    vault: &Vault,
    id_opt: Option<String>,
    name_opt: Option<&str>,
) -> CoreResult<Option<HostProfile>> {
    if let Some(id_raw) = id_opt {
        let id = Uuid::parse_str(&id_raw)
            .map_err(|e| CoreError::InvalidInput(format!("invalid host id: {e}")))?;
        return vault.get_host(id);
    }
    if let Some(name) = name_opt {
        return Ok(vault
            .list_hosts()?
            .into_iter()
            .find(|h| h.name.eq_ignore_ascii_case(name)));
    }
    Ok(None)
}

fn resolve_host(vault: &Vault, selector: &str) -> CoreResult<HostProfile> {
    if let Ok(id) = Uuid::parse_str(selector)
        && let Some(host) = vault.get_host(id)?
    {
        return Ok(host);
    }
    let hosts = vault.list_hosts()?;
    if let Some(exact) = hosts.iter().find(|h| h.name.eq_ignore_ascii_case(selector)) {
        return Ok(exact.clone());
    }
    if let Some(by_hostname) = hosts
        .iter()
        .find(|h| h.hostname.eq_ignore_ascii_case(selector))
    {
        return Ok(by_hostname.clone());
    }
    Err(CoreError::InvalidInput(format!(
        "host not found: {selector}"
    )))
}

fn req_str(args: &Map<String, Value>, key: &str) -> CoreResult<String> {
    opt_str(args, key)
        .ok_or_else(|| CoreError::InvalidInput(format!("missing required string field '{key}'")))
}

fn opt_str(args: &Map<String, Value>, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn opt_str_allow_empty(args: &Map<String, Value>, key: &str) -> Option<String> {
    args.get(key).and_then(Value::as_str).map(str::to_string)
}

fn opt_bool(args: &Map<String, Value>, key: &str) -> CoreResult<Option<bool>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(CoreError::InvalidInput(format!(
            "field '{key}' must be a boolean"
        ))),
    }
}

fn opt_u32(args: &Map<String, Value>, key: &str) -> CoreResult<Option<u32>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .ok_or_else(|| CoreError::InvalidInput(format!("invalid integer '{key}'")))?;
            u32::try_from(v)
                .map(Some)
                .map_err(|_| CoreError::InvalidInput(format!("value out of range for '{key}'")))
        }
        Some(_) => Err(CoreError::InvalidInput(format!(
            "field '{key}' must be an integer"
        ))),
    }
}

fn opt_i32(args: &Map<String, Value>, key: &str) -> CoreResult<Option<i32>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n
                .as_i64()
                .ok_or_else(|| CoreError::InvalidInput(format!("invalid integer '{key}'")))?;
            i32::try_from(v)
                .map(Some)
                .map_err(|_| CoreError::InvalidInput(format!("value out of range for '{key}'")))
        }
        Some(_) => Err(CoreError::InvalidInput(format!(
            "field '{key}' must be an integer"
        ))),
    }
}

fn opt_port(args: &Map<String, Value>, key: &str) -> CoreResult<Option<u16>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .ok_or_else(|| CoreError::InvalidInput(format!("invalid port '{key}'")))?;
            if v == 0 || v > u64::from(u16::MAX) {
                return Err(CoreError::InvalidInput(format!(
                    "port '{key}' must be between 1 and 65535"
                )));
            }
            Ok(Some(v as u16))
        }
        Some(_) => Err(CoreError::InvalidInput(format!(
            "field '{key}' must be a port number (1-65535)"
        ))),
    }
}

fn opt_string_vec(args: &Map<String, Value>, key: &str) -> CoreResult<Option<Vec<String>>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    CoreError::InvalidInput(format!("'{key}' entries must be strings"))
                })?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(CoreError::InvalidInput(format!(
            "field '{key}' must be a string array"
        ))),
    }
}

// -----------------------------------------------------------------------------
// Headless Non-Interactive CLI (`terratty cli ...`)
// -----------------------------------------------------------------------------

const CLI_HELP: &str = "\
TerraTTY Headless CLI & MCP Server

USAGE:
  terratty mcp [--data-dir <dir>]
  terratty cli [--data-dir <dir>] <resource> <action> [options]

RESOURCES & ACTIONS:
  info
  mcp-config
  host list [--query <text>]
  host upsert --name <alias> --hostname <host> [--username <user>] [--port <22>]
              [--group <name>] [--os <ubuntu|debian|windows|macos|openwrt|...>]
              [--tag-color <color>] [--tags <a,b>] [--auth-kind <agent|private_key|keyboard_interactive>]
              [--key-path <path>] [--proxy-jump <a,b>] [--forward-agent] [--keepalive <secs>] [--notes <text>]
  host delete <id-or-name>
  group list
  group upsert --name <name> [--color <color>] [--sort-order <n>]
  script list [--category <cat>] [--query <text>]
  script upsert --name <name> --body <cmd> [--category <cat>] [--auto-run]
  script delete <id-or-name>
  forward list [--host <id-or-name>]
  forward upsert --host <id-or-name> --name <name> --kind <local|remote|socks5>
                 --bind-port <port> [--bind-host <127.0.0.1>]
                 [--target-host <127.0.0.1>] [--target-port <port>]
                 [--auto-start] [--no-auto-reconnect]
  forward delete <id-or-name> [--host <id-or-name>]
  known-hosts list
";

/// Execute a non-interactive `terratty cli ...` command and return its formatted output.
pub fn run_cli(args: &[String], default_data_dir: PathBuf) -> CoreResult<String> {
    let mut data_dir = default_data_dir;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--data-dir" {
            let Some(val) = args.get(i + 1) else {
                return Err(CoreError::InvalidInput(
                    "--data-dir requires a path argument".to_string(),
                ));
            };
            data_dir = PathBuf::from(val);
            i += 2;
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }

    if positional.is_empty()
        || matches!(positional[0].as_str(), "help" | "--help" | "-h")
        || positional.iter().any(|a| a == "--help" || a == "-h")
    {
        return Ok(CLI_HELP.to_string());
    }

    if positional[0] == "mcp-config" {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("terratty"));
        return Ok(mcp_config_snippet(&exe));
    }

    let db_path = data_dir.join("vault.db");
    let vault = Vault::open(&db_path)?;

    let payload = match positional[0].as_str() {
        "info" => tool_vault_info(&vault, &data_dir)?,
        "host" | "hosts" => dispatch_cli_host(&vault, &positional[1..])?,
        "group" | "groups" => dispatch_cli_group(&vault, &positional[1..])?,
        "script" | "scripts" => dispatch_cli_script(&vault, &positional[1..])?,
        "forward" | "forwards" | "tunnel" | "tunnels" => {
            dispatch_cli_forward(&vault, &positional[1..])?
        }
        "known-hosts" | "known_hosts" => {
            if positional.get(1).is_none_or(|s| s == "list") {
                tool_list_known_hosts(&vault)?
            } else {
                return Err(CoreError::InvalidInput(
                    "known-hosts supports only 'list'".to_string(),
                ));
            }
        }
        other => {
            return Err(CoreError::InvalidInput(format!(
                "unknown cli resource '{other}' (run 'terratty cli --help')"
            )));
        }
    };

    Ok(serde_json::to_string_pretty(&payload)?)
}

fn dispatch_cli_host(vault: &Vault, args: &[String]) -> CoreResult<Value> {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => {
            let mut map = Map::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--query" {
                    map.insert("query".to_string(), Value::String(next_val(args, &mut i)?));
                } else {
                    return Err(CoreError::InvalidInput(format!(
                        "unexpected argument: {}",
                        args[i]
                    )));
                }
            }
            tool_list_hosts(vault, &map)
        }
        "upsert" | "add" | "set" => {
            let mut map = Map::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => {
                        map.insert("id".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--name" => {
                        map.insert("name".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--hostname" | "--host" => {
                        map.insert(
                            "hostname".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--port" => {
                        let p = parse_u64_flag("--port", &next_val(args, &mut i)?)?;
                        map.insert("port".to_string(), Value::from(p));
                    }
                    "--username" | "--user" => {
                        map.insert(
                            "username".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--group" | "--group-name" => {
                        map.insert(
                            "group_name".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--os" => {
                        map.insert("os".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--tag-color" => {
                        map.insert(
                            "tag_color".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--tags" => {
                        let raw = next_val(args, &mut i)?;
                        let list: Vec<Value> = raw
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| Value::String(s.to_string()))
                            .collect();
                        map.insert("tags".to_string(), Value::Array(list));
                    }
                    "--auth-kind" => {
                        map.insert(
                            "auth_kind".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--key-path" => {
                        map.insert(
                            "key_path".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--proxy-jump" => {
                        let raw = next_val(args, &mut i)?;
                        let list: Vec<Value> = raw
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| Value::String(s.to_string()))
                            .collect();
                        map.insert("proxy_jump".to_string(), Value::Array(list));
                    }
                    "--forward-agent" => {
                        map.insert("forward_agent".to_string(), Value::Bool(true));
                        i += 1;
                    }
                    "--keepalive" => {
                        let ka = parse_u64_flag("--keepalive", &next_val(args, &mut i)?)?;
                        map.insert("keepalive_secs".to_string(), Value::from(ka));
                    }
                    "--notes" => {
                        map.insert("notes".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unexpected host upsert flag: {other}"
                        )));
                    }
                }
            }
            tool_upsert_host(vault, &map)
        }
        "delete" | "rm" => {
            let target = args.get(1).ok_or_else(|| {
                CoreError::InvalidInput("host delete requires <id-or-name>".to_string())
            })?;
            let mut map = Map::new();
            map.insert("host".to_string(), Value::String(target.clone()));
            tool_delete_host(vault, &map)
        }
        other => Err(CoreError::InvalidInput(format!(
            "unknown host action '{other}' (expected list, upsert, or delete)"
        ))),
    }
}

fn dispatch_cli_group(vault: &Vault, args: &[String]) -> CoreResult<Value> {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => tool_list_groups(vault),
        "upsert" | "add" => {
            let mut map = Map::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => {
                        map.insert("id".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--name" => {
                        map.insert("name".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--color" => {
                        map.insert("color".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--sort-order" => {
                        let v = next_val(args, &mut i)?.parse::<i64>().map_err(|e| {
                            CoreError::InvalidInput(format!("invalid --sort-order: {e}"))
                        })?;
                        map.insert("sort_order".to_string(), Value::from(v));
                    }
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unexpected group flag: {other}"
                        )));
                    }
                }
            }
            tool_upsert_group(vault, &map)
        }
        other => Err(CoreError::InvalidInput(format!(
            "unknown group action '{other}' (expected list or upsert)"
        ))),
    }
}

fn dispatch_cli_script(vault: &Vault, args: &[String]) -> CoreResult<Value> {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => {
            let mut map = Map::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--category" => {
                        map.insert(
                            "category".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--query" => {
                        map.insert("query".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unexpected script list flag: {other}"
                        )));
                    }
                }
            }
            tool_list_scripts(vault, &map)
        }
        "upsert" | "add" | "set" => {
            let mut map = Map::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => {
                        map.insert("id".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--name" => {
                        map.insert("name".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--category" => {
                        map.insert(
                            "category".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--body" | "--cmd" => {
                        map.insert("body".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--auto-run" => {
                        map.insert("auto_run".to_string(), Value::Bool(true));
                        i += 1;
                    }
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unexpected script upsert flag: {other}"
                        )));
                    }
                }
            }
            tool_upsert_script(vault, &map)
        }
        "delete" | "rm" => {
            let target = args.get(1).ok_or_else(|| {
                CoreError::InvalidInput("script delete requires <id-or-name>".to_string())
            })?;
            let mut map = Map::new();
            map.insert("script".to_string(), Value::String(target.clone()));
            tool_delete_script(vault, &map)
        }
        other => Err(CoreError::InvalidInput(format!(
            "unknown script action '{other}' (expected list, upsert, or delete)"
        ))),
    }
}

fn dispatch_cli_forward(vault: &Vault, args: &[String]) -> CoreResult<Value> {
    let action = args.first().map(String::as_str).unwrap_or("list");
    match action {
        "list" => {
            let mut map = Map::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--host" {
                    map.insert("host".to_string(), Value::String(next_val(args, &mut i)?));
                } else {
                    return Err(CoreError::InvalidInput(format!(
                        "unexpected forward list flag: {}",
                        args[i]
                    )));
                }
            }
            tool_list_forwards(vault, &map)
        }
        "upsert" | "add" | "set" => {
            let mut map = Map::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => {
                        map.insert("id".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--host" => {
                        map.insert("host".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--name" => {
                        map.insert("name".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--kind" => {
                        map.insert("kind".to_string(), Value::String(next_val(args, &mut i)?));
                    }
                    "--bind-host" => {
                        map.insert(
                            "bind_host".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--bind-port" => {
                        let p = parse_u64_flag("--bind-port", &next_val(args, &mut i)?)?;
                        map.insert("bind_port".to_string(), Value::from(p));
                    }
                    "--target-host" => {
                        map.insert(
                            "target_host".to_string(),
                            Value::String(next_val(args, &mut i)?),
                        );
                    }
                    "--target-port" => {
                        let p = parse_u64_flag("--target-port", &next_val(args, &mut i)?)?;
                        map.insert("target_port".to_string(), Value::from(p));
                    }
                    "--auto-start" => {
                        map.insert("auto_start".to_string(), Value::Bool(true));
                        i += 1;
                    }
                    "--no-auto-reconnect" => {
                        map.insert("auto_reconnect".to_string(), Value::Bool(false));
                        i += 1;
                    }
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unexpected forward upsert flag: {other}"
                        )));
                    }
                }
            }
            tool_upsert_forward(vault, &map)
        }
        "delete" | "rm" => {
            let target = args.get(1).ok_or_else(|| {
                CoreError::InvalidInput("forward delete requires <id-or-name>".to_string())
            })?;
            let mut map = Map::new();
            map.insert("forward".to_string(), Value::String(target.clone()));
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--host" {
                    map.insert("host".to_string(), Value::String(next_val(args, &mut i)?));
                } else {
                    return Err(CoreError::InvalidInput(format!(
                        "unexpected forward delete flag: {}",
                        args[i]
                    )));
                }
            }
            tool_delete_forward(vault, &map)
        }
        other => Err(CoreError::InvalidInput(format!(
            "unknown forward action '{other}' (expected list, upsert, or delete)"
        ))),
    }
}

fn next_val(args: &[String], idx: &mut usize) -> CoreResult<String> {
    let flag = &args[*idx];
    let Some(val) = args.get(*idx + 1) else {
        return Err(CoreError::InvalidInput(format!(
            "flag '{flag}' requires a value"
        )));
    };
    *idx += 2;
    Ok(val.clone())
}

fn parse_u64_flag(flag: &str, raw: &str) -> CoreResult<u64> {
    raw.trim()
        .parse::<u64>()
        .map_err(|e| CoreError::InvalidInput(format!("invalid numeric value for '{flag}': {e}")))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("terratty-agent-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn mcp_stdio_end_to_end_manages_hosts_scripts_and_forwards() {
        let dir = TempTestDir::new();
        let db_path = dir.path().join("vault.db");
        let gui_vault = Vault::open(&db_path).expect("open gui vault");
        let initial_ver = gui_vault.data_version().expect("initial data_version");

        let mcp_vault = Vault::open(&db_path).expect("open mcp vault");
        let requests = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "upsert_host",
                    "arguments": {
                        "name": "cloud-node-01",
                        "hostname": "198.51.100.10",
                        "username": "ubuntu",
                        "os": "ubuntu",
                        "tag_color": "peach"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "upsert_script",
                    "arguments": {
                        "name": "Restart Systemd Unit",
                        "category": "Systemd",
                        "body": "sudo systemctl restart {{service}} && sudo systemctl status {{service}} --no-pager",
                        "auto_run": false
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "upsert_forward",
                    "arguments": {
                        "host": "cloud-node-01",
                        "name": "Grafana Local",
                        "kind": "local",
                        "bind_host": "127.0.0.1",
                        "bind_port": 13000,
                        "target_host": "127.0.0.1",
                        "target_port": 3000
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "vault_info",
                    "arguments": {}
                }
            }),
        ];

        let mut input = String::new();
        for req in &requests {
            input.push_str(&serde_json::to_string(req).expect("serialize req"));
            input.push('\n');
        }

        let mut output = Vec::new();
        handle_mcp_stream(&mcp_vault, dir.path(), Cursor::new(input), &mut output)
            .expect("handle_mcp_stream");

        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json response"))
            .collect();

        // Notification produces no response -> 6 responses for 7 messages.
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "terratty");
        assert!(
            lines[1]["result"]["tools"]
                .as_array()
                .expect("tools array")
                .len()
                >= 12
        );
        assert_eq!(lines[2]["result"]["isError"], false);
        assert_eq!(lines[3]["result"]["isError"], false);
        assert_eq!(lines[4]["result"]["isError"], false);

        // Verify cross-connection SQLite PRAGMA data_version incremented so GUI hot-reloads.
        let after_ver = gui_vault.data_version().expect("after data_version");
        assert_ne!(after_ver, initial_ver);

        let scripts = gui_vault.list_scripts().expect("list scripts");
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].params.len(), 1);
        assert_eq!(scripts[0].params[0].name, "service");

        let forwards = gui_vault.list_forwards().expect("list forwards");
        assert_eq!(forwards.len(), 1);
        assert_eq!(forwards[0].bind_port, 13000);
        assert_eq!(forwards[0].target_port, Some(3000));
    }

    #[test]
    fn cli_manages_scripts_hosts_and_forwards_cleanly() {
        let dir = TempTestDir::new();
        let base = dir.path().to_path_buf();

        let add_host = run_cli(
            &[
                "host".into(),
                "upsert".into(),
                "--name".into(),
                "edge-box".into(),
                "--hostname".into(),
                "198.51.100.20".into(),
                "--username".into(),
                "root".into(),
                "--os".into(),
                "openwrt".into(),
            ],
            base.clone(),
        )
        .expect("cli host upsert");
        let host_json: Value = serde_json::from_str(&add_host).expect("host json");
        assert_eq!(host_json["host"]["os"], "openwrt");

        let add_script = run_cli(
            &[
                "script".into(),
                "upsert".into(),
                "--name".into(),
                "Tail Logs".into(),
                "--category".into(),
                "Logs".into(),
                "--body".into(),
                "journalctl -u {{unit}} -n 100 -f".into(),
            ],
            base.clone(),
        )
        .expect("cli script upsert");
        let script_json: Value = serde_json::from_str(&add_script).expect("script json");
        assert_eq!(script_json["script"]["params"][0]["name"], "unit");

        let add_fwd = run_cli(
            &[
                "forward".into(),
                "upsert".into(),
                "--host".into(),
                "edge-box".into(),
                "--name".into(),
                "SOCKS5 Edge".into(),
                "--kind".into(),
                "socks5".into(),
                "--bind-port".into(),
                "10808".into(),
            ],
            base.clone(),
        )
        .expect("cli forward upsert");
        let fwd_json: Value = serde_json::from_str(&add_fwd).expect("fwd json");
        assert_eq!(fwd_json["forward"]["kind"], "dynamic_socks5");
        assert_eq!(fwd_json["forward"]["bind_port"], 10808);

        let info = run_cli(&["info".into()], base).expect("cli info");
        let info_json: Value = serde_json::from_str(&info).expect("info json");
        assert_eq!(info_json["counts"]["hosts"], 1);
        assert_eq!(info_json["counts"]["scripts"], 1);
        assert_eq!(info_json["counts"]["forwards"], 1);
    }

    #[test]
    fn mcp_config_snippet_formats_valid_json() {
        let raw = mcp_config_snippet(Path::new(
            "/Applications/TerraTTY.app/Contents/MacOS/terratty",
        ));
        let parsed: Value = serde_json::from_str(&raw).expect("valid snippet json");
        assert_eq!(
            parsed["mcpServers"]["terratty"]["command"],
            "/Applications/TerraTTY.app/Contents/MacOS/terratty"
        );
        assert_eq!(parsed["mcpServers"]["terratty"]["args"][0], "mcp");
    }
}
