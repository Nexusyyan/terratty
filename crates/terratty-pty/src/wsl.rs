use std::path::{Path, PathBuf};

use crate::PtyConfig;

/// Registered Windows Subsystem for Linux (WSL) distribution detected on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistro {
    pub name: String,
    pub is_default: bool,
    pub version: u32,
}

/// Returns `true` for internal container runtime helper distributions that are not
/// interactive user shells (matching Windows Terminal's dynamic WSL profile filter).
pub fn is_ignored_wsl_distro(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower == "docker-desktop"
        || lower == "docker-desktop-data"
        || lower == "rancher-desktop-data"
}

/// Locate `wsl.exe` on Windows without spawning any subprocesses.
pub fn wsl_exe_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(sys_root) =
            std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        {
            let candidate = PathBuf::from(sys_root).join("System32").join("wsl.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join("wsl.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Detect installed interactive WSL distributions on this machine.
///
/// On Windows this reads `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` directly via
/// Win32 Registry APIs (<1 ms, zero subprocesses, zero console flash, and never boots a stopped
/// WSL2 VM). Returns an empty list on non-Windows platforms or machines without WSL installed.
pub fn detect_wsl_distros() -> Vec<WslDistro> {
    #[cfg(windows)]
    {
        if wsl_exe_path().is_none() {
            return Vec::new();
        }
        detect_wsl_distros_from_registry()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Build a [`PtyConfig`] that launches an interactive WSL shell via `wsl.exe`.
///
/// - When `distro` is `Some`, passes `-d <distro>`.
/// - When `cwd` is `Some` and either a POSIX path (`/...`, `~`, `~/...`) or an existing local
///   directory (including `\\wsl.localhost\...` UNC paths), passes `--cd <cwd>`.
/// - When `cwd` is omitted or no longer exists locally, passes `--cd ~` so the shell opens in
///   the Linux user's home directory rather than inheriting the Windows app install directory.
pub fn build_wsl_pty_config(
    distro: Option<&str>,
    cwd: Option<&str>,
    cols: u16,
    rows: u16,
) -> PtyConfig {
    let shell = wsl_exe_path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wsl.exe".to_string());

    let mut args = Vec::with_capacity(4);
    if let Some(name) = distro.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-d".to_string());
        args.push(name.to_string());
    }

    let cd_target = resolve_wsl_cd_target(cwd);
    args.push("--cd".to_string());
    args.push(cd_target);

    PtyConfig {
        shell: Some(shell),
        args,
        cwd: None,
        cols,
        rows,
        ..PtyConfig::default()
    }
}

fn resolve_wsl_cd_target(cwd: Option<&str>) -> String {
    let Some(raw) = cwd.map(str::trim).filter(|s| !s.is_empty()) else {
        return "~".to_string();
    };
    if raw == "~" || raw.starts_with("~/") || raw.starts_with('/') {
        return raw.to_string();
    }
    if Path::new(raw).is_dir() {
        return raw.to_string();
    }
    "~".to_string()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn finalize_distro_list(mut distros: Vec<WslDistro>) -> Vec<WslDistro> {
    distros.retain(|d| !is_ignored_wsl_distro(&d.name));
    distros.sort_by(|a, b| {
        b.is_default.cmp(&a.is_default).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    distros
}

#[cfg(windows)]
fn detect_wsl_distros_from_registry() -> Vec<WslDistro> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
        RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    };

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_string(key: HKEY, value_name: &str) -> Option<String> {
        let wide_name = to_wide_nul(value_name);
        let mut reg_type: u32 = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: Querying size of a value from an open read-only registry handle.
        let status = unsafe {
            RegQueryValueExW(
                key,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if status != ERROR_SUCCESS
            || byte_len < 2
            || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
        {
            return None;
        }
        let u16_len = (byte_len as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual_bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` is allocated to at least `actual_bytes` bytes.
        let status = unsafe {
            RegQueryValueExW(
                key,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut actual_bytes,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let valid_u16 = (actual_bytes as usize / 2).min(buf.len());
        let slice = &buf[..valid_u16];
        let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let text = String::from_utf16_lossy(&slice[..trimmed_len])
            .trim()
            .to_string();
        if text.is_empty() { None } else { Some(text) }
    }

    fn read_reg_dword(key: HKEY, value_name: &str) -> Option<u32> {
        let wide_name = to_wide_nul(value_name);
        let mut reg_type: u32 = 0;
        let mut data: u32 = 0;
        let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
        // SAFETY: Reading a 4-byte DWORD value into stack `data`.
        let status = unsafe {
            RegQueryValueExW(
                key,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                (&mut data as *mut u32).cast::<u8>(),
                &mut byte_len,
            )
        };
        if status == ERROR_SUCCESS && reg_type == REG_DWORD && byte_len == 4 {
            Some(data)
        } else {
            None
        }
    }

    let root_path = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Lxss");
    let mut lxss_key: HKEY = std::ptr::null_mut();
    // SAFETY: Opening read-only HKCU Lxss key.
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            root_path.as_ptr(),
            0,
            KEY_READ,
            &mut lxss_key,
        )
    };
    if open_rc != ERROR_SUCCESS || lxss_key.is_null() {
        return Vec::new();
    }

    let default_guid = read_reg_string(lxss_key, "DefaultDistribution");
    let mut distros = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len: u32 = name_buf.len() as u32;
        // SAFETY: Enumerating subkeys of an open read-only registry handle.
        let enum_rc = unsafe {
            RegEnumKeyExW(
                lxss_key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if enum_rc != ERROR_SUCCESS {
            break;
        }
        index += 1;

        let subkey_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let wide_subkey = to_wide_nul(&subkey_name);
        let mut sub_key: HKEY = std::ptr::null_mut();
        // SAFETY: Opening enumerated child subkey read-only.
        let sub_rc =
            unsafe { RegOpenKeyExW(lxss_key, wide_subkey.as_ptr(), 0, KEY_READ, &mut sub_key) };
        if sub_rc != ERROR_SUCCESS || sub_key.is_null() {
            continue;
        }

        // State == 1 means installed; skip incomplete or uninstalling entries when State is set.
        let installed = read_reg_dword(sub_key, "State").is_none_or(|state| state == 1);
        if installed && let Some(name) = read_reg_string(sub_key, "DistributionName") {
            let version = read_reg_dword(sub_key, "Version").unwrap_or(2);
            let is_default = default_guid
                .as_deref()
                .is_some_and(|def| def.eq_ignore_ascii_case(&subkey_name));
            distros.push(WslDistro {
                name,
                is_default,
                version,
            });
        }

        // SAFETY: Closing valid subkey handle.
        unsafe {
            let _ = RegCloseKey(sub_key);
        }
    }

    // SAFETY: Closing valid Lxss root handle.
    unsafe {
        let _ = RegCloseKey(lxss_key);
    }

    finalize_distro_list(distros)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_internal_container_distros_and_sorts_default_first() {
        let input = vec![
            WslDistro {
                name: "docker-desktop".to_string(),
                is_default: false,
                version: 2,
            },
            WslDistro {
                name: "docker-desktop-data".to_string(),
                is_default: false,
                version: 2,
            },
            WslDistro {
                name: "Debian".to_string(),
                is_default: false,
                version: 2,
            },
            WslDistro {
                name: "Ubuntu".to_string(),
                is_default: true,
                version: 2,
            },
            WslDistro {
                name: "Arch".to_string(),
                is_default: false,
                version: 2,
            },
        ];

        let sorted = finalize_distro_list(input);
        let names: Vec<&str> = sorted.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["Ubuntu", "Arch", "Debian"]);
        assert!(sorted[0].is_default);
    }

    #[test]
    fn builds_wsl_pty_config_for_home_posix_and_existing_windows_dirs() {
        let default_cfg = build_wsl_pty_config(None, None, 100, 30);
        assert_eq!(default_cfg.args, vec!["--cd", "~"]);
        assert_eq!(default_cfg.cwd, None);

        let posix_cfg = build_wsl_pty_config(Some("Ubuntu"), Some("/var/log"), 100, 30);
        assert_eq!(posix_cfg.args, vec!["-d", "Ubuntu", "--cd", "/var/log"]);

        let temp_dir =
            std::env::temp_dir().join(format!("terratty-wsl-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let temp_str = temp_dir.to_string_lossy().into_owned();
        let win_cfg = build_wsl_pty_config(Some("Ubuntu"), Some(&temp_str), 100, 30);
        assert_eq!(win_cfg.args, vec!["-d", "Ubuntu", "--cd", &temp_str]);

        let missing = temp_dir.join("missing-subdir");
        let fallback_cfg =
            build_wsl_pty_config(Some("Ubuntu"), Some(&missing.to_string_lossy()), 100, 30);
        assert_eq!(fallback_cfg.args, vec!["-d", "Ubuntu", "--cd", "~"]);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(windows)]
    #[test]
    fn spawns_real_wsl_shell_in_requested_directory_when_installed() {
        use std::time::{Duration, Instant};

        use crate::{LocalPty, PtyEvent};

        let distros = detect_wsl_distros();
        if distros.is_empty() {
            return;
        }
        let distro = distros[0].name.clone();
        let cfg = build_wsl_pty_config(Some(&distro), Some("/tmp"), 100, 24);
        let (pty, mut rx) = LocalPty::spawn(cfg).expect("spawn real wsl pty");

        let expected = "TT_WSL_PWD=/tmp";
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut collected = String::new();
        let mut dsr_cursor = 0usize;
        let mut sent_pwd = false;
        let start = Instant::now();
        while Instant::now() < deadline {
            if !sent_pwd && start.elapsed() > Duration::from_millis(500) {
                let _ = pty.write(b"printf 'TT_WSL_PWD=%s\\n' \"$PWD\"\r");
                sent_pwd = true;
            }
            match rx.try_recv() {
                Ok(PtyEvent::Output(bytes)) => {
                    collected.push_str(&String::from_utf8_lossy(&bytes));
                    while let Some(rel) = collected[dsr_cursor..].find("\x1b[6n") {
                        dsr_cursor += rel + 4;
                        let _ = pty.write(b"\x1b[1;1R");
                    }
                    if collected.contains(expected) {
                        break;
                    }
                }
                Ok(PtyEvent::Exit(_)) | Ok(PtyEvent::Error(_)) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        assert!(
            collected.contains(expected),
            "expected WSL shell PWD marker {expected:?}, got: {collected:?}"
        );
        let _ = pty.kill();
    }
}
