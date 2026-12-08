use std::fs;
use std::path::{Path, PathBuf};

use gpui_kit::{App, Bounds, Pixels, WindowBounds, point, px, size};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SESSION_SCHEMA_VERSION: u32 = 1;
const SESSION_FILENAME: &str = "session_state.json";
const DEFAULT_WINDOW_WIDTH: f32 = 1360.0;
const DEFAULT_WINDOW_HEIGHT: f32 = 840.0;
const MIN_WINDOW_WIDTH: f32 = 960.0;
const MIN_WINDOW_HEIGHT: f32 = 620.0;
const MAX_RESTORED_TABS: usize = 16;
const MAX_RESTORED_PANES_PER_TAB: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedWindowMode {
    Windowed,
    Maximized,
    Fullscreen,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedWindowGeometry {
    pub mode: SavedWindowMode,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl SavedWindowGeometry {
    pub fn from_window_bounds(bounds: WindowBounds) -> Self {
        let (mode, rect) = match bounds {
            WindowBounds::Windowed(r) => (SavedWindowMode::Windowed, r),
            WindowBounds::Maximized(r) => (SavedWindowMode::Maximized, r),
            WindowBounds::Fullscreen(r) => (SavedWindowMode::Fullscreen, r),
        };
        Self {
            mode,
            x: f32::from(rect.origin.x),
            y: f32::from(rect.origin.y),
            width: f32::from(rect.size.width).max(MIN_WINDOW_WIDTH),
            height: f32::from(rect.size.height).max(MIN_WINDOW_HEIGHT),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedActiveSurface {
    #[default]
    Vaults,
    Sftp,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedVaultSection {
    #[default]
    Hosts,
    Monitor,
    Forwards,
    Scripts,
    KnownHosts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedSplitAxis {
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SavedTerminalPane {
    Local {
        #[serde(default)]
        elevated: bool,
        #[serde(default)]
        cwd: Option<String>,
    },
    Wsl {
        #[serde(default)]
        distro: Option<String>,
        #[serde(default)]
        cwd: Option<String>,
    },
    Ssh {
        host_id: Uuid,
        #[serde(default)]
        cwd: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedTerminalTab {
    pub panes: Vec<SavedTerminalPane>,
    #[serde(default)]
    pub split_axis: Option<SavedSplitAxis>,
}

/// Persisted workspace memory: window placement/state, active view, open terminal tabs
/// in exact tab-bar order, split layout, and tracked working directories.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceSessionState {
    pub schema_version: u32,
    #[serde(default)]
    pub window: Option<SavedWindowGeometry>,
    #[serde(default)]
    pub active_surface: SavedActiveSurface,
    #[serde(default)]
    pub vault_section: SavedVaultSection,
    #[serde(default)]
    pub active_terminal_index: Option<usize>,
    #[serde(default)]
    pub terminal_tabs: Vec<SavedTerminalTab>,
    #[serde(default)]
    pub term_scripts_drawer_open: bool,
}

impl Default for WorkspaceSessionState {
    fn default() -> Self {
        Self {
            schema_version: SESSION_SCHEMA_VERSION,
            window: None,
            active_surface: SavedActiveSurface::Vaults,
            vault_section: SavedVaultSection::Hosts,
            active_terminal_index: None,
            terminal_tabs: Vec::new(),
            term_scripts_drawer_open: false,
        }
    }
}

impl WorkspaceSessionState {
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join(SESSION_FILENAME)
    }

    pub fn load(data_dir: &Path) -> Option<Self> {
        let path = Self::file_path(data_dir);
        let raw = fs::read_to_string(path).ok()?;
        let mut parsed: Self = serde_json::from_str(&raw).ok()?;
        if parsed.schema_version != SESSION_SCHEMA_VERSION {
            return None;
        }
        parsed.sanitize();
        Some(parsed)
    }

    pub fn save_atomic(&self, data_dir: &Path) -> std::io::Result<()> {
        let mut clean = self.clone();
        clean.schema_version = SESSION_SCHEMA_VERSION;
        clean.sanitize();

        fs::create_dir_all(data_dir)?;
        let path = Self::file_path(data_dir);
        let tmp_path = data_dir.join(format!("{SESSION_FILENAME}.tmp"));
        let json = serde_json::to_string_pretty(&clean)
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, &path)?;
        Ok(())
    }

    fn sanitize(&mut self) {
        self.terminal_tabs.truncate(MAX_RESTORED_TABS);
        for tab in &mut self.terminal_tabs {
            tab.panes.truncate(MAX_RESTORED_PANES_PER_TAB);
        }
        self.terminal_tabs.retain(|t| !t.panes.is_empty());
        if let Some(idx) = self.active_terminal_index
            && idx >= self.terminal_tabs.len()
        {
            self.active_terminal_index = self.terminal_tabs.len().checked_sub(1);
        }
    }
}

/// Resolve startup `WindowBounds` from saved window geometry while guarding against
/// disconnected monitors or invalid/tiny dimensions.
pub fn resolve_startup_window_bounds(
    saved: Option<&SavedWindowGeometry>,
    cx: &App,
) -> WindowBounds {
    let display_rects: Vec<(f32, f32, f32, f32)> = cx
        .displays()
        .into_iter()
        .map(|d| {
            let b = d.bounds();
            (
                f32::from(b.origin.x),
                f32::from(b.origin.y),
                f32::from(b.size.width),
                f32::from(b.size.height),
            )
        })
        .collect();

    if let Some(geom) = saved
        && let Some((mode, x, y, w, h)) = validate_window_geometry(geom, &display_rects)
    {
        let rect: Bounds<Pixels> = Bounds::new(point(px(x), px(y)), size(px(w), px(h)));
        return match mode {
            SavedWindowMode::Windowed => WindowBounds::Windowed(rect),
            SavedWindowMode::Maximized => WindowBounds::Maximized(rect),
            SavedWindowMode::Fullscreen => WindowBounds::Fullscreen(rect),
        };
    }

    let bounds = Bounds::centered(
        None,
        size(px(DEFAULT_WINDOW_WIDTH), px(DEFAULT_WINDOW_HEIGHT)),
        cx,
    );
    WindowBounds::Windowed(bounds)
}

fn validate_window_geometry(
    geom: &SavedWindowGeometry,
    displays: &[(f32, f32, f32, f32)],
) -> Option<(SavedWindowMode, f32, f32, f32, f32)> {
    if !geom.x.is_finite()
        || !geom.y.is_finite()
        || !geom.width.is_finite()
        || !geom.height.is_finite()
    {
        return None;
    }
    let width = geom.width.clamp(MIN_WINDOW_WIDTH, 7680.0);
    let height = geom.height.clamp(MIN_WINDOW_HEIGHT, 4320.0);
    let x = geom.x;
    let y = geom.y;

    if displays.is_empty() {
        return Some((geom.mode, x, y, width, height));
    }

    // Ensure at least a 160x100 title/content region overlaps a currently attached display.
    let visible_on_any = displays.iter().any(|&(dx, dy, dw, dh)| {
        let overlap_w = (x + width).min(dx + dw) - x.max(dx);
        let overlap_h = (y + height).min(dy + dh) - y.max(dy);
        overlap_w >= 160.0 && overlap_h >= 100.0
    });

    if visible_on_any {
        return Some((geom.mode, x, y, width, height));
    }

    // Monitor was unplugged: re-center on primary display while preserving user's mode & size.
    let (dx, dy, dw, dh) = displays[0];
    let clamped_w = width.min(dw.max(MIN_WINDOW_WIDTH));
    let clamped_h = height.min(dh.max(MIN_WINDOW_HEIGHT));
    let cx = dx + ((dw - clamped_w) * 0.5).max(0.0);
    let cy = dy + ((dh - clamped_h) * 0.5).max(0.0);
    Some((geom.mode, cx, cy, clamped_w, clamped_h))
}

/// Build a safe POSIX `cd` command for restoring or duplicating an SSH terminal's working directory.
///
/// Accepts clean absolute POSIX paths (starting with `/`) and home-relative POSIX paths
/// (`~/...`, common in default Linux shell window titles) without control chars so non-POSIX
/// targets (Windows SSH, network devices) or malformed strings are skipped safely.
pub fn build_posix_ssh_cd_command(cwd: &str) -> Option<String> {
    let trimmed = cwd.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "~" {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    if let Some(rel) = trimmed.strip_prefix("~/") {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() {
            return None;
        }
        let escaped = rel.replace('\'', "'\\''");
        return Some(format!("cd -- \"$HOME\"/'{escaped}'\r"));
    }
    if !trimmed.starts_with('/') {
        return None;
    }
    let escaped = trimmed.replace('\'', "'\\''");
    Some(format!("cd -- '{escaped}'\r"))
}

/// Short display formatter for showing the current working directory in the terminal status bar.
pub fn compact_cwd_display(cwd: &str, max_chars: usize) -> String {
    let trimmed = cwd.trim();
    let count = trimmed.chars().count();
    if count <= max_chars || max_chars < 8 {
        return trimmed.to_string();
    }
    let keep = max_chars - 3;
    let tail: String = trimmed.chars().skip(count - keep).collect();
    format!("...{tail}")
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{
        SESSION_SCHEMA_VERSION, SavedActiveSurface, SavedSplitAxis, SavedTerminalPane,
        SavedTerminalTab, SavedVaultSection, SavedWindowGeometry, SavedWindowMode,
        WorkspaceSessionState, build_posix_ssh_cd_command, compact_cwd_display,
        validate_window_geometry,
    };

    #[test]
    fn roundtrips_workspace_session_atomically_on_disk() {
        let dir = std::env::temp_dir().join(format!("terratty-sess-test-{}", Uuid::new_v4()));
        let host_id = Uuid::new_v4();
        let state = WorkspaceSessionState {
            schema_version: SESSION_SCHEMA_VERSION,
            window: Some(SavedWindowGeometry {
                mode: SavedWindowMode::Maximized,
                x: 120.0,
                y: 80.0,
                width: 1440.0,
                height: 900.0,
            }),
            active_surface: SavedActiveSurface::Terminal,
            vault_section: SavedVaultSection::Forwards,
            active_terminal_index: Some(1),
            terminal_tabs: vec![
                SavedTerminalTab {
                    panes: vec![SavedTerminalPane::Local {
                        elevated: false,
                        cwd: Some(r"C:\Users\demo\Desktop".to_string()),
                    }],
                    split_axis: None,
                },
                SavedTerminalTab {
                    panes: vec![
                        SavedTerminalPane::Ssh {
                            host_id,
                            cwd: Some("/var/log/nginx".to_string()),
                        },
                        SavedTerminalPane::Local {
                            elevated: true,
                            cwd: Some(r"D:\Projects".to_string()),
                        },
                        SavedTerminalPane::Wsl {
                            distro: Some("Ubuntu".to_string()),
                            cwd: Some("/home/dev/app".to_string()),
                        },
                    ],
                    split_axis: Some(SavedSplitAxis::Horizontal),
                },
            ],
            term_scripts_drawer_open: true,
        };

        state.save_atomic(&dir).expect("save session state");
        let loaded = WorkspaceSessionState::load(&dir).expect("load session state");
        assert_eq!(loaded, state);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clamps_offscreen_window_geometry_back_onto_primary_display() {
        let primary = vec![(0.0, 0.0, 1920.0, 1080.0)];

        let on_screen = SavedWindowGeometry {
            mode: SavedWindowMode::Windowed,
            x: 100.0,
            y: 80.0,
            width: 1280.0,
            height: 760.0,
        };
        assert_eq!(
            validate_window_geometry(&on_screen, &primary),
            Some((SavedWindowMode::Windowed, 100.0, 80.0, 1280.0, 760.0))
        );

        let unplugged_second_monitor = SavedWindowGeometry {
            mode: SavedWindowMode::Maximized,
            x: 2560.0,
            y: 100.0,
            width: 1400.0,
            height: 860.0,
        };
        let resolved =
            validate_window_geometry(&unplugged_second_monitor, &primary).expect("re-centered");
        assert_eq!(resolved.0, SavedWindowMode::Maximized);
        assert!(resolved.1 >= 0.0 && resolved.1 + resolved.3 <= 1920.0);
        assert!(resolved.2 >= 0.0 && resolved.2 + resolved.4 <= 1080.0);
    }

    #[test]
    fn builds_safe_posix_ssh_cd_commands_and_rejects_unsafe_paths() {
        assert_eq!(
            build_posix_ssh_cd_command("/Users/dev/my 'app'"),
            Some("cd -- '/Users/dev/my '\\''app'\\'''\r".to_string())
        );
        assert_eq!(
            build_posix_ssh_cd_command("~/my 'proj'/app"),
            Some("cd -- \"$HOME\"/'my '\\''proj'\\''/app'\r".to_string())
        );
        assert_eq!(build_posix_ssh_cd_command("/"), None);
        assert_eq!(build_posix_ssh_cd_command("~"), None);
        assert_eq!(build_posix_ssh_cd_command("~/"), None);
        assert_eq!(build_posix_ssh_cd_command(r"C:\Users\demo"), None);
        assert_eq!(build_posix_ssh_cd_command("/tmp\nrm -rf /"), None);
        assert_eq!(build_posix_ssh_cd_command("~/app\nid"), None);
    }

    #[test]
    fn compacts_long_cwd_display_cleanly() {
        assert_eq!(compact_cwd_display("/var/log", 24), "/var/log");
        assert_eq!(
            compact_cwd_display("/Users/developer/workspace/projects/terratty", 20),
            "...projects/terratty"
        );
    }
}
