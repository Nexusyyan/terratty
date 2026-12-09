#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// Use mimalloc for Rust heap allocations to curb small-slab fragmentation across
// long-lived terminal scrollback rows and high-frequency UI rendering frames.
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod assets;
mod chrome;
mod clipboard;
mod forward_view;
mod ipc;
mod modals;
mod monitor_view;
mod scripts_view;
mod session;
mod sftp_view;
mod ssh_progress;
mod ssh_progress_view;
mod state;
mod terminal_view;
mod theme;
mod vaults_view;
mod workspace;

use std::cell::RefCell;
use std::rc::Rc;

use gpui_kit::component::TitleBar;
use gpui_kit::{
    App, AppContext, KeyBinding, Menu, MenuItem, SystemMenuType, WeakEntity, WindowAppearance,
    WindowOptions, px, size,
};

use crate::assets::AppAssets;
use crate::ipc::{SingleInstanceServer, try_send_to_running_instance};
use crate::session::{WorkspaceSessionState, resolve_startup_window_bounds};
use crate::state::{AppState, CliOptions, resolve_launch_intent};
use crate::theme::apply_warm_theme;
use crate::workspace::WorkspaceView;

gpui_kit::actions!(terratty, [Quit]);

fn verify_engine_crates_linked() {
    assert!(terratty_ssh::crate_ready());
    assert!(terratty_sftp::crate_ready());
    assert!(terratty_forward::crate_ready());
    assert!(terratty_monitor::crate_ready());
    assert!(terratty_term::crate_ready());
}

#[cfg(all(target_os = "windows", not(debug_assertions)))]
fn attach_parent_console_if_needed() {
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const FILE_TYPE_UNKNOWN: u32 = 0;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> *mut std::ffi::c_void;
        fn GetFileType(h_file: *mut std::ffi::c_void) -> u32;
    }

    // Only attach to an interactive parent console when stdout is not already redirected
    // (preserves piped stdout for scripts and never spawns a new console window).
    unsafe {
        let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
        if stdout.is_null() || GetFileType(stdout) == FILE_TYPE_UNKNOWN {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(all(target_os = "windows", not(debug_assertions))))]
fn attach_parent_console_if_needed() {}

fn should_attach_parent_console(first_arg: Option<&str>) -> bool {
    matches!(
        first_arg,
        Some("--version" | "-V" | "--help" | "-h" | "cli")
    )
}

fn cli_help_text() -> String {
    format!(
        "TerraTTY {}\n\n\
Usage:\n  \
terratty [OPTIONS]\n  \
terratty cli <SUBCOMMAND>\n  \
terratty mcp [--data-dir <DIR>]\n\n\
Options:\n  \
--cwd <DIR>                 Open a new local terminal tab in DIR\n  \
--working-directory <DIR>   Alias for --cwd <DIR>\n  \
--admin, --elevated         Open the new local terminal tab with Administrator privileges (UAC)\n  \
--wsl[=<DISTRO>]            Open a new WSL terminal tab (default or named distro, Windows only)\n  \
--wsl-distro <DISTRO>       Open a new WSL terminal tab for the named distribution\n  \
--new-tab                   Open a new local terminal tab in the current directory\n  \
--new-window                Always open a new window instead of reusing a running instance\n  \
--open-panel <PANEL>        Open a panel or modal on launch (terminal, admin-terminal, wsl,\n                              \
terminal-scripts, sftp, forwards, scripts, monitor, known-hosts,\n                              \
settings, palette)\n  \
--theme <MODE>              Override theme (light, dark, system)\n  \
--locale <TAG>              Override UI locale (en, zh-CN)\n  \
--audit-data-dir <DIR>      Use an isolated vault and session directory\n  \
--demo-workspace            Launch with sample data in the active data directory\n  \
-V, --version               Print version information\n  \
-h, --help                  Print this help message",
        env!("CARGO_PKG_VERSION")
    )
}

fn maybe_run_headless_subcommand() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first()?.as_str();
    if should_attach_parent_console(Some(first)) {
        attach_parent_console_if_needed();
    }
    match first {
        "--version" | "-V" => {
            println!("TerraTTY {}", env!("CARGO_PKG_VERSION"));
            Some(0)
        }
        "--help" | "-h" => {
            println!("{}", cli_help_text());
            Some(0)
        }
        "mcp" => {
            let mut data_dir = terratty_core::default_vault_data_dir();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--data-dir" {
                    if let Some(val) = args.get(i + 1) {
                        data_dir = std::path::PathBuf::from(val);
                        i += 2;
                        continue;
                    }
                    eprintln!("error: --data-dir requires a path argument");
                    return Some(2);
                }
                i += 1;
            }
            match terratty_core::run_mcp_stdio(data_dir) {
                Ok(()) => Some(0),
                Err(err) => {
                    eprintln!("terratty mcp error: {err}");
                    Some(1)
                }
            }
        }
        "cli" => {
            let data_dir = terratty_core::default_vault_data_dir();
            match terratty_core::run_cli(&args[1..], data_dir) {
                Ok(out) => {
                    println!("{out}");
                    Some(0)
                }
                Err(err) => {
                    eprintln!("terratty cli error: {err}");
                    Some(1)
                }
            }
        }
        "elevated-pty" => {
            let mut spec_path: Option<std::path::PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--spec" {
                    if let Some(val) = args.get(i + 1) {
                        spec_path = Some(std::path::PathBuf::from(val));
                        i += 2;
                        continue;
                    }
                    return Some(2);
                }
                i += 1;
            }
            let Some(path) = spec_path else {
                return Some(2);
            };
            match terratty_pty::run_elevated_pty_helper(&path) {
                Ok(()) => Some(0),
                Err(_) => Some(1),
            }
        }
        _ => None,
    }
}

fn main() {
    if let Some(code) = maybe_run_headless_subcommand() {
        std::process::exit(code);
    }
    verify_engine_crates_linked();
    terratty_core::cleanup_stale_updater_files();
    let cli = CliOptions::parse_from_env();
    let caller_cwd = std::env::current_dir().ok();
    let launch_intent = resolve_launch_intent(&cli, caller_cwd.as_deref());
    let data_dir = cli.resolved_data_dir();

    // Hand off launch requests (`--cwd`, `--open-panel`, `--new-tab`, or bare focus) to an
    // already-running TerraTTY instance sharing the same data directory unless `--new-window`
    // or `--demo-workspace` is explicitly requested.
    if !cli.new_window
        && !cli.demo_workspace
        && try_send_to_running_instance(&data_dir, &launch_intent)
    {
        return;
    }

    let (ipc_server, ipc_rx) = if cli.demo_workspace {
        (None, None)
    } else {
        match SingleInstanceServer::bind(&data_dir) {
            Some((server, rx)) => (Some(server), Some(rx)),
            None => {
                // Retry once in case another instance finished binding concurrently.
                if !cli.new_window && try_send_to_running_instance(&data_dir, &launch_intent) {
                    return;
                }
                (None, None)
            }
        }
    };

    let initial_state = AppState::initialize_with_intent(&cli, launch_intent)
        .expect("failed to initialize terratty state");
    let initial_theme_mode = initial_state.settings.theme;
    let restored_session =
        if !initial_state.demo_workspace && initial_state.settings.restore_session {
            WorkspaceSessionState::load(&initial_state.data_dir)
        } else {
            None
        };

    gpui_kit::application()
        .with_assets(AppAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);
            crate::terminal_view::bind_terminal_keys(cx);

            let system_dark = matches!(
                cx.window_appearance(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            );
            apply_warm_theme(initial_theme_mode, system_dark, cx);

            let window_bounds = resolve_startup_window_bounds(
                restored_session.as_ref().and_then(|s| s.window.as_ref()),
                cx,
            );
            let mut titlebar = TitleBar::title_bar_options();
            titlebar.title = Some("TerraTTY".into());
            #[cfg(target_os = "macos")]
            {
                // Vertically center native 16px macOS traffic-light controls inside our 42px tab bar.
                titlebar.traffic_light_position = Some(gpui_kit::point(px(14.0), px(13.0)));
            }
            let options = WindowOptions {
                window_bounds: Some(window_bounds),
                window_min_size: Some(size(px(960.0), px(620.0))),
                titlebar: Some(titlebar),
                ..TitleBar::window_options()
            };

            let app_state = cx.new(|_| initial_state);
            let workspace_slot: Rc<RefCell<Option<WeakEntity<WorkspaceView>>>> =
                Rc::new(RefCell::new(None));

            let app_state_for_quit = app_state.clone();
            let workspace_for_quit = workspace_slot.clone();
            cx.on_action(move |_: &Quit, cx| {
                if let Some(weak) = workspace_for_quit.borrow().as_ref() {
                    let _ = weak.update(cx, |view, cx| {
                        view.persist_session_now(None, cx);
                        view.shutdown_ipc();
                    });
                }
                app_state_for_quit.read(cx).stop_all_forwards_blocking();
                cx.quit();
            });
            // Bind Cmd+Q before registering menus so macOS attaches the Command+Q key equivalent
            // to the native "Quit TerraTTY" menu item and dispatches Quit from any focused view.
            cx.bind_keys([KeyBinding::new("cmd-q", Quit, None)]);
            cx.set_menus(vec![Menu::new("TerraTTY").items([
                MenuItem::os_submenu("Services", SystemMenuType::Services),
                MenuItem::separator(),
                MenuItem::action("Quit TerraTTY", Quit),
            ])]);
            let app_state_for_shutdown = app_state.clone();
            let workspace_for_shutdown = workspace_slot.clone();
            let _quit_sub = cx.on_app_quit(move |cx| {
                if let Some(weak) = workspace_for_shutdown.borrow().as_ref() {
                    let _ = weak.update(cx, |view, cx| {
                        view.persist_session_now(None, cx);
                        view.shutdown_ipc();
                    });
                }
                let manager =
                    std::sync::Arc::clone(&app_state_for_shutdown.read(cx).forward_manager);
                async move {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    terratty_core::SharedRuntime::global().spawn(async move {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            manager.stop_all(),
                        )
                        .await;
                        let _ = tx.send(());
                    });
                    let _ = rx.await;
                }
            });
            std::mem::forget(_quit_sub);

            let workspace_for_open = workspace_slot.clone();
            let _ = gpui_kit::open_window(options, cx, move |window, cx| {
                let view = cx.new(|cx| {
                    WorkspaceView::new(
                        app_state.clone(),
                        restored_session,
                        ipc_server,
                        ipc_rx,
                        window,
                        cx,
                    )
                });
                *workspace_for_open.borrow_mut() = Some(view.downgrade());
                view
            });
            cx.activate(true);
        });
}

#[cfg(test)]
mod tests {
    use super::should_attach_parent_console;

    #[test]
    fn console_attachment_is_limited_to_interactive_cli_subcommands() {
        assert!(should_attach_parent_console(Some("--version")));
        assert!(should_attach_parent_console(Some("-V")));
        assert!(should_attach_parent_console(Some("--help")));
        assert!(should_attach_parent_console(Some("-h")));
        assert!(should_attach_parent_console(Some("cli")));

        // GUI launches and piped/headless helpers must never attach or open a console.
        assert!(!should_attach_parent_console(None));
        assert!(!should_attach_parent_console(Some("mcp")));
        assert!(!should_attach_parent_console(Some("elevated-pty")));
        assert!(!should_attach_parent_console(Some("--demo-workspace")));
        assert!(!should_attach_parent_console(Some("--theme")));
        assert!(!should_attach_parent_console(Some("--cwd")));
        assert!(!should_attach_parent_console(Some("--working-directory")));
        assert!(!should_attach_parent_console(Some("--admin")));
        assert!(!should_attach_parent_console(Some("--elevated")));
        assert!(!should_attach_parent_console(Some("--wsl")));
        assert!(!should_attach_parent_console(Some("--wsl-distro")));
        assert!(!should_attach_parent_console(Some("--new-tab")));
        assert!(!should_attach_parent_console(Some("--new-window")));
        assert!(!should_attach_parent_console(Some("--open-panel")));
    }
}
