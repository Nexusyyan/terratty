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
use std::path::PathBuf;
use std::rc::Rc;

use clap::{Parser, Subcommand};
use gpui_kit::component::TitleBar;
use gpui_kit::{
    App, AppContext, KeyBinding, Menu, MenuItem, SystemMenuType, WeakEntity, WindowAppearance,
    WindowOptions, px, size,
};
use serde_json::json;
use terratty_core::{
    ActionSource, AiCore, AppResult, CliStructuredOutput, DebugBundleArgs, DeleteForwardArgs,
    DeleteHostArgs, DeleteScriptArgs, ListForwardsArgs, ListHostsArgs, ListScriptsArgs,
    ListShortcutsArgs, ResetShortcutsArgs, SetShortcutArgs, TailLogsArgs, UpsertForwardArgs,
    UpsertGroupArgs, UpsertHostArgs, UpsertScriptArgs, init_logging, mcp_config_snippet,
    profile_log_dir, resolve_profile_dir, run_cli_structured, run_mcp_stdio,
};

use crate::assets::AppAssets;
use crate::ipc::{SingleInstanceServer, try_send_to_running_instance};
use crate::session::{WorkspaceSessionState, resolve_startup_window_bounds};
use crate::state::{AppState, CliOptions, resolve_launch_intent};
use crate::theme::apply_warm_theme;
use crate::workspace::WorkspaceView;

gpui_kit::actions!(terratty, [Quit]);

#[derive(Parser)]
#[command(
    name = "terratty",
    version,
    about = "TerraTTY -- Pure-Rust GPU SSH, SFTP & Local Terminal Workspace"
)]
struct AppCli {
    /// Emit a single machine-readable JSON envelope on stdout.
    #[arg(long, global = true)]
    json: bool,

    /// Isolated profile directory (vault, settings, logs, IPC). Never touch real user data in tests.
    #[arg(
        long,
        global = true,
        env = "TERRATTY_PROFILE",
        aliases = ["data-dir", "audit-data-dir"]
    )]
    profile: Option<PathBuf>,

    /// Open a new local terminal tab in DIR.
    #[arg(long, alias = "working-directory")]
    cwd: Option<PathBuf>,

    /// Open the new local terminal tab with Administrator privileges (UAC).
    #[arg(long, alias = "elevated")]
    admin: bool,

    /// Open a new WSL terminal tab (default or named distro via --wsl=<DISTRO>, Windows only).
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "")]
    wsl: Option<String>,

    /// Open a new WSL terminal tab for the named distribution.
    #[arg(long = "wsl-distro")]
    wsl_distro: Option<String>,

    /// Open a new local terminal tab in the current directory.
    #[arg(long = "new-tab", alias = "new-terminal")]
    new_tab: bool,

    /// Always open a new window instead of reusing a running instance.
    #[arg(long = "new-window")]
    new_window: bool,

    /// Open a panel or modal on launch.
    #[arg(long = "open-panel")]
    open_panel: Option<String>,

    /// Override UI theme (light, dark, system).
    #[arg(long)]
    theme: Option<String>,

    /// Override UI locale (en, zh-CN).
    #[arg(long)]
    locale: Option<String>,

    /// Launch with sample data in the active profile directory.
    #[arg(long = "demo-workspace")]
    demo_workspace: bool,

    #[command(subcommand)]
    command: Option<TopCommand>,
}

#[derive(Subcommand)]
enum TopCommand {
    /// Run read-only self-diagnostics with remediation hints.
    Doctor,
    /// Return a read-only runtime state snapshot (redacted).
    Status,
    /// Tail structured JSONL logs from the active profile.
    Logs(TailLogsArgs),
    /// Export a redacted offline diagnostic bundle ZIP.
    #[command(name = "debug-bundle")]
    DebugBundle(DebugBundleArgs),
    /// Serve official MCP over stdio (stdout is reserved for protocol frames).
    Mcp {
        /// Print a ready-to-paste MCP client config JSON and exit.
        #[arg(long = "print-config")]
        print_config: bool,
    },
    /// Manage saved SSH hosts.
    #[command(alias = "hosts")]
    Host {
        #[command(subcommand)]
        action: HostAction,
    },
    /// Manage saved host groups.
    #[command(alias = "groups")]
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },
    /// Manage saved Quick Scripts.
    #[command(alias = "scripts")]
    Script {
        #[command(subcommand)]
        action: ScriptAction,
    },
    /// Manage saved SSH port-forwarding rules (-L/-R/-D).
    #[command(aliases = ["forwards", "tunnel", "tunnels"])]
    Forward {
        #[command(subcommand)]
        action: ForwardAction,
    },
    /// Inspect trusted SSH server host keys stored in the vault.
    #[command(name = "known-hosts", alias = "known_hosts")]
    KnownHosts {
        #[command(subcommand)]
        action: Option<KnownHostsAction>,
    },
    /// Inspect, customize, swap, or reset keyboard shortcuts.
    #[command(aliases = ["shortcut", "keybindings", "keys"])]
    Shortcuts {
        #[command(subcommand)]
        action: Option<ShortcutsAction>,
    },
    /// Backward-compatible legacy headless CLI namespace (`terratty cli ...`).
    Cli {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Internal elevated PTY helper process.
    #[command(name = "elevated-pty", hide = true)]
    ElevatedPty {
        #[arg(long)]
        spec: PathBuf,
    },
}

#[derive(Subcommand)]
enum HostAction {
    List(ListHostsArgs),
    #[command(aliases = ["add", "set"])]
    Upsert(Box<UpsertHostArgs>),
    #[command(alias = "rm")]
    Delete(DeleteHostArgs),
}

#[derive(Subcommand)]
enum GroupAction {
    List,
    #[command(alias = "add")]
    Upsert(UpsertGroupArgs),
}

#[derive(Subcommand)]
enum ScriptAction {
    List(ListScriptsArgs),
    #[command(aliases = ["add", "set"])]
    Upsert(UpsertScriptArgs),
    #[command(alias = "rm")]
    Delete(DeleteScriptArgs),
}

#[derive(Subcommand)]
enum ForwardAction {
    List(ListForwardsArgs),
    #[command(aliases = ["add", "set"])]
    Upsert(UpsertForwardArgs),
    #[command(alias = "rm")]
    Delete(DeleteForwardArgs),
}

#[derive(Subcommand)]
enum KnownHostsAction {
    List,
}

#[derive(Subcommand)]
enum ShortcutsAction {
    List(ListShortcutsArgs),
    Set(SetShortcutArgs),
    Reset(ResetShortcutsArgs),
}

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
        Some(
            "--version"
                | "-V"
                | "--help"
                | "-h"
                | "cli"
                | "doctor"
                | "status"
                | "logs"
                | "debug-bundle"
                | "host"
                | "hosts"
                | "group"
                | "groups"
                | "script"
                | "scripts"
                | "forward"
                | "forwards"
                | "tunnel"
                | "tunnels"
                | "known-hosts"
                | "known_hosts"
                | "shortcuts"
                | "shortcut"
                | "keybindings"
                | "keys"
        )
    )
}

fn should_attach_parent_console_args(args: &[String]) -> bool {
    let has_mcp = args.iter().any(|a| a == "mcp");
    let has_print_config = args.iter().any(|a| a == "--print-config");
    if has_mcp {
        return has_print_config;
    }
    if args.iter().any(|a| a == "elevated-pty") {
        return false;
    }
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "--profile" | "--data-dir" | "--audit-data-dir") {
            i += 2;
            continue;
        }
        if a == "--json"
            || a.starts_with("--profile=")
            || a.starts_with("--data-dir=")
            || a.starts_with("--audit-data-dir=")
        {
            i += 1;
            continue;
        }
        return should_attach_parent_console(Some(a));
    }
    false
}

fn emit_result(json_mode: bool, result: AppResult) -> i32 {
    match result {
        Ok(data) => {
            let out = if json_mode {
                json!({ "ok": true, "data": data })
            } else {
                data
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&err.to_json()).unwrap_or_default()
                );
            } else {
                eprintln!("error [{}]: {}\nhint: {}", err.code, err.message, err.hint);
            }
            1
        }
    }
}

fn run_headless_command(command: TopCommand, profile_opt: Option<PathBuf>, json_mode: bool) -> i32 {
    if let TopCommand::ElevatedPty { spec } = command {
        return match terratty_pty::run_elevated_pty_helper(&spec) {
            Ok(()) => 0,
            Err(_) => 1,
        };
    }

    if let TopCommand::Mcp { print_config: true } = command {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("terratty"));
        println!("{}", mcp_config_snippet(&exe));
        return 0;
    }

    let profile = resolve_profile_dir(profile_opt);

    if let TopCommand::Cli { args } = command {
        let mut cli_json = json_mode;
        // Initialize logging into the resolved profile directory (if overridden inside `args`,
        // extract it so legacy `terratty cli --data-dir <dir>` also logs to that profile).
        let effective_profile = extract_legacy_profile_override(&args).unwrap_or(profile);
        let _log_guard = init_logging(&profile_log_dir(&effective_profile)).ok();
        let code = match run_cli_structured(&args, effective_profile, &mut cli_json) {
            Ok(CliStructuredOutput::Text(text)) => {
                println!("{text}");
                0
            }
            Ok(CliStructuredOutput::Data(data)) => emit_result(cli_json, Ok(data)),
            Err(err) => emit_result(cli_json, Err(err)),
        };
        drop(_log_guard);
        return code;
    }

    let core = match AiCore::open(&profile) {
        Ok(c) => c,
        Err(err) => return emit_result(json_mode, Err(err)),
    };
    let _log_guard = init_logging(&core.log_dir()).ok();

    let code = match command {
        TopCommand::Doctor => emit_result(json_mode, core.doctor()),
        TopCommand::Status => emit_result(json_mode, core.status()),
        TopCommand::Logs(req) => emit_result(json_mode, core.tail_logs(&req)),
        TopCommand::DebugBundle(req) => {
            emit_result(json_mode, core.debug_bundle(&req, ActionSource::Cli))
        }
        TopCommand::Mcp {
            print_config: false,
        } => match run_mcp_stdio(core.profile().to_path_buf()) {
            Ok(()) => 0,
            Err(err) => {
                tracing::error!(error = %err, "mcp server failed");
                eprintln!("terratty mcp error: {err}");
                1
            }
        },
        TopCommand::Host { action } => match action {
            HostAction::List(req) => emit_result(json_mode, core.list_hosts(&req)),
            HostAction::Upsert(req) => {
                emit_result(json_mode, core.upsert_host(&req, ActionSource::Cli))
            }
            HostAction::Delete(req) => {
                emit_result(json_mode, core.delete_host(&req, ActionSource::Cli))
            }
        },
        TopCommand::Group { action } => match action {
            GroupAction::List => emit_result(json_mode, core.list_groups()),
            GroupAction::Upsert(req) => {
                emit_result(json_mode, core.upsert_group(&req, ActionSource::Cli))
            }
        },
        TopCommand::Script { action } => match action {
            ScriptAction::List(req) => emit_result(json_mode, core.list_scripts(&req)),
            ScriptAction::Upsert(req) => {
                emit_result(json_mode, core.upsert_script(&req, ActionSource::Cli))
            }
            ScriptAction::Delete(req) => {
                emit_result(json_mode, core.delete_script(&req, ActionSource::Cli))
            }
        },
        TopCommand::Forward { action } => match action {
            ForwardAction::List(req) => emit_result(json_mode, core.list_forwards(&req)),
            ForwardAction::Upsert(req) => {
                emit_result(json_mode, core.upsert_forward(&req, ActionSource::Cli))
            }
            ForwardAction::Delete(req) => {
                emit_result(json_mode, core.delete_forward(&req, ActionSource::Cli))
            }
        },
        TopCommand::KnownHosts { action } => match action {
            None | Some(KnownHostsAction::List) => emit_result(json_mode, core.list_known_hosts()),
        },
        TopCommand::Shortcuts { action } => match action {
            None => emit_result(
                json_mode,
                core.list_shortcuts(&ListShortcutsArgs::default()),
            ),
            Some(ShortcutsAction::List(req)) => emit_result(json_mode, core.list_shortcuts(&req)),
            Some(ShortcutsAction::Set(req)) => {
                emit_result(json_mode, core.set_shortcut(&req, ActionSource::Cli))
            }
            Some(ShortcutsAction::Reset(req)) => {
                emit_result(json_mode, core.reset_shortcuts(&req, ActionSource::Cli))
            }
        },
        TopCommand::Mcp { print_config: true }
        | TopCommand::Cli { .. }
        | TopCommand::ElevatedPty { .. } => unreachable!(),
    };

    // Explicitly flush the non-blocking JSONL log worker before returning to std::process::exit.
    drop(_log_guard);
    code
}

fn extract_legacy_profile_override(args: &[String]) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "--data-dir" | "--profile" | "--audit-data-dir") {
            return args.get(i + 1).map(PathBuf::from);
        }
        if let Some(val) = a
            .strip_prefix("--profile=")
            .or_else(|| a.strip_prefix("--data-dir="))
            .or_else(|| a.strip_prefix("--audit-data-dir="))
        {
            return Some(PathBuf::from(val));
        }
        i += 1;
    }
    None
}

fn main() {
    // Strip macOS LaunchServices process serial number (`-psn_*`) before CLI parsing.
    let raw_args: Vec<String> = std::env::args()
        .enumerate()
        .filter(|(idx, arg)| *idx == 0 || !arg.starts_with("-psn_"))
        .map(|(_, arg)| arg)
        .collect();
    if should_attach_parent_console_args(&raw_args[1..]) {
        attach_parent_console_if_needed();
    }

    let parsed = AppCli::parse_from(&raw_args);
    if let Some(command) = parsed.command {
        let code = run_headless_command(command, parsed.profile, parsed.json);
        std::process::exit(code);
    }

    verify_engine_crates_linked();
    terratty_core::cleanup_stale_updater_files();
    let cli = CliOptions::parse_iter(raw_args.iter().skip(1).cloned());
    let caller_cwd = std::env::current_dir().ok();
    let launch_intent = resolve_launch_intent(&cli, caller_cwd.as_deref());
    let data_dir = cli.resolved_data_dir();
    let _gui_log_guard = init_logging(&profile_log_dir(&data_dir)).ok();

    // Hand off launch requests (`--cwd`, `--open-panel`, `--new-tab`, or bare focus) to an
    // already-running TerraTTY instance sharing the same data directory unless `--new-window`
    // or `--demo-workspace` is explicitly requested.
    if !cli.new_window
        && !cli.demo_workspace
        && try_send_to_running_instance(&data_dir, &launch_intent)
    {
        drop(_gui_log_guard);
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
                    drop(_gui_log_guard);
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
    drop(_gui_log_guard);
}

#[cfg(test)]
mod tests {
    use super::{should_attach_parent_console, should_attach_parent_console_args};

    #[test]
    fn console_attachment_is_limited_to_interactive_cli_subcommands() {
        assert!(should_attach_parent_console(Some("--version")));
        assert!(should_attach_parent_console(Some("-V")));
        assert!(should_attach_parent_console(Some("--help")));
        assert!(should_attach_parent_console(Some("-h")));
        assert!(should_attach_parent_console(Some("cli")));
        assert!(should_attach_parent_console(Some("doctor")));
        assert!(should_attach_parent_console(Some("status")));
        assert!(should_attach_parent_console(Some("logs")));
        assert!(should_attach_parent_console(Some("debug-bundle")));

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

        // Global flags before subcommands must still resolve console attachment accurately.
        assert!(should_attach_parent_console_args(&[
            "--profile".into(),
            "/tmp/p".into(),
            "--json".into(),
            "doctor".into(),
        ]));
        assert!(!should_attach_parent_console_args(&[
            "--profile".into(),
            "/tmp/p".into(),
            "mcp".into(),
        ]));
        assert!(should_attach_parent_console_args(&[
            "mcp".into(),
            "--print-config".into(),
        ]));
    }
}
