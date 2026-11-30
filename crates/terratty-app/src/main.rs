mod assets;
mod chrome;
mod forward_view;
mod modals;
mod monitor_view;
mod scripts_view;
mod sftp_view;
mod state;
mod terminal_view;
mod theme;
mod vaults_view;
mod workspace;

use gpui_kit::component::TitleBar;
use gpui_kit::{
    App, AppContext, Bounds, KeyBinding, Menu, MenuItem, SystemMenuType, WindowAppearance,
    WindowBounds, WindowOptions, px, size,
};

use crate::assets::AppAssets;
use crate::state::{AppState, CliOptions};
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

fn maybe_run_headless_subcommand() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first()?.as_str();
    match first {
        "--version" | "-V" => {
            println!("TerraTTY {}", env!("CARGO_PKG_VERSION"));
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

    let initial_state = AppState::initialize(&cli).expect("failed to initialize terratty state");
    let initial_theme_mode = initial_state.settings.theme;

    gpui_kit::application()
        .with_assets(AppAssets)
        .run(move |cx: &mut App| {
            gpui_kit::init(cx);

            let system_dark = matches!(
                cx.window_appearance(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            );
            apply_warm_theme(initial_theme_mode, system_dark, cx);

            let bounds = Bounds::centered(None, size(px(1360.0), px(840.0)), cx);
            let mut titlebar = TitleBar::title_bar_options();
            titlebar.title = Some("TerraTTY".into());
            #[cfg(target_os = "macos")]
            {
                // Vertically center native 16px macOS traffic-light controls inside our 42px tab bar.
                titlebar.traffic_light_position = Some(gpui_kit::point(px(14.0), px(13.0)));
            }
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(960.0), px(620.0))),
                titlebar: Some(titlebar),
                ..TitleBar::window_options()
            };

            let app_state = cx.new(|_| initial_state);
            let app_state_for_quit = app_state.clone();
            cx.on_action(move |_: &Quit, cx| {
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
            let _quit_sub = cx.on_app_quit(move |cx| {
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

            let _ = gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| WorkspaceView::new(app_state.clone(), window, cx))
            });
            cx.activate(true);
        });
}
