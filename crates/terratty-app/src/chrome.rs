#[cfg(not(target_os = "macos"))]
use gpui_kit::WindowControlArea;
use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
#[cfg(target_os = "macos")]
use gpui_kit::component::TitleBar;
use gpui_kit::{
    App, ClickEvent, Context, InteractiveElement, IntoElement, MouseButton, MouseDownEvent,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, Window, canvas, div, px,
};
use terratty_core::{HostOs, Locale, TagColor};

use crate::assets::render_os_icon;
use crate::ssh_progress::SshAttemptStatus;
use crate::state::{UpdateStatus, infer_wsl_host_os};
use crate::theme::{
    FONT_SM, RADIUS_MD, RADIUS_PILL, RADIUS_SM, RADIUS_XS, WarmPalette, rgb_hsla, rgba_hsla,
};
use crate::workspace::{TopTab, WorkspaceView};

#[cfg(not(target_os = "macos"))]
const WINDOWS_CAPTION_BUTTON_WIDTH: f32 = 46.0;

/// Stop left-mouse press events on interactive chrome controls from bubbling into
/// titlebar drag/maximize handlers (prevents Windows `DefWindowProcW` from swallowing
/// single clicks or maximizing on rapid clicks, and prevents macOS 1px drag drift).
fn stop_titlebar_drag(_event: &MouseDownEvent, window: &mut Window, cx: &mut App) {
    window.prevent_default();
    cx.stop_propagation();
}

/// True when a left-click on a terminal tab is an unmodified double-click that should
/// duplicate the tab into a new tab at the same working directory.
fn should_duplicate_tab_on_click(event: &ClickEvent) -> bool {
    event.click_count() == 2 && !event.modifiers().modified()
}

/// Render the unified browser-style top tab bar (`42px` macOS / `48px` Windows).
///
/// Layout:
/// - Leading macOS traffic-light safe inset (`80px`, vertically centered at `y=13px`).
/// - Pinned `Vaults` and `SFTP` tabs + dynamic live Terminal tabs + `+` button.
/// - Dedicated flexible empty drag spacer (the ONLY `WindowControlArea::Drag` surface on Windows).
/// - Trailing utility controls: contextual Split Right/Down (Terminal tabs only), Quick Connect,
///   Theme toggle, `ZH/EN` toggle, live RAM badge, Settings, and native-sized Windows caption buttons.
pub fn render_titlebar(
    workspace: &WorkspaceView,
    #[allow(unused_variables)] window: &Window,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let state = workspace.app_state.read(cx);
    let i18n = state.i18n;
    let is_dark = palette.is_dark;
    let locale = state.settings.locale;
    let rss_text = state.rss_compact();
    let update_pill: Option<String> = match &state.update_status {
        UpdateStatus::Available(u) => Some(format!("v{}", u.latest_version)),
        UpdateStatus::ReadyToInstall(s) => {
            Some(format!("v{} {}", s.version, i18n.t("updater.badge_ready")))
        }
        _ => None,
    };
    let locale_badge = match locale {
        Locale::En => "EN",
        Locale::ZhCn => "ZH",
    };

    let vaults_label = i18n.t("tab.vaults").to_string();
    let sftp_label = i18n.t("tab.sftp").to_string();
    let active_tab = workspace.active_tab;
    let is_terminal_active = matches!(active_tab, TopTab::Terminal(_));

    let mut tab_strip = div()
        .flex()
        .items_center()
        .gap(px(4.0))
        .min_w_0()
        .overflow_hidden()
        .child(pinned_top_tab(
            "top-tab-vaults",
            IconName::Boxes,
            vaults_label,
            active_tab == TopTab::Vaults,
            palette,
            cx.listener(|this, _, window, cx| {
                this.select_top_tab(TopTab::Vaults, window, cx);
            }),
        ))
        .child(pinned_top_tab(
            "top-tab-sftp",
            IconName::Folder,
            sftp_label,
            active_tab == TopTab::Sftp,
            palette,
            cx.listener(|this, _, window, cx| {
                this.select_top_tab(TopTab::Sftp, window, cx);
            }),
        ));

    if !workspace.terminal_tabs.is_empty() {
        tab_strip = tab_strip.child(
            div()
                .w(px(1.0))
                .h(px(16.0))
                .mx(px(3.0))
                .flex_shrink_0()
                .bg(rgba_hsla(palette.border_subtle)),
        );
    }

    for tab in &workspace.terminal_tabs {
        let tab_id = tab.id;
        let is_active = active_tab == TopTab::Terminal(tab_id);
        let is_ssh = tab.host_id.is_some();
        let is_elevated = tab.elevated;
        let is_wsl = tab.is_wsl;
        let wsl_os = tab
            .wsl_distro
            .as_deref()
            .map(infer_wsl_host_os)
            .unwrap_or(HostOs::Linux);
        let (_, wsl_icon_fg) = palette.tag_pair_hsla(TagColor::Sage);
        let upgraded_panes: Vec<_> = tab.panes.iter().filter_map(|w| w.upgrade()).collect();
        let is_live = upgraded_panes.iter().any(|p| p.read(cx).status_summary().2);
        let ssh_status = upgraded_panes
            .iter()
            .find_map(|p| p.read(cx).ssh_progress_status(cx).map(|(_, st, _)| st));
        let dot_color = if is_live {
            rgb_hsla(palette.ok)
        } else {
            match ssh_status {
                Some(SshAttemptStatus::Connecting) => rgb_hsla(palette.accent),
                Some(SshAttemptStatus::WaitingPrompt) => rgb_hsla(palette.warn),
                Some(SshAttemptStatus::Failed) => rgb_hsla(palette.danger),
                _ => rgb_hsla(palette.text_muted),
            }
        };
        let title = tab.title.clone();

        let (bg, fg, border) = if is_active {
            (
                rgb_hsla(palette.bg_surface),
                rgb_hsla(palette.text_primary),
                rgba_hsla(palette.border_subtle),
            )
        } else {
            (
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
                rgb_hsla(palette.text_secondary),
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            )
        };

        let mut tab_el = div()
            .id(("top-tab-term", tab_id.as_u128() as usize))
            .cursor_pointer()
            .h(px(30.0))
            .min_w(px(68.0))
            .max_w(px(210.0))
            .overflow_hidden()
            .pl(px(10.0))
            .pr(px(6.0))
            .rounded(px(RADIUS_SM))
            .bg(bg)
            .border_1()
            .border_color(border)
            .flex()
            .items_center()
            .gap(px(6.0))
            .text_size(px(FONT_SM))
            .text_color(fg)
            .hover(|s| {
                if is_active {
                    s
                } else {
                    s.bg(rgba_hsla(palette.bg_hover))
                        .text_color(rgb_hsla(palette.text_primary))
                }
            })
            .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                cx.stop_propagation();
                if should_duplicate_tab_on_click(event) {
                    this.duplicate_terminal_tab(tab_id, window, cx);
                } else {
                    this.select_top_tab(TopTab::Terminal(tab_id), window, cx);
                }
            }))
            .child(if is_elevated {
                Icon::new(IconName::Shield)
                    .w(px(14.0))
                    .h(px(14.0))
                    .flex_shrink_0()
                    .text_color(rgb_hsla(palette.accent_text))
                    .into_any_element()
            } else if is_wsl {
                render_os_icon(wsl_os, IconName::SquareTerminal, 14.0, wsl_icon_fg)
            } else {
                Icon::new(if is_ssh {
                    IconName::Server
                } else {
                    IconName::SquareTerminal
                })
                .w(px(14.0))
                .h(px(14.0))
                .flex_shrink_0()
                .into_any_element()
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(SharedString::from(title)),
            )
            .child(
                div()
                    .w(px(7.0))
                    .h(px(7.0))
                    .flex_shrink_0()
                    .rounded(px(RADIUS_PILL))
                    .bg(dot_color),
            )
            .child(
                div()
                    .id(("top-tab-close", tab_id.as_u128() as usize))
                    .cursor_pointer()
                    .w(px(20.0))
                    .h(px(20.0))
                    .flex_shrink_0()
                    .rounded(px(RADIUS_XS))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(rgb_hsla(palette.text_muted))
                    .hover(|s| {
                        s.bg(rgba_hsla(palette.bg_press))
                            .text_color(rgb_hsla(palette.text_primary))
                    })
                    .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.close_terminal_tab(tab_id, window, cx);
                        cx.stop_propagation();
                    }))
                    .child(Icon::new(IconName::Close).w(px(12.0)).h(px(12.0))),
            );
        if is_active {
            tab_el = tab_el.font_semibold().shadow(palette.card_shadow());
        } else {
            tab_el = tab_el.font_medium();
        }
        tab_strip = tab_strip.child(tab_el);
    }

    // Inline `+` new-tab dropdown trigger kept outside overflow clip so it stays accessible.
    let menu_open = workspace.new_tab_menu_open;
    let btn_bounds_cell = workspace.new_tab_btn_bounds.clone();
    let (menu_bg, menu_fg, menu_border) = if menu_open {
        (
            rgb_hsla(palette.bg_surface),
            rgb_hsla(palette.accent_text),
            rgba_hsla(palette.accent_border),
        )
    } else {
        (
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            rgb_hsla(palette.text_secondary),
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
        )
    };
    let mut new_tab_menu_btn = div()
        .id("chrome-new-tab-menu")
        .relative()
        .cursor_pointer()
        .h(px(28.0))
        .px(px(7.0))
        .flex_shrink_0()
        .rounded(px(RADIUS_SM))
        .bg(menu_bg)
        .border_1()
        .border_color(menu_border)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(2.0))
        .text_color(menu_fg)
        .hover(|s| {
            if menu_open {
                s
            } else {
                s.bg(rgba_hsla(palette.bg_hover))
                    .text_color(rgb_hsla(palette.text_primary))
            }
        })
        .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
        .on_click(cx.listener(|this, _, window, cx| {
            this.toggle_new_tab_menu(window, cx);
        }))
        .child(
            canvas(
                move |bounds, _window, _cx| {
                    btn_bounds_cell.set(bounds);
                },
                |_, _, _, _| {},
            )
            .absolute()
            .inset_0(),
        )
        .child(Icon::new(IconName::Plus).w(px(14.5)).h(px(14.5)))
        .child(
            Icon::new(IconName::ChevronDown)
                .w(px(11.5))
                .h(px(11.5))
                .text_color(if menu_open {
                    rgb_hsla(palette.accent_text)
                } else {
                    rgb_hsla(palette.text_muted)
                }),
        );
    if menu_open {
        new_tab_menu_btn = new_tab_menu_btn.shadow(palette.card_shadow());
    }

    // Trailing utility strip
    let mut right_cluster = div().flex().items_center().flex_shrink_0().gap(px(5.0));

    if is_terminal_active {
        right_cluster = right_cluster
            .child(chrome_icon_button(
                "chrome-split-h",
                IconName::Columns2,
                false,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.split_active_horizontal(window, cx);
                }),
            ))
            .child(chrome_icon_button(
                "chrome-split-v",
                IconName::Rows2,
                false,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.split_active_vertical(window, cx);
                }),
            ))
            .child(
                div()
                    .w(px(1.0))
                    .h(px(16.0))
                    .mx(px(2.0))
                    .bg(rgba_hsla(palette.border_subtle)),
            );
    }

    let ssh_counts = workspace.app_state.read(cx).ssh_progress.summary_counts();
    let ssh_progress_open = workspace.is_ssh_progress_window_open();
    let ssh_progress_btn = {
        let has_active = ssh_counts.active > 0;
        let has_failed = ssh_counts.failed > 0 && !has_active;
        let (bg, fg, border) = if has_active || ssh_progress_open {
            (
                rgba_hsla(palette.accent_soft),
                rgb_hsla(palette.accent_text),
                rgba_hsla(palette.accent_border),
            )
        } else if has_failed {
            (
                rgb_hsla(palette.danger_soft),
                rgb_hsla(palette.danger),
                rgba_hsla(palette.border_subtle),
            )
        } else {
            (
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
                rgb_hsla(palette.text_secondary),
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            )
        };
        let badge_count = if has_active {
            Some(ssh_counts.active)
        } else if has_failed {
            Some(ssh_counts.failed)
        } else {
            None
        };

        let mut btn = div()
            .id("chrome-ssh-progress")
            .cursor_pointer()
            .h(px(28.0))
            .px(px(if badge_count.is_some() { 8.0 } else { 6.5 }))
            .flex()
            .items_center()
            .justify_center()
            .gap(px(5.0))
            .rounded(px(RADIUS_MD - 2.0))
            .bg(bg)
            .border_1()
            .border_color(border)
            .text_color(fg)
            .hover(|s| {
                s.bg(rgba_hsla(palette.bg_hover))
                    .text_color(rgb_hsla(palette.text_primary))
            })
            .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_ssh_progress_window(None, window, cx);
            }))
            .child(Icon::new(IconName::Activity).w(px(15.0)).h(px(15.0)));

        if let Some(count) = badge_count {
            btn = btn.child(
                div()
                    .text_size(px(11.5))
                    .font_semibold()
                    .child(SharedString::from(format!("{count}"))),
            );
        }
        btn
    };

    right_cluster = right_cluster
        .child(chrome_icon_button(
            "chrome-quick-connect",
            IconName::Search,
            false,
            palette,
            cx.listener(|this, _, window, cx| {
                this.open_command_palette(window, cx);
            }),
        ))
        .child(ssh_progress_btn)
        .children(is_terminal_active.then(|| {
            chrome_icon_button(
                "chrome-terminal-scripts",
                IconName::FileCode,
                workspace.term_scripts_drawer_open,
                palette,
                cx.listener(|this, _, window, cx| {
                    this.toggle_terminal_scripts_drawer(window, cx);
                }),
            )
        }))
        .child(chrome_icon_button(
            "chrome-toggle-theme",
            if is_dark {
                IconName::Sun
            } else {
                IconName::Moon
            },
            false,
            palette,
            cx.listener(|this, _, window, cx| {
                this.toggle_theme(window, cx);
            }),
        ))
        .child(
            div()
                .id("chrome-toggle-locale")
                .cursor_pointer()
                .h(px(28.0))
                .px(px(9.0))
                .flex()
                .items_center()
                .rounded(px(RADIUS_SM))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .text_size(px(12.5))
                .font_medium()
                .text_color(rgb_hsla(palette.text_secondary))
                .hover(|s| {
                    s.bg(rgb_hsla(palette.bg_selected))
                        .text_color(rgb_hsla(palette.text_primary))
                })
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(cx.listener(|this, _, _window, cx| {
                    this.toggle_locale(cx);
                }))
                .child(SharedString::from(locale_badge)),
        )
        .child(
            div()
                .id("chrome-rss-pill")
                .flex()
                .items_center()
                .gap(px(5.0))
                .h(px(26.0))
                .px(px(9.0))
                .rounded(px(RADIUS_PILL))
                .bg(rgb_hsla(palette.ok_soft))
                .text_size(px(12.5))
                .font_medium()
                .text_color(rgb_hsla(palette.ok))
                .child(
                    div()
                        .w(px(6.0))
                        .h(px(6.0))
                        .rounded(px(RADIUS_PILL))
                        .bg(rgb_hsla(palette.ok)),
                )
                .child(SharedString::from(rss_text)),
        )
        .children(update_pill.map(|label| {
            div()
                .id("chrome-update-pill")
                .cursor_pointer()
                .flex()
                .items_center()
                .gap(px(4.0))
                .h(px(26.0))
                .px(px(9.0))
                .rounded(px(RADIUS_PILL))
                .bg(rgba_hsla(palette.accent_soft))
                .border_1()
                .border_color(rgba_hsla(palette.accent_border))
                .text_size(px(12.5))
                .font_semibold()
                .text_color(rgb_hsla(palette.accent_text))
                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_settings_modal_tab(crate::modals::SettingsTab::Updates, window, cx);
                }))
                .child(Icon::new(IconName::ArrowUp).w(px(12.0)).h(px(12.0)))
                .child(SharedString::from(label))
        }))
        .child(chrome_icon_button(
            "chrome-settings",
            IconName::Settings,
            false,
            palette,
            cx.listener(|this, _, window, cx| {
                this.open_settings_modal(window, cx);
            }),
        ));

    #[cfg(target_os = "macos")]
    {
        let drag_spacer = div()
            .id("chrome-drag-spacer")
            .flex_1()
            .min_w(px(36.0))
            .h_full();

        TitleBar::new()
            .h(WarmPalette::titlebar_height())
            .bg(rgb_hsla(palette.bg_chrome))
            .border_b_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .child(
                div()
                    .flex()
                    .items_center()
                    .w_full()
                    .h_full()
                    .pr(px(10.0))
                    .gap(px(6.0))
                    .child(tab_strip)
                    .child(new_tab_menu_btn)
                    .child(drag_spacer)
                    .child(right_cluster),
            )
    }

    #[cfg(not(target_os = "macos"))]
    {
        // Keep `WindowControlArea::Drag` strictly on the empty spacer so Windows `WM_NCHITTEST`
        // returns `HTCLIENT` over tabs, `+`, close `x`, and utility buttons while preserving
        // native Aero Snap dragging and double-click maximize on the empty bar space.
        let drag_spacer = div()
            .id("chrome-drag-spacer")
            .flex_1()
            .min_w(px(48.0))
            .h_full()
            .window_control_area(WindowControlArea::Drag);

        div()
            .id("chrome-titlebar")
            .flex_shrink_0()
            .w_full()
            .h(WarmPalette::titlebar_height())
            .bg(rgb_hsla(palette.bg_chrome))
            .border_b_1()
            .border_color(rgba_hsla(palette.border_subtle))
            .flex()
            .items_center()
            .pl(px(10.0))
            .gap(px(6.0))
            .child(tab_strip)
            .child(new_tab_menu_btn)
            .child(drag_spacer)
            .child(right_cluster.pr(px(4.0)))
            .child(render_windows_caption_controls(window, palette, cx))
    }
}

#[cfg(not(target_os = "macos"))]
fn render_windows_caption_controls(
    window: &Window,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let is_maximized = window.is_maximized();
    let max_icon = if is_maximized {
        IconName::WindowRestore
    } else {
        IconName::WindowMaximize
    };

    div()
        .id("chrome-window-controls")
        .flex()
        .items_center()
        .flex_shrink_0()
        .h_full()
        .child(
            div()
                .id("chrome-win-minimize")
                .w(px(WINDOWS_CAPTION_BUTTON_WIDTH))
                .h_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb_hsla(palette.text_secondary))
                .hover(|s| {
                    s.bg(rgba_hsla(palette.bg_hover))
                        .text_color(rgb_hsla(palette.text_primary))
                })
                .active(|s| {
                    s.bg(rgba_hsla(palette.bg_press))
                        .text_color(rgb_hsla(palette.text_primary))
                })
                .window_control_area(WindowControlArea::Min)
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.minimize_window();
                })
                .child(Icon::new(IconName::WindowMinimize).w(px(14.0)).h(px(14.0))),
        )
        .child(
            div()
                .id("chrome-win-maximize")
                .w(px(WINDOWS_CAPTION_BUTTON_WIDTH))
                .h_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb_hsla(palette.text_secondary))
                .hover(|s| {
                    s.bg(rgba_hsla(palette.bg_hover))
                        .text_color(rgb_hsla(palette.text_primary))
                })
                .active(|s| {
                    s.bg(rgba_hsla(palette.bg_press))
                        .text_color(rgb_hsla(palette.text_primary))
                })
                .window_control_area(WindowControlArea::Max)
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    toggle_window_maximize(window);
                })
                .child(Icon::new(max_icon).w(px(14.0)).h(px(14.0))),
        )
        .child(
            div()
                .id("chrome-win-close")
                .w(px(WINDOWS_CAPTION_BUTTON_WIDTH))
                .h_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb_hsla(palette.text_secondary))
                .hover(|s| {
                    s.bg(rgb_hsla(palette.danger))
                        .text_color(rgb_hsla(palette.on_accent))
                })
                .active(|s| {
                    s.bg(rgb_hsla(palette.danger))
                        .text_color(rgb_hsla(palette.on_accent))
                })
                .window_control_area(WindowControlArea::Close)
                .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
                .on_click(cx.listener(|this, _, window, cx| {
                    cx.stop_propagation();
                    this.persist_session_now(Some(window), cx);
                    this.shutdown_ipc();
                    window.remove_window();
                }))
                .child(Icon::new(IconName::WindowClose).w(px(14.0)).h(px(14.0))),
        )
}

#[cfg(target_os = "windows")]
fn toggle_window_maximize(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    const SW_SHOWNORMAL: i32 = 1;
    const SW_MAXIMIZE: i32 = 3;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn ShowWindowAsync(hwnd: *mut std::ffi::c_void, cmd_show: i32) -> i32;
    }

    // `gpui-pre-windows`'s `Window::zoom_window()` only sends `SW_MAXIMIZE` and never restores.
    // Dispatching `SW_SHOWNORMAL` / `SW_MAXIMIZE` directly to the window's HWND toggles reliably.
    if let Ok(handle) = HasWindowHandle::window_handle(window)
        && let RawWindowHandle::Win32(win32) = handle.as_raw()
    {
        let cmd = if window.is_maximized() {
            SW_SHOWNORMAL
        } else {
            SW_MAXIMIZE
        };
        unsafe {
            let _ = ShowWindowAsync(win32.hwnd.get() as *mut std::ffi::c_void, cmd);
        }
        return;
    }
    window.zoom_window();
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn toggle_window_maximize(window: &Window) {
    window.zoom_window();
}

fn pinned_top_tab(
    id: &'static str,
    icon: IconName,
    label: String,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut gpui_kit::Window, &mut gpui_kit::App) + 'static,
) -> impl IntoElement {
    let (bg, fg, border) = if active {
        (
            rgb_hsla(palette.bg_surface),
            rgb_hsla(palette.text_primary),
            rgba_hsla(palette.border_subtle),
        )
    } else {
        (
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            rgb_hsla(palette.text_secondary),
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
        )
    };

    let mut el = div()
        .id(id)
        .cursor_pointer()
        .h(px(30.0))
        .px(px(12.0))
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(px(6.0))
        .rounded(px(RADIUS_SM))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_size(px(FONT_SM))
        .text_color(fg)
        .hover(|s| {
            if active {
                s
            } else {
                s.bg(rgba_hsla(palette.bg_hover))
                    .text_color(rgb_hsla(palette.text_primary))
            }
        })
        .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
        .on_click(on_click)
        .child(Icon::new(icon).w(px(15.0)).h(px(15.0)))
        .child(SharedString::from(label));
    if active {
        el = el.font_semibold().shadow(palette.card_shadow());
    } else {
        el = el.font_medium();
    }
    el
}

fn chrome_icon_button(
    id: &'static str,
    icon: IconName,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut gpui_kit::Window, &mut gpui_kit::App) + 'static,
) -> impl IntoElement {
    let (bg, fg, border) = if active {
        (
            rgb_hsla(palette.bg_surface),
            rgb_hsla(palette.accent_text),
            rgba_hsla(palette.accent_border),
        )
    } else {
        (
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            rgb_hsla(palette.text_secondary),
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
        )
    };

    div()
        .id(id)
        .cursor_pointer()
        .w(px(28.0))
        .h(px(28.0))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(RADIUS_MD - 2.0))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_color(fg)
        .hover(|s| {
            s.bg(rgba_hsla(palette.bg_hover))
                .text_color(rgb_hsla(palette.text_primary))
        })
        .on_mouse_down(MouseButton::Left, stop_titlebar_drag)
        .on_click(on_click)
        .child(Icon::new(icon).w(px(15.0)).h(px(15.0)))
}

#[cfg(test)]
mod tests {
    use crate::theme::{TITLEBAR_HEIGHT_MACOS, TITLEBAR_HEIGHT_WINDOWS};

    #[test]
    fn windows_titlebar_controls_clear_top_resize_frame_at_high_dpi() {
        // At 2.25x DPI (216 DPI), Windows `SM_CXSIZEFRAME + SM_CXPADDEDBORDER` is ~8 logical px.
        // Keeping the Windows titlebar at 48px vertically centers 30px tabs at y=9px and
        // 28px action buttons (`+`, settings, etc.) at y=10px, completely below `HTTOP`.
        const {
            assert!(TITLEBAR_HEIGHT_WINDOWS >= 48.0);
            assert!(TITLEBAR_HEIGHT_MACOS == 42.0);
        }
        let tab_top = (TITLEBAR_HEIGHT_WINDOWS - 30.0) / 2.0;
        let button_top = (TITLEBAR_HEIGHT_WINDOWS - 28.0) / 2.0;
        assert!(tab_top > 8.0, "tab top {tab_top} overlaps 8px HTTOP strip");
        assert!(
            button_top > 8.0,
            "button top {button_top} overlaps 8px HTTOP strip"
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn windows_caption_buttons_match_design_spec_width() {
        const {
            assert!(super::WINDOWS_CAPTION_BUTTON_WIDTH == 46.0);
        }
    }

    #[test]
    fn duplicate_tab_triggers_only_on_unmodified_double_click() {
        use gpui_kit::{
            ClickEvent, Modifiers, MouseButton, MouseClickEvent, MouseDownEvent, MouseUpEvent,
            point, px,
        };

        let make_click = |click_count: usize, modifiers: Modifiers| {
            ClickEvent::Mouse(MouseClickEvent {
                down: MouseDownEvent {
                    button: MouseButton::Left,
                    position: point(px(10.0), px(10.0)),
                    modifiers,
                    click_count,
                    first_mouse: false,
                },
                up: MouseUpEvent {
                    button: MouseButton::Left,
                    position: point(px(10.0), px(10.0)),
                    modifiers,
                    click_count,
                },
            })
        };

        assert!(!super::should_duplicate_tab_on_click(&make_click(
            1,
            Modifiers::default()
        )));
        assert!(super::should_duplicate_tab_on_click(&make_click(
            2,
            Modifiers::default()
        )));
        assert!(!super::should_duplicate_tab_on_click(&make_click(
            3,
            Modifiers::default()
        )));
        assert!(!super::should_duplicate_tab_on_click(&make_click(
            2,
            Modifiers {
                platform: true,
                ..Modifiers::default()
            }
        )));
        assert!(!super::should_duplicate_tab_on_click(&make_click(
            2,
            Modifiers {
                shift: true,
                ..Modifiers::default()
            }
        )));
    }
}
