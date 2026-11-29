use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::{Icon, TitleBar};
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use terratty_core::Locale;

use crate::theme::{
    RADIUS_MD, RADIUS_PILL, RADIUS_SM, RADIUS_XS, WarmPalette, rgb_hsla, rgba_hsla,
};
use crate::workspace::WorkspaceView;

/// Render the single-row `44px` (macOS) / `48px` (Windows) `04-notion-arc-warm` TitleBar.
///
/// Follows `DESIGN.md` platform chrome rules:
/// - macOS traffic lights get native leading safe inset with zero logo/version clutter.
/// - Compact Quick Connect (`Cmd+K`) pill, split controls, panel toggles, theme & locale
///   switches, and a tabular-nums live RSS memory badge.
pub fn render_titlebar(
    workspace: &WorkspaceView,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let state = workspace.app_state.read(cx);
    let i18n = state.i18n;
    let is_dark = palette.is_dark;
    let locale = state.settings.locale;
    let rss_text = state.rss_compact();
    let quick_connect_label = i18n.t("chrome.quick_connect").to_string();
    let locale_badge = match locale {
        Locale::En => "EN",
        Locale::ZhCn => "ZH",
    };

    let sftp_open = workspace.sftp_open;
    let forwards_open = workspace.forwards_open;
    let scripts_open = workspace.scripts_open;
    let monitor_open = workspace.monitor_open;
    let sidebar_open = !state.settings.sidebar_collapsed;

    let cmd_kbd = if cfg!(target_os = "macos") {
        "Cmd+K"
    } else {
        "Ctrl+K"
    };

    let sftp_label = i18n.t("chrome.panel_sftp").to_string();
    let forwards_label = i18n.t("chrome.panel_forwards").to_string();
    let scripts_label = i18n.t("chrome.panel_scripts").to_string();
    let monitor_label = i18n.t("chrome.panel_monitor").to_string();

    TitleBar::new()
        .h(WarmPalette::titlebar_height())
        .bg(rgb_hsla(palette.bg_chrome))
        .border_b_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .w_full()
                .pr(px(10.0))
                .gap(px(8.0))
                // Left cluster: sidebar toggle + Quick Connect (Cmd/Ctrl+K) trigger
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(chrome_icon_button(
                            "chrome-toggle-sidebar",
                            IconName::PanelLeft,
                            sidebar_open,
                            palette,
                            cx.listener(|this, _, _window, cx| {
                                this.toggle_sidebar(cx);
                            }),
                        ))
                        .child(
                            div()
                                .id("chrome-quick-connect")
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .h(px(28.0))
                                .w(px(240.0))
                                .px(px(10.0))
                                .rounded(px(RADIUS_MD))
                                .bg(rgb_hsla(palette.bg_surface))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_control))
                                .shadow(palette.card_shadow())
                                .hover(|s| s.border_color(rgba_hsla(palette.accent_border)))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_command_palette(window, cx);
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .text_xs()
                                        .text_color(rgb_hsla(palette.text_muted))
                                        .child(Icon::new(IconName::Search))
                                        .child(SharedString::from(quick_connect_label)),
                                )
                                .child(
                                    div()
                                        .px(px(5.0))
                                        .py(px(1.0))
                                        .rounded(px(RADIUS_XS))
                                        .bg(rgb_hsla(palette.bg_subtle))
                                        .border_1()
                                        .border_color(rgba_hsla(palette.border_subtle))
                                        .text_xs()
                                        .text_color(rgb_hsla(palette.text_secondary))
                                        .child(SharedString::from(cmd_kbd)),
                                ),
                        ),
                )
                // Right cluster: terminal actions, panel pills, theme/locale, settings, live RSS
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(chrome_icon_button(
                            "chrome-new-local",
                            IconName::Plus,
                            false,
                            palette,
                            cx.listener(|this, _, window, cx| {
                                this.open_local_terminal(window, cx);
                            }),
                        ))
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
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(2.0))
                                .p(px(2.0))
                                .rounded(px(RADIUS_MD))
                                .bg(rgba_hsla(palette.bg_inset))
                                .child(chrome_pill_toggle(
                                    "chrome-toggle-sftp",
                                    IconName::Folder,
                                    sftp_label,
                                    sftp_open,
                                    palette,
                                    cx.listener(|this, _, window, cx| {
                                        this.toggle_sftp_panel(window, cx);
                                    }),
                                ))
                                .child(chrome_pill_toggle(
                                    "chrome-toggle-forwards",
                                    IconName::ArrowRightLeft,
                                    forwards_label,
                                    forwards_open,
                                    palette,
                                    cx.listener(|this, _, window, cx| {
                                        this.toggle_forwards_panel(window, cx);
                                    }),
                                ))
                                .child(chrome_pill_toggle(
                                    "chrome-toggle-scripts",
                                    IconName::Code,
                                    scripts_label,
                                    scripts_open,
                                    palette,
                                    cx.listener(|this, _, window, cx| {
                                        this.toggle_scripts_panel(window, cx);
                                    }),
                                ))
                                .child(chrome_pill_toggle(
                                    "chrome-toggle-monitor",
                                    IconName::Activity,
                                    monitor_label,
                                    monitor_open,
                                    palette,
                                    cx.listener(|this, _, window, cx| {
                                        this.toggle_monitor_panel(window, cx);
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .w(px(1.0))
                                .h(px(16.0))
                                .mx(px(2.0))
                                .bg(rgba_hsla(palette.border_subtle)),
                        )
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
                                .h(px(26.0))
                                .px(px(8.0))
                                .flex()
                                .items_center()
                                .rounded(px(RADIUS_SM))
                                .bg(rgb_hsla(palette.bg_surface))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_subtle))
                                .text_xs()
                                .text_color(rgb_hsla(palette.text_secondary))
                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.toggle_locale(cx);
                                }))
                                .child(SharedString::from(locale_badge)),
                        )
                        .child(chrome_icon_button(
                            "chrome-settings",
                            IconName::Settings,
                            false,
                            palette,
                            cx.listener(|this, _, window, cx| {
                                this.open_settings_modal(window, cx);
                            }),
                        ))
                        // Subtle tabular-nums live RSS memory pill
                        .child(
                            div()
                                .id("chrome-rss-pill")
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .h(px(24.0))
                                .px(px(8.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(palette.ok_soft))
                                .text_xs()
                                .text_color(rgb_hsla(palette.ok))
                                .child(
                                    div()
                                        .w(px(6.0))
                                        .h(px(6.0))
                                        .rounded(px(RADIUS_PILL))
                                        .bg(rgb_hsla(palette.ok)),
                                )
                                .child(SharedString::from(rss_text)),
                        ),
                ),
        )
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
        .h(px(26.0))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(RADIUS_SM))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_color(fg)
        .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
        .on_click(on_click)
        .child(Icon::new(icon))
}

fn chrome_pill_toggle(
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
            rgba_hsla(palette.border_strong),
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
        .h(px(24.0))
        .px(px(8.0))
        .flex()
        .items_center()
        .gap(px(5.0))
        .rounded(px(RADIUS_SM - 1.0))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_xs()
        .text_color(fg)
        .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
        .on_click(on_click)
        .child(Icon::new(icon))
        .child(SharedString::from(label));
    if active {
        el = el.font_medium().shadow(palette.card_shadow());
    }
    el
}
