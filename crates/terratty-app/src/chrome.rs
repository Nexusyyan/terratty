use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::{Icon, TitleBar};
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use terratty_core::Locale;

use crate::state::UpdateStatus;
use crate::theme::{
    FONT_SM, RADIUS_MD, RADIUS_PILL, RADIUS_SM, RADIUS_XS, WarmPalette, rgb_hsla, rgba_hsla,
};
use crate::workspace::{TopTab, WorkspaceView};

/// Render the unified browser-style top tab bar (`42px` macOS / `44px` Windows).
///
/// Layout:
/// - Leading macOS traffic-light safe inset (`80px`, vertically centered at `y=13px`).
/// - Pinned `Vaults` and `SFTP` tabs + dynamic live Terminal tabs + `+` button.
/// - Trailing utility controls: contextual Split Right/Down (Terminal tabs only), Quick Connect,
///   Theme toggle, `ZH/EN` toggle, live RAM badge, and Settings.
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
        .flex_1()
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
        let is_live = tab
            .panes
            .iter()
            .filter_map(|w| w.upgrade())
            .any(|p| p.read(cx).status_summary().2);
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
            .max_w(px(210.0))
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
            .on_click(cx.listener(move |this, _, window, cx| {
                this.select_top_tab(TopTab::Terminal(tab_id), window, cx);
            }))
            .child(
                Icon::new(if is_ssh {
                    IconName::Server
                } else {
                    IconName::SquareTerminal
                })
                .w(px(14.0))
                .h(px(14.0)),
            )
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
                    .bg(if is_live {
                        rgb_hsla(palette.ok)
                    } else {
                        rgb_hsla(palette.text_muted)
                    }),
            )
            .child(
                div()
                    .id(("top-tab-close", tab_id.as_u128() as usize))
                    .cursor_pointer()
                    .w(px(18.0))
                    .h(px(18.0))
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

    // Inline `+` new local terminal tab button right after tabs
    tab_strip = tab_strip.child(
        div()
            .id("chrome-new-local")
            .cursor_pointer()
            .w(px(28.0))
            .h(px(28.0))
            .flex_shrink_0()
            .rounded(px(RADIUS_SM))
            .flex()
            .items_center()
            .justify_center()
            .text_color(rgb_hsla(palette.text_secondary))
            .hover(|s| {
                s.bg(rgba_hsla(palette.bg_hover))
                    .text_color(rgb_hsla(palette.text_primary))
            })
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_local_terminal(window, cx);
            }))
            .child(Icon::new(IconName::Plus).w(px(15.0)).h(px(15.0))),
    );

    // Trailing utility strip
    let mut right_cluster = div().flex().items_center().flex_shrink_0().gap(px(5.0));

    if is_terminal_active {
        let scripts_open = workspace.term_scripts_drawer_open;
        let scripts_label = i18n.t("chrome.panel_scripts").to_string();
        right_cluster = right_cluster
            .child(
                div()
                    .id("chrome-terminal-scripts")
                    .cursor_pointer()
                    .h(px(28.0))
                    .px(px(10.0))
                    .rounded(px(RADIUS_SM))
                    .bg(if scripts_open {
                        rgb_hsla(palette.bg_selected)
                    } else {
                        rgb_hsla(palette.bg_surface)
                    })
                    .border_1()
                    .border_color(if scripts_open {
                        rgba_hsla(palette.accent_border)
                    } else {
                        rgba_hsla(palette.border_subtle)
                    })
                    .hover(|s| {
                        s.bg(rgb_hsla(palette.bg_selected))
                            .text_color(rgb_hsla(palette.accent_text))
                    })
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .text_size(px(12.5))
                    .font_medium()
                    .text_color(if scripts_open {
                        rgb_hsla(palette.accent_text)
                    } else {
                        rgb_hsla(palette.text_secondary)
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_terminal_scripts_drawer(window, cx);
                    }))
                    .child(Icon::new(IconName::FileCode).w(px(13.5)).h(px(13.5)))
                    .child(SharedString::from(scripts_label)),
            )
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
                .h_full()
                .pr(px(10.0))
                .gap(px(10.0))
                .child(tab_strip)
                .child(right_cluster),
        )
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
        .on_click(on_click)
        .child(Icon::new(icon).w(px(15.0)).h(px(15.0)))
}
