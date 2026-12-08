use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::input::Input;
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, img, px,
};
use terratty_core::{HostOs, HostProfile, TagColor};

use crate::assets::{brand_logo_image, render_os_icon};
use crate::state::{KnownHostSource, infer_wsl_host_os};
use crate::theme::{
    FONT_BASE, FONT_LG, FONT_MD, FONT_SM, RADIUS_CARD, RADIUS_LG, RADIUS_MD, RADIUS_PILL,
    RADIUS_SM, RADIUS_XS, SIDEBAR_WIDTH, WarmPalette, rgb_hsla, rgba_hsla,
};
use crate::workspace::{HostViewMode, VaultSection, WorkspaceView};

/// Render the Netcatty-inspired `Vaults` home workspace:
/// - Left `216px` cozy navigation rail with TerraTTY brand lockup, 5 feature tabs,
///   and bottom-pinned Settings button.
/// - Right spacious full-canvas page switching cleanly between Hosts (4-column grid / list),
///   Monitor, Port Forwarding, Quick Scripts, and Known Hosts.
pub fn render_vaults_view(
    workspace: &WorkspaceView,
    window: &gpui_kit::Window,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let viewport_width = f32::from(window.viewport_size().width);
    let nav_rail = render_vault_nav_rail(workspace, palette, cx);
    let content = match workspace.vault_section {
        VaultSection::Hosts => {
            render_hosts_home(workspace, viewport_width, palette, cx).into_any_element()
        }
        VaultSection::Monitor => workspace.monitor_panel.clone().into_any_element(),
        VaultSection::Forwards => workspace.forward_panel.clone().into_any_element(),
        VaultSection::Scripts => workspace.scripts_panel.clone().into_any_element(),
        VaultSection::KnownHosts => {
            render_known_hosts_view(workspace, palette, cx).into_any_element()
        }
    };

    div()
        .flex()
        .flex_1()
        .min_h_0()
        .w_full()
        .bg(rgb_hsla(palette.bg_canvas))
        .child(nav_rail)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .flex_col()
                .bg(rgb_hsla(palette.bg_canvas))
                .child(content),
        )
}

fn render_vault_nav_rail(
    workspace: &WorkspaceView,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement + use<> {
    let i18n = workspace.app_state.read(cx).i18n;
    let section = workspace.vault_section;
    let brand_logo = brand_logo_image(cx);

    let hosts_label = i18n.t("nav.hosts").to_string();
    let monitor_label = i18n.t("nav.monitor").to_string();
    let forwards_label = i18n.t("nav.forwards").to_string();
    let scripts_label = i18n.t("nav.scripts").to_string();
    let known_hosts_label = i18n.t("nav.known_hosts").to_string();
    let settings_label = i18n.t("nav.settings").to_string();

    div()
        .w(px(SIDEBAR_WIDTH))
        .h_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .bg(rgb_hsla(palette.bg_sidebar))
        .border_r_1()
        .border_color(rgba_hsla(palette.border_subtle))
        // Brand Lockup
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(11.0))
                .px(px(16.0))
                .pt(px(18.0))
                .pb(px(16.0))
                .child(
                    div()
                        .w(px(32.0))
                        .h(px(32.0))
                        .flex_shrink_0()
                        .rounded(px(9.0))
                        .shadow(palette.card_shadow())
                        .flex()
                        .items_center()
                        .justify_center()
                        .children(brand_logo.map(|logo| img(logo).w(px(32.0)).h(px(32.0)))),
                )
                .child(
                    div()
                        .text_size(px(FONT_LG))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child("TerraTTY"),
                ),
        )
        // Primary feature navigation
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .px(px(10.0))
                .gap(px(4.0))
                .child(nav_rail_item(
                    "vault-nav-hosts",
                    IconName::LayoutGrid,
                    hosts_label,
                    section == VaultSection::Hosts,
                    palette,
                    cx.listener(|this, _, window, cx| {
                        this.select_vault_section(VaultSection::Hosts, window, cx);
                    }),
                ))
                .child(nav_rail_item(
                    "vault-nav-monitor",
                    IconName::Gauge,
                    monitor_label,
                    section == VaultSection::Monitor,
                    palette,
                    cx.listener(|this, _, window, cx| {
                        this.select_vault_section(VaultSection::Monitor, window, cx);
                    }),
                ))
                .child(nav_rail_item(
                    "vault-nav-forwards",
                    IconName::Plug,
                    forwards_label,
                    section == VaultSection::Forwards,
                    palette,
                    cx.listener(|this, _, window, cx| {
                        this.select_vault_section(VaultSection::Forwards, window, cx);
                    }),
                ))
                .child(nav_rail_item(
                    "vault-nav-scripts",
                    IconName::FileCode,
                    scripts_label,
                    section == VaultSection::Scripts,
                    palette,
                    cx.listener(|this, _, window, cx| {
                        this.select_vault_section(VaultSection::Scripts, window, cx);
                    }),
                ))
                .child(nav_rail_item(
                    "vault-nav-known-hosts",
                    IconName::ShieldCheck,
                    known_hosts_label,
                    section == VaultSection::KnownHosts,
                    palette,
                    cx.listener(|this, _, window, cx| {
                        this.select_vault_section(VaultSection::KnownHosts, window, cx);
                    }),
                )),
        )
        // Bottom pinned Settings button
        .child(
            div()
                .px(px(10.0))
                .py(px(12.0))
                .border_t_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .child(nav_rail_item(
                    "vault-nav-settings",
                    IconName::Settings,
                    settings_label,
                    false,
                    palette,
                    cx.listener(|this, _, window, cx| {
                        this.open_settings_modal(window, cx);
                    }),
                )),
        )
}

fn nav_rail_item(
    id: &'static str,
    icon: IconName,
    label: String,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut gpui_kit::Window, &mut gpui_kit::App) + 'static,
) -> impl IntoElement {
    let (bg, fg) = if active {
        (
            rgb_hsla(palette.bg_selected),
            rgb_hsla(palette.text_primary),
        )
    } else {
        (
            rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0)),
            rgb_hsla(palette.text_secondary),
        )
    };

    let mut row = div()
        .id(id)
        .cursor_pointer()
        .h(px(40.0))
        .px(px(12.0))
        .rounded(px(RADIUS_MD))
        .bg(bg)
        .flex()
        .items_center()
        .gap(px(11.0))
        .text_size(px(FONT_BASE))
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
        .child(Icon::new(icon).w(px(17.0)).h(px(17.0)))
        .child(SharedString::from(label));
    if active {
        row = row.font_semibold();
    } else {
        row = row.font_medium();
    }
    row
}

fn render_hosts_home(
    workspace: &WorkspaceView,
    viewport_width: f32,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let state = workspace.app_state.read(cx);
    let i18n = state.i18n;
    let query = workspace
        .host_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let selected_tag = workspace.selected_tag_filter;
    let selected_host_id = workspace.selected_host_id;
    let view_mode = workspace.host_view_mode;

    let filtered_hosts: Vec<(HostProfile, bool)> = state
        .hosts
        .iter()
        .filter(|h| {
            if let Some(tag_filter) = selected_tag
                && h.tag_color != tag_filter
            {
                return false;
            }
            if query.is_empty() {
                return true;
            }
            h.name.to_ascii_lowercase().contains(&query)
                || h.hostname.to_ascii_lowercase().contains(&query)
                || h.username.to_ascii_lowercase().contains(&query)
                || h.tags
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(&query))
                || h.group_name
                    .as_deref()
                    .is_some_and(|g| g.to_ascii_lowercase().contains(&query))
        })
        .map(|h| (h.clone(), state.get_live_ssh_session(h.id).is_some()))
        .collect();

    let total_hosts = state.hosts.len();
    let visible_count = filtered_hosts.len();
    let online_count = state
        .hosts
        .iter()
        .filter(|h| state.get_live_ssh_session(h.id).is_some())
        .count()
        + workspace
            .terminal_tabs
            .iter()
            .filter(|t| t.host_id.is_none())
            .count();

    let mut present_tags: Vec<(TagColor, usize)> = Vec::new();
    for tag in TagColor::ALL {
        if tag == TagColor::Gray {
            continue;
        }
        let count = state.hosts.iter().filter(|h| h.tag_color == tag).count();
        if count > 0 {
            present_tags.push((tag, count));
        }
    }

    let connect_label = i18n.t("hosts.connect").to_string();
    let import_short = i18n.t("hosts.import_short").to_string();
    let new_host_label = i18n.t("hosts.new_host").to_string();
    let terminal_label = i18n.t("hosts.terminal").to_string();
    #[cfg(target_os = "windows")]
    let admin_terminal_label = i18n.t("hosts.admin_terminal").to_string();
    let has_wsl = !state.wsl_distros.is_empty();
    let wsl_terminal_label = i18n.t("hosts.wsl_terminal").to_string();
    let default_wsl_os = state
        .default_wsl_distro_name()
        .as_deref()
        .map(infer_wsl_host_os)
        .unwrap_or(HostOs::Linux);
    let all_hosts_label = i18n.t("sidebar.all_hosts").to_string();
    let section_title = i18n.t("hosts.section_title").to_string();
    let count_suffix = i18n.t("hosts.count_suffix").to_string();
    let online_badge = i18n.t("hosts.online_badge").to_string();
    let empty_title = i18n.t("sidebar.empty_title").to_string();
    let empty_hint = i18n.t("sidebar.empty_hint").to_string();
    let import_full = i18n.t("sidebar.import_ssh_config").to_string();

    // Top action toolbar matching Netcatty ergonomics
    #[allow(unused_mut)]
    let mut toolbar = div()
        .flex()
        .items_center()
        .gap(px(10.0))
        .px(px(24.0))
        .pt(px(16.0))
        .pb(px(14.0))
        .child(
            div().flex_1().min_w(px(220.0)).child(
                Input::new(&workspace.host_search_input)
                    .prefix(
                        Icon::new(IconName::Search)
                            .w(px(15.0))
                            .h(px(15.0))
                            .text_color(rgb_hsla(palette.text_muted)),
                    )
                    .h(px(36.0)),
            ),
        )
        .child(
            div()
                .id("hosts-quick-connect-btn")
                .cursor_pointer()
                .h(px(36.0))
                .px(px(14.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_selected))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .hover(|s| s.bg(rgb_hsla(palette.bg_surface)))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.5))
                .font_medium()
                .text_color(rgb_hsla(palette.text_primary))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.trigger_host_quick_connect(window, cx);
                }))
                .child(SharedString::from(connect_label)),
        )
        .child(
            div()
                .id("hosts-view-mode-btn")
                .cursor_pointer()
                .w(px(36.0))
                .h(px(36.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .shadow(palette.card_shadow())
                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                .flex()
                .items_center()
                .justify_center()
                .text_color(rgb_hsla(palette.text_secondary))
                .on_click(cx.listener(|this, _, _window, cx| {
                    this.host_view_mode = match this.host_view_mode {
                        HostViewMode::Grid => HostViewMode::List,
                        HostViewMode::List => HostViewMode::Grid,
                    };
                    cx.notify();
                }))
                .child(
                    Icon::new(match view_mode {
                        HostViewMode::Grid => IconName::LayoutGrid,
                        HostViewMode::List => IconName::List,
                    })
                    .w(px(16.0))
                    .h(px(16.0)),
                ),
        )
        .child(
            div()
                .id("hosts-import-ssh-btn")
                .cursor_pointer()
                .h(px(36.0))
                .px(px(12.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .shadow(palette.card_shadow())
                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(13.5))
                .font_medium()
                .text_color(rgb_hsla(palette.text_primary))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_ssh_import_modal(window, cx);
                }))
                .child(Icon::new(IconName::Download).w(px(15.0)).h(px(15.0)))
                .child(SharedString::from(import_short)),
        )
        .child(
            div()
                .id("hosts-new-host-btn")
                .cursor_pointer()
                .h(px(36.0))
                .px(px(15.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.accent))
                .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                .shadow(palette.card_shadow())
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(FONT_BASE))
                .font_semibold()
                .text_color(rgb_hsla(palette.on_accent))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_host_editor(None, window, cx);
                }))
                .child(Icon::new(IconName::Plus).w(px(15.0)).h(px(15.0)))
                .child(SharedString::from(new_host_label.clone())),
        )
        .child(
            div()
                .id("hosts-open-terminal-btn")
                .cursor_pointer()
                .h(px(36.0))
                .px(px(13.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_control))
                .shadow(palette.card_shadow())
                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(13.5))
                .font_medium()
                .text_color(rgb_hsla(palette.text_primary))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_local_terminal(window, cx);
                }))
                .child(Icon::new(IconName::SquareTerminal).w(px(15.0)).h(px(15.0)))
                .child(SharedString::from(terminal_label.clone())),
        );

    #[cfg(target_os = "windows")]
    {
        toolbar = toolbar.child(
            div()
                .id("hosts-open-admin-terminal-btn")
                .cursor_pointer()
                .h(px(36.0))
                .px(px(13.0))
                .rounded(px(RADIUS_MD))
                .bg(rgba_hsla(palette.accent_soft))
                .border_1()
                .border_color(rgba_hsla(palette.accent_border))
                .shadow(palette.card_shadow())
                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(13.5))
                .font_medium()
                .text_color(rgb_hsla(palette.accent_text))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_admin_local_terminal(window, cx);
                }))
                .child(Icon::new(IconName::Shield).w(px(15.0)).h(px(15.0)))
                .child(SharedString::from(admin_terminal_label)),
        );
    }

    if has_wsl {
        let (wsl_bg, wsl_fg) = palette.tag_pair_hsla(TagColor::Sage);
        toolbar = toolbar.child(
            div()
                .id("hosts-open-wsl-terminal-btn")
                .cursor_pointer()
                .h(px(36.0))
                .px(px(13.0))
                .rounded(px(RADIUS_MD))
                .bg(wsl_bg)
                .border_1()
                .border_color(rgba_hsla(palette.border_control))
                .shadow(palette.card_shadow())
                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(13.5))
                .font_medium()
                .text_color(wsl_fg)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_wsl_terminal(None, window, cx);
                }))
                .child(render_os_icon(
                    default_wsl_os,
                    IconName::SquareTerminal,
                    15.0,
                    wsl_fg,
                ))
                .child(SharedString::from(wsl_terminal_label)),
        );
    }

    // Breadcrumb + optional tag filter strip + section header
    let mut breadcrumb_row = div().flex().items_center().flex_wrap().gap(px(8.0)).child(
        div()
            .id("hosts-filter-all")
            .cursor_pointer()
            .text_size(px(FONT_BASE))
            .font_semibold()
            .text_color(if selected_tag.is_none() {
                rgb_hsla(palette.accent_text)
            } else {
                rgb_hsla(palette.text_secondary)
            })
            .on_click(cx.listener(|this, _, _window, cx| {
                this.selected_tag_filter = None;
                cx.notify();
            }))
            .child(SharedString::from(all_hosts_label)),
    );

    if present_tags.len() > 1 {
        for (tag, count) in present_tags {
            let key = format!("host.tag.{}", tag.default_category());
            let label = format!("{} ({count})", i18n.t(&key));
            let is_active = selected_tag == Some(tag);
            let (_, dot_fg) = palette.tag_pair_hsla(tag);
            breadcrumb_row = breadcrumb_row.child(
                div()
                    .id(("hosts-filter-tag", tag as usize))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .px(px(9.0))
                    .py(px(3.0))
                    .rounded(px(RADIUS_PILL))
                    .bg(if is_active {
                        rgb_hsla(palette.bg_surface)
                    } else {
                        rgb_hsla(palette.bg_subtle)
                    })
                    .border_1()
                    .border_color(if is_active {
                        rgba_hsla(palette.accent_border)
                    } else {
                        rgba_hsla(palette.border_subtle)
                    })
                    .text_size(px(12.5))
                    .text_color(if is_active {
                        rgb_hsla(palette.accent_text)
                    } else {
                        rgb_hsla(palette.text_secondary)
                    })
                    .hover(|s| s.bg(rgb_hsla(palette.bg_surface)))
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.selected_tag_filter = if this.selected_tag_filter == Some(tag) {
                            None
                        } else {
                            Some(tag)
                        };
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded(px(RADIUS_PILL))
                            .bg(dot_fg),
                    )
                    .child(SharedString::from(label)),
            );
        }
    }

    let section_header = div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .px(px(24.0))
        .pb(px(14.0))
        .child(breadcrumb_row)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(FONT_MD))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(section_title)),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .child(
                            div()
                                .text_size(px(FONT_SM))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(format!(
                                    "{visible_count} {count_suffix}"
                                ))),
                        )
                        .child(
                            div()
                                .px(px(10.0))
                                .py(px(3.0))
                                .rounded(px(RADIUS_SM))
                                .bg(rgb_hsla(palette.bg_surface))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_subtle))
                                .text_size(px(12.5))
                                .font_medium()
                                .text_color(if online_count > 0 {
                                    rgb_hsla(palette.ok)
                                } else {
                                    rgb_hsla(palette.text_secondary)
                                })
                                .child(SharedString::from(format!(
                                    "{online_count} {online_badge}"
                                ))),
                        ),
                ),
        );

    let mut scroll_body = div()
        .id("hosts-grid-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(24.0))
        .pb(px(28.0));

    if total_hosts == 0 {
        let brand_logo = brand_logo_image(cx);
        scroll_body = scroll_body.child(
            div()
                .mt(px(36.0))
                .mx_auto()
                .max_w(px(540.0))
                .p(px(28.0))
                .rounded(px(RADIUS_CARD))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .shadow(palette.card_shadow())
                .flex()
                .flex_col()
                .items_center()
                .gap(px(14.0))
                .child(
                    div()
                        .w(px(52.0))
                        .h(px(52.0))
                        .rounded(px(13.0))
                        .shadow(palette.card_shadow())
                        .flex()
                        .items_center()
                        .justify_center()
                        .children(brand_logo.map(|logo| img(logo).w(px(52.0)).h(px(52.0)))),
                )
                .child(
                    div()
                        .text_size(px(FONT_LG))
                        .font_semibold()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(empty_title)),
                )
                .child(
                    div()
                        .text_size(px(FONT_BASE))
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(empty_hint)),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .justify_center()
                        .gap(px(10.0))
                        .pt(px(6.0))
                        .child(
                            div()
                                .id("empty-add-host")
                                .cursor_pointer()
                                .h(px(38.0))
                                .px(px(16.0))
                                .rounded(px(RADIUS_MD))
                                .bg(rgb_hsla(palette.accent))
                                .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                                .text_color(rgb_hsla(palette.on_accent))
                                .text_size(px(FONT_BASE))
                                .font_semibold()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_host_editor(None, window, cx);
                                }))
                                .child(Icon::new(IconName::Plus).w(px(15.0)).h(px(15.0)))
                                .child(SharedString::from(new_host_label)),
                        )
                        .child(
                            div()
                                .id("empty-import-ssh")
                                .cursor_pointer()
                                .h(px(38.0))
                                .px(px(16.0))
                                .rounded(px(RADIUS_MD))
                                .bg(rgb_hsla(palette.bg_subtle))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_control))
                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                .text_color(rgb_hsla(palette.text_primary))
                                .text_size(px(FONT_BASE))
                                .font_medium()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_ssh_import_modal(window, cx);
                                }))
                                .child(Icon::new(IconName::Download).w(px(15.0)).h(px(15.0)))
                                .child(SharedString::from(import_full)),
                        )
                        .child(
                            div()
                                .id("empty-local-shell")
                                .cursor_pointer()
                                .h(px(38.0))
                                .px(px(16.0))
                                .rounded(px(RADIUS_MD))
                                .bg(rgb_hsla(palette.bg_subtle))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_control))
                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                .text_color(rgb_hsla(palette.text_primary))
                                .text_size(px(FONT_BASE))
                                .font_medium()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_local_terminal(window, cx);
                                }))
                                .child(Icon::new(IconName::SquareTerminal).w(px(15.0)).h(px(15.0)))
                                .child(SharedString::from(terminal_label)),
                        ),
                ),
        );
    } else if filtered_hosts.is_empty() {
        scroll_body = scroll_body.child(
            div()
                .p(px(24.0))
                .rounded(px(RADIUS_LG))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .text_size(px(FONT_BASE))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(i18n.t("palette.no_results").to_string())),
        );
    } else {
        match view_mode {
            HostViewMode::Grid => {
                let cols: u16 = if viewport_width < 880.0 {
                    2
                } else if viewport_width < 1160.0 {
                    3
                } else {
                    4
                };
                let mut grid = div().grid().grid_cols(cols).w_full().gap(px(14.0));
                for (host, connected) in filtered_hosts {
                    grid = grid.child(render_host_card(
                        host,
                        selected_host_id,
                        connected,
                        palette,
                        cx,
                    ));
                }
                scroll_body = scroll_body.child(grid);
            }
            HostViewMode::List => {
                let mut table = div()
                    .rounded(px(RADIUS_CARD))
                    .bg(rgb_hsla(palette.bg_surface))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .shadow(palette.card_shadow())
                    .flex()
                    .flex_col()
                    .overflow_hidden();
                for (host, connected) in filtered_hosts {
                    let badge = resolve_host_badge(&host, i18n);
                    table = table.child(render_host_list_row(
                        host,
                        badge,
                        selected_host_id,
                        connected,
                        palette,
                        cx,
                    ));
                }
                scroll_body = scroll_body.child(table);
            }
        }
    }

    div()
        .flex()
        .flex_col()
        .size_full()
        .child(toolbar)
        .child(section_header)
        .child(scroll_body)
}

/// Resolve the informative right-side pill for a host row, avoiding noisy "Other" placeholders.
///
/// Priority: explicit group name -> first non-"other" custom tag -> non-Gray tag category ->
/// detected/inferred OS name -> omitted when unknown.
fn resolve_host_badge(host: &HostProfile, i18n: terratty_core::I18n) -> Option<(String, TagColor)> {
    if let Some(ref grp) = host.group_name {
        let trimmed = grp.trim();
        if !trimmed.is_empty() {
            let color = if host.tag_color != TagColor::Gray {
                host.tag_color
            } else {
                host.effective_os().accent_tag_color()
            };
            return Some((trimmed.to_string(), color));
        }
    }
    if let Some(custom_tag) = host
        .tags
        .iter()
        .map(|t| t.trim())
        .find(|t| !t.is_empty() && !t.eq_ignore_ascii_case("other"))
    {
        let color = if host.tag_color != TagColor::Gray {
            host.tag_color
        } else {
            host.effective_os().accent_tag_color()
        };
        return Some((custom_tag.to_string(), color));
    }
    if host.tag_color != TagColor::Gray {
        let tag_key = format!("host.tag.{}", host.tag_color.default_category());
        return Some((i18n.t(&tag_key).to_string(), host.tag_color));
    }
    let effective_os = host.effective_os();
    if effective_os != HostOs::Auto {
        return Some((
            effective_os.display_name().to_string(),
            effective_os.accent_tag_color(),
        ));
    }
    None
}

fn host_tile_colors(
    tag_color: TagColor,
    effective_os: HostOs,
    palette: WarmPalette,
) -> (gpui_kit::Hsla, gpui_kit::Hsla) {
    let resolved = if tag_color != TagColor::Gray {
        tag_color
    } else if effective_os != HostOs::Auto {
        effective_os.accent_tag_color()
    } else {
        TagColor::Gray
    };
    if resolved == TagColor::Gray {
        // Warm signature terracotta badge for completely uncategorized generic servers
        (rgb_hsla(palette.accent), rgb_hsla(palette.on_accent))
    } else {
        palette.tag_pair_hsla(resolved)
    }
}

fn render_host_card(
    host: HostProfile,
    selected_host_id: Option<uuid::Uuid>,
    is_connected: bool,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let host_id = host.id;
    let is_selected = selected_host_id == Some(host_id);
    let effective_os = host.effective_os();
    let (tile_bg, tile_fg) = host_tile_colors(host.tag_color, effective_os, palette);
    let fallback_icon = icon_for_tag(host.tag_color);
    let endpoint = host.endpoint_display();
    let host_for_dbl = host.clone();
    let host_for_connect = host.clone();
    let host_for_edit = host.clone();
    let group_name = SharedString::from(format!("host-card-{host_id}"));

    div()
        .id(("host-card", host_id.as_u128() as usize))
        .group(group_name.clone())
        .relative()
        .cursor_pointer()
        .w_full()
        .min_w_0()
        .h(px(82.0))
        .px(px(14.0))
        .rounded(px(RADIUS_LG))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(if is_selected {
            rgba_hsla(palette.accent_border)
        } else {
            rgba_hsla(palette.border_subtle)
        })
        .shadow(palette.card_shadow())
        .hover(|s| {
            s.bg(rgb_hsla(palette.bg_elevated))
                .border_color(rgba_hsla(palette.accent_border))
        })
        .flex()
        .items_center()
        .gap(px(13.0))
        .on_click(
            cx.listener(move |this, event: &gpui_kit::ClickEvent, window, cx| {
                this.selected_host_id = Some(host_id);
                if event.click_count() >= 2 {
                    this.connect_host(host_for_dbl.clone(), window, cx);
                } else {
                    cx.notify();
                }
            }),
        )
        // Spacious 44x44 warm rounded OS logo tile
        .child(
            div()
                .w(px(44.0))
                .h(px(44.0))
                .flex_shrink_0()
                .rounded(px(11.0))
                .bg(tile_bg)
                .text_color(tile_fg)
                .flex()
                .items_center()
                .justify_center()
                .child(render_os_icon(effective_os, fallback_icon, 21.0, tile_fg)),
        )
        // Host title + endpoint
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(px(3.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .min_w_0()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(FONT_MD))
                                .font_semibold()
                                .text_color(rgb_hsla(palette.text_primary))
                                .truncate()
                                .child(SharedString::from(host.name)),
                        )
                        .children(is_connected.then(|| {
                            div()
                                .w(px(7.0))
                                .h(px(7.0))
                                .flex_shrink_0()
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(palette.ok))
                        })),
                )
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(rgb_hsla(palette.text_muted))
                        .truncate()
                        .child(SharedString::from(endpoint)),
                ),
        )
        // Quiet hover-reveal quick action toolbar
        .child(
            div()
                .absolute()
                .right(px(8.0))
                .top(px(8.0))
                .flex()
                .items_center()
                .gap(px(2.0))
                .px(px(4.0))
                .py(px(3.0))
                .rounded(px(RADIUS_SM))
                .bg(rgb_hsla(palette.bg_elevated))
                .border_1()
                .border_color(rgba_hsla(palette.border_control))
                .shadow(palette.popover_shadow())
                .opacity(0.0)
                .group_hover(group_name, |s| s.opacity(1.0))
                .child(card_action_btn(
                    ("host-card-connect", host_id.as_u128() as usize),
                    IconName::Play,
                    palette,
                    cx.listener(move |this, _, window, cx| {
                        this.connect_host(host_for_connect.clone(), window, cx);
                        cx.stop_propagation();
                    }),
                ))
                .child(card_action_btn(
                    ("host-card-sftp", host_id.as_u128() as usize),
                    IconName::Folder,
                    palette,
                    cx.listener(move |this, _, window, cx| {
                        this.selected_host_id = Some(host_id);
                        this.open_sftp_for_host(host_id, window, cx);
                        cx.stop_propagation();
                    }),
                ))
                .child(card_action_btn(
                    ("host-card-edit", host_id.as_u128() as usize),
                    IconName::Pencil,
                    palette,
                    cx.listener(move |this, _, window, cx| {
                        this.open_host_editor(Some(host_for_edit.clone()), window, cx);
                        cx.stop_propagation();
                    }),
                ))
                .child(card_action_btn(
                    ("host-card-delete", host_id.as_u128() as usize),
                    IconName::Delete,
                    palette,
                    cx.listener(move |this, _, _window, cx| {
                        this.delete_host(host_id, cx);
                        cx.stop_propagation();
                    }),
                )),
        )
}

fn render_host_list_row(
    host: HostProfile,
    badge: Option<(String, TagColor)>,
    selected_host_id: Option<uuid::Uuid>,
    is_connected: bool,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let host_id = host.id;
    let is_selected = selected_host_id == Some(host_id);
    let effective_os = host.effective_os();
    let (tile_bg, tile_fg) = host_tile_colors(host.tag_color, effective_os, palette);
    let fallback_icon = icon_for_tag(host.tag_color);
    let endpoint = host.endpoint_display();
    let host_for_dbl = host.clone();
    let host_for_connect = host.clone();
    let host_for_edit = host.clone();

    div()
        .id(("host-list-row", host_id.as_u128() as usize))
        .cursor_pointer()
        .h(px(56.0))
        .px(px(16.0))
        .border_b_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .bg(if is_selected {
            rgb_hsla(palette.bg_selected)
        } else {
            rgb_hsla(palette.bg_surface)
        })
        .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .on_click(
            cx.listener(move |this, event: &gpui_kit::ClickEvent, window, cx| {
                this.selected_host_id = Some(host_id);
                if event.click_count() >= 2 {
                    this.connect_host(host_for_dbl.clone(), window, cx);
                } else {
                    cx.notify();
                }
            }),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .w(px(34.0))
                        .h(px(34.0))
                        .flex_shrink_0()
                        .rounded(px(9.0))
                        .bg(tile_bg)
                        .text_color(tile_fg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(render_os_icon(effective_os, fallback_icon, 18.0, tile_fg)),
                )
                .child(
                    div()
                        .w(px(210.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(14.5))
                                .font_semibold()
                                .text_color(rgb_hsla(palette.text_primary))
                                .truncate()
                                .child(SharedString::from(host.name)),
                        )
                        .children(is_connected.then(|| {
                            div()
                                .w(px(7.0))
                                .h(px(7.0))
                                .flex_shrink_0()
                                .rounded(px(RADIUS_PILL))
                                .bg(rgb_hsla(palette.ok))
                        })),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(FONT_SM))
                        .text_color(rgb_hsla(palette.text_muted))
                        .truncate()
                        .child(SharedString::from(endpoint)),
                )
                .children(badge.map(|(label, color)| {
                    let (pill_bg, pill_fg) = palette.tag_pair_hsla(color);
                    div()
                        .px(px(8.0))
                        .py(px(2.0))
                        .rounded(px(RADIUS_PILL))
                        .bg(pill_bg)
                        .text_color(pill_fg)
                        .text_size(px(12.0))
                        .font_medium()
                        .child(SharedString::from(label))
                })),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(4.0))
                .child(card_action_btn(
                    ("host-list-connect", host_id.as_u128() as usize),
                    IconName::Play,
                    palette,
                    cx.listener(move |this, _, window, cx| {
                        this.connect_host(host_for_connect.clone(), window, cx);
                        cx.stop_propagation();
                    }),
                ))
                .child(card_action_btn(
                    ("host-list-sftp", host_id.as_u128() as usize),
                    IconName::Folder,
                    palette,
                    cx.listener(move |this, _, window, cx| {
                        this.selected_host_id = Some(host_id);
                        this.open_sftp_for_host(host_id, window, cx);
                        cx.stop_propagation();
                    }),
                ))
                .child(card_action_btn(
                    ("host-list-edit", host_id.as_u128() as usize),
                    IconName::Pencil,
                    palette,
                    cx.listener(move |this, _, window, cx| {
                        this.open_host_editor(Some(host_for_edit.clone()), window, cx);
                        cx.stop_propagation();
                    }),
                ))
                .child(card_action_btn(
                    ("host-list-delete", host_id.as_u128() as usize),
                    IconName::Delete,
                    palette,
                    cx.listener(move |this, _, _window, cx| {
                        this.delete_host(host_id, cx);
                        cx.stop_propagation();
                    }),
                )),
        )
}

fn render_known_hosts_view(
    workspace: &WorkspaceView,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let state = workspace.app_state.read(cx);
    let i18n = state.i18n;
    let query = workspace
        .known_hosts_search_input
        .read(cx)
        .value()
        .trim()
        .to_ascii_lowercase();
    let records = state.list_all_known_hosts();
    let filtered: Vec<_> = records
        .into_iter()
        .filter(|r| {
            query.is_empty()
                || r.host_pattern.to_ascii_lowercase().contains(&query)
                || r.key_type.to_ascii_lowercase().contains(&query)
                || r.fingerprint_sha256.to_ascii_lowercase().contains(&query)
        })
        .collect();

    let title = i18n.t("known_hosts.title").to_string();
    let subtitle = i18n.t("known_hosts.subtitle").to_string();
    let empty_text = i18n.t("known_hosts.empty").to_string();
    let source_file = i18n.t("known_hosts.source_file").to_string();
    let source_vault = i18n.t("known_hosts.source_vault").to_string();
    let remove_label = i18n.t("known_hosts.remove").to_string();
    let (icon_bg, icon_fg) = palette.tag_pair_hsla(TagColor::Teal);

    let mut list_box = div()
        .id("known-hosts-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .rounded(px(RADIUS_CARD))
        .bg(rgb_hsla(palette.bg_surface))
        .border_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .shadow(palette.card_shadow())
        .flex()
        .flex_col();

    if filtered.is_empty() {
        list_box = list_box.child(
            div()
                .p(px(28.0))
                .text_size(px(FONT_BASE))
                .text_color(rgb_hsla(palette.text_muted))
                .child(SharedString::from(empty_text)),
        );
    } else {
        for (idx, record) in filtered.into_iter().enumerate() {
            let (src_text, src_color) = match record.source {
                KnownHostSource::SystemFile => (source_file.clone(), TagColor::Sky),
                KnownHostSource::Vault => (source_vault.clone(), TagColor::Sage),
            };
            let (s_bg, s_fg) = palette.tag_pair_hsla(src_color);
            let (k_bg, k_fg) = palette.tag_pair_hsla(TagColor::Sand);
            let rec_for_del = record.clone();

            list_box = list_box.child(
                div()
                    .id(("known-host-row", idx))
                    .px(px(18.0))
                    .py(px(14.0))
                    .border_b_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .hover(|s| s.bg(rgba_hsla(palette.bg_hover)))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(14.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(FONT_MD))
                                            .font_semibold()
                                            .text_color(rgb_hsla(palette.text_primary))
                                            .truncate()
                                            .child(SharedString::from(record.host_pattern)),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .flex_shrink_0()
                                            .rounded(px(RADIUS_PILL))
                                            .bg(k_bg)
                                            .text_color(k_fg)
                                            .text_size(px(12.0))
                                            .font_medium()
                                            .child(SharedString::from(record.key_type)),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .flex_shrink_0()
                                            .rounded(px(RADIUS_PILL))
                                            .bg(s_bg)
                                            .text_color(s_fg)
                                            .text_size(px(12.0))
                                            .font_medium()
                                            .child(SharedString::from(src_text)),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(rgb_hsla(palette.text_muted))
                                    .truncate()
                                    .child(SharedString::from(record.fingerprint_sha256)),
                            ),
                    )
                    .child(
                        div()
                            .id(("known-host-del", idx))
                            .cursor_pointer()
                            .px(px(12.0))
                            .py(px(6.0))
                            .flex_shrink_0()
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.danger_soft))
                            .text_color(rgb_hsla(palette.danger))
                            .text_size(px(FONT_SM))
                            .font_medium()
                            .hover(|s| s.opacity(0.85))
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.delete_known_host_record(rec_for_del.clone(), cx);
                            }))
                            .child(SharedString::from(remove_label.clone())),
                    ),
            );
        }
    }

    div()
        .flex()
        .flex_col()
        .size_full()
        .p(px(24.0))
        .gap(px(14.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(
                    div()
                        .w(px(38.0))
                        .h(px(38.0))
                        .rounded(px(RADIUS_MD))
                        .bg(icon_bg)
                        .text_color(icon_fg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(Icon::new(IconName::ShieldCheck).w(px(19.0)).h(px(19.0))),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(FONT_LG))
                                .font_semibold()
                                .text_color(rgb_hsla(palette.text_primary))
                                .child(SharedString::from(title)),
                        )
                        .child(
                            div()
                                .text_size(px(FONT_SM))
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(subtitle)),
                        ),
                ),
        )
        .child(
            Input::new(&workspace.known_hosts_search_input)
                .prefix(
                    Icon::new(IconName::Search)
                        .w(px(15.0))
                        .h(px(15.0))
                        .text_color(rgb_hsla(palette.text_muted)),
                )
                .h(px(36.0)),
        )
        .child(list_box)
}

fn card_action_btn(
    id: impl Into<gpui_kit::ElementId>,
    icon: IconName,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut gpui_kit::Window, &mut gpui_kit::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .w(px(26.0))
        .h(px(26.0))
        .rounded(px(RADIUS_XS))
        .flex()
        .items_center()
        .justify_center()
        .text_color(rgb_hsla(palette.text_secondary))
        .hover(|s| {
            s.bg(rgb_hsla(palette.bg_surface))
                .text_color(rgb_hsla(palette.text_primary))
        })
        .on_click(on_click)
        .child(Icon::new(icon).w(px(14.0)).h(px(14.0)))
}

fn icon_for_tag(color: TagColor) -> IconName {
    match color {
        TagColor::Rose => IconName::Server,
        TagColor::Butter => IconName::Zap,
        TagColor::Sage => IconName::Cpu,
        TagColor::Sky => IconName::Globe,
        TagColor::Lilac => IconName::ShieldCheck,
        TagColor::Teal => IconName::Database,
        TagColor::Sand => IconName::SquareTerminal,
        TagColor::Peach => IconName::ArrowRightLeft,
        TagColor::Gray => IconName::Server,
    }
}
