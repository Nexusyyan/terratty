use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::input::Input;
use gpui_kit::{
    Context, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use terratty_core::{HostProfile, TagColor};

use crate::theme::{
    RADIUS_MD, RADIUS_PILL, RADIUS_SM, RADIUS_XS, SIDEBAR_WIDTH, WarmPalette, rgb_hsla, rgba_hsla,
};
use crate::workspace::WorkspaceView;

/// Render the collapsible `240px` cozy Host Vault sidebar (`04-notion-arc-warm`).
///
/// Follows `DESIGN.md` named invariants:
/// - `28x28` rounded (`9px`) calibrated pastel SVG icon tiles (zero emojis).
/// - Calibrated 9-hue pastel server tags.
/// - Hover-reveal calm rule: row actions remain quiet until row hover/selection.
pub fn render_sidebar(
    workspace: &WorkspaceView,
    palette: WarmPalette,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    let state = workspace.app_state.read(cx);
    let i18n = state.i18n;
    let query = workspace
        .sidebar_search_input
        .read(cx)
        .value()
        .to_string()
        .trim()
        .to_ascii_lowercase();
    let selected_tag = workspace.selected_tag_filter;
    let selected_host_id = workspace.selected_host_id;

    let filtered_hosts: Vec<HostProfile> = state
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
        .cloned()
        .collect();

    let total_hosts = state.hosts.len();
    let title_hosts = i18n.t("sidebar.hosts").to_string();
    let all_hosts_label = i18n.t("sidebar.all_hosts").to_string();
    let empty_title = i18n.t("sidebar.empty_title").to_string();
    let empty_hint = i18n.t("sidebar.empty_hint").to_string();
    let add_host_label = i18n.t("sidebar.add_host").to_string();
    let import_label = i18n.t("sidebar.import_ssh_config").to_string();

    // Determine which tag colors are currently used so filter pills stay uncluttered.
    let mut present_tags: Vec<(TagColor, usize)> = Vec::new();
    for tag in TagColor::ALL {
        let count = state.hosts.iter().filter(|h| h.tag_color == tag).count();
        if count > 0 {
            present_tags.push((tag, count));
        }
    }

    let mut host_list = div()
        .id("sidebar-host-list")
        .flex()
        .flex_col()
        .flex_1()
        .overflow_y_scroll()
        .gap(px(4.0))
        .px(px(8.0))
        .py(px(6.0));

    if filtered_hosts.is_empty() {
        host_list = host_list.child(
            div()
                .mt(px(24.0))
                .px(px(12.0))
                .py(px(16.0))
                .rounded(px(RADIUS_MD))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .w(px(34.0))
                        .h(px(34.0))
                        .rounded(px(RADIUS_SM))
                        .bg(rgb_hsla(palette.tag_pair(TagColor::Sand).0))
                        .text_color(rgb_hsla(palette.tag_pair(TagColor::Sand).1))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(Icon::new(IconName::Server)),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(empty_title)),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_muted))
                        .child(SharedString::from(empty_hint)),
                ),
        );
    } else {
        for host in filtered_hosts {
            let host_id = host.id;
            let is_selected = selected_host_id == Some(host_id);
            let is_connected = state.get_live_ssh_session(host_id).is_some();
            let (tile_bg, tile_fg) = palette.tag_pair_hsla(host.tag_color);
            let icon = icon_for_tag(host.tag_color);
            let endpoint = host.endpoint_display();
            let tag_key = format!("host.tag.{}", host.tag_color.default_category());
            let tag_text = i18n.t(&tag_key).to_string();
            let host_for_connect = host.clone();
            let host_for_edit = host.clone();

            let row_bg = if is_selected {
                rgb_hsla(palette.bg_surface)
            } else {
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0))
            };
            let row_border = if is_selected {
                rgba_hsla(palette.border_subtle)
            } else {
                rgba_hsla(terratty_term::TermRgba::new(0, 0, 0, 0))
            };

            let group_name = SharedString::from(format!("host-row-{host_id}"));

            host_list = host_list.child(
                div()
                    .id(("sidebar-host", host_id.as_u128() as usize))
                    .group(group_name.clone())
                    .relative()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .px(px(8.0))
                    .py(px(7.0))
                    .rounded(px(12.0))
                    .bg(row_bg)
                    .border_1()
                    .border_color(row_border)
                    .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                    .on_click(
                        cx.listener(move |this, event: &gpui_kit::ClickEvent, window, cx| {
                            this.selected_host_id = Some(host_id);
                            if event.click_count() >= 2 {
                                this.connect_host(host_for_connect.clone(), window, cx);
                            } else {
                                cx.notify();
                            }
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .min_w_0()
                            .flex_1()
                            // 28x28 rounded (9px) calibrated pastel icon tile
                            .child(
                                div()
                                    .w(px(28.0))
                                    .h(px(28.0))
                                    .flex_shrink_0()
                                    .rounded(px(RADIUS_SM))
                                    .bg(tile_bg)
                                    .text_color(tile_fg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(Icon::new(icon)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .flex_1()
                                    .gap(px(1.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(5.0))
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .font_semibold()
                                                    .text_color(rgb_hsla(palette.text_primary))
                                                    .truncate()
                                                    .child(SharedString::from(host.name.clone())),
                                            )
                                            .children(is_connected.then(|| {
                                                div()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .flex_shrink_0()
                                                    .rounded(px(RADIUS_PILL))
                                                    .bg(rgb_hsla(palette.ok))
                                            }))
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(5.0))
                                                    .py(px(1.0))
                                                    .rounded(px(RADIUS_PILL))
                                                    .bg(tile_bg)
                                                    .text_color(tile_fg)
                                                    .text_xs()
                                                    .child(SharedString::from(tag_text)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb_hsla(palette.text_muted))
                                            .truncate()
                                            .child(SharedString::from(endpoint)),
                                    ),
                            ),
                    )
                    // Hover-reveal calm row actions overlay (consumes 0px flow width at rest)
                    .child(
                        div()
                            .absolute()
                            .right(px(6.0))
                            .top(px(8.0))
                            .flex()
                            .items_center()
                            .gap(px(2.0))
                            .px(px(4.0))
                            .py(px(2.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.bg_elevated))
                            .border_1()
                            .border_color(rgba_hsla(palette.border_control))
                            .shadow(palette.popover_shadow())
                            .opacity(0.0)
                            .group_hover(group_name, |s| s.opacity(1.0))
                            .child(row_mini_btn(
                                ("host-connect", host_id.as_u128() as usize),
                                IconName::Play,
                                palette,
                                {
                                    let h = host.clone();
                                    cx.listener(move |this, _, window, cx| {
                                        this.connect_host(h.clone(), window, cx);
                                        cx.stop_propagation();
                                    })
                                },
                            ))
                            .child(row_mini_btn(
                                ("host-sftp", host_id.as_u128() as usize),
                                IconName::Folder,
                                palette,
                                cx.listener(move |this, _, window, cx| {
                                    this.selected_host_id = Some(host_id);
                                    this.open_sftp_for_host(host_id, window, cx);
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(row_mini_btn(
                                ("host-edit", host_id.as_u128() as usize),
                                IconName::Pencil,
                                palette,
                                cx.listener(move |this, _, window, cx| {
                                    this.open_host_editor(Some(host_for_edit.clone()), window, cx);
                                    cx.stop_propagation();
                                }),
                            ))
                            .child(row_mini_btn(
                                ("host-delete", host_id.as_u128() as usize),
                                IconName::Delete,
                                palette,
                                cx.listener(move |this, _, _window, cx| {
                                    this.delete_host(host_id, cx);
                                    cx.stop_propagation();
                                }),
                            )),
                    ),
            );
        }
    }

    // Tag filter pills strip with category color dots & subtle bottom divider
    let mut filter_pills = div()
        .flex()
        .flex_wrap()
        .gap(px(4.0))
        .px(px(10.0))
        .pb(px(8.0))
        .border_b_1()
        .border_color(rgba_hsla(palette.border_subtle))
        .child(tag_filter_pill(
            "filter-all",
            format!("{all_hosts_label} ({total_hosts})"),
            None,
            selected_tag.is_none(),
            palette,
            cx.listener(|this, _, _window, cx| {
                this.selected_tag_filter = None;
                cx.notify();
            }),
        ));

    for (tag, count) in present_tags {
        let key = format!("host.tag.{}", tag.default_category());
        let label = format!("{} ({count})", i18n.t(&key));
        let is_active = selected_tag == Some(tag);
        filter_pills = filter_pills.child(tag_filter_pill(
            ("filter-tag", tag as usize),
            label,
            Some(tag),
            is_active,
            palette,
            cx.listener(move |this, _, _window, cx| {
                this.selected_tag_filter = if this.selected_tag_filter == Some(tag) {
                    None
                } else {
                    Some(tag)
                };
                cx.notify();
            }),
        ));
    }

    div()
        .w(px(SIDEBAR_WIDTH))
        .h_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .bg(rgb_hsla(palette.bg_sidebar))
        .border_r_1()
        .border_color(rgba_hsla(palette.border_subtle))
        // Sidebar header & search input
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .px(px(10.0))
                .pt(px(10.0))
                .pb(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb_hsla(palette.text_secondary))
                                .child(SharedString::from(title_hosts)),
                        )
                        .child(
                            div()
                                .px(px(6.0))
                                .py(px(1.0))
                                .rounded(px(RADIUS_PILL))
                                .bg(rgba_hsla(palette.accent_soft))
                                .text_xs()
                                .text_color(rgb_hsla(palette.accent_text))
                                .child(SharedString::from(total_hosts.to_string())),
                        ),
                )
                .child(Input::new(&workspace.sidebar_search_input)),
        )
        .child(filter_pills)
        .child(host_list)
        // Footer actions: warm terracotta primary Add Host + secondary Import ~/.ssh/config
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .p(px(10.0))
                .border_t_1()
                .border_color(rgba_hsla(palette.border_subtle))
                .child(
                    div()
                        .id("sidebar-add-host-btn")
                        .cursor_pointer()
                        .h(px(33.0))
                        .px(px(10.0))
                        .rounded(px(RADIUS_MD))
                        .bg(rgb_hsla(palette.accent))
                        .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                        .shadow(palette.card_shadow())
                        .text_color(rgb_hsla(palette.on_accent))
                        .text_xs()
                        .font_semibold()
                        .flex()
                        .items_center()
                        .justify_center()
                        .gap(px(6.0))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_host_editor(None, window, cx);
                        }))
                        .child(Icon::new(IconName::Plus))
                        .child(SharedString::from(add_host_label)),
                )
                .child(
                    div()
                        .id("sidebar-import-ssh-btn")
                        .cursor_pointer()
                        .h(px(31.0))
                        .px(px(10.0))
                        .rounded(px(RADIUS_MD))
                        .bg(rgb_hsla(palette.bg_surface))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_control))
                        .shadow(palette.card_shadow())
                        .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                        .text_color(rgb_hsla(palette.text_primary))
                        .text_xs()
                        .font_medium()
                        .flex()
                        .items_center()
                        .justify_center()
                        .gap(px(6.0))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_ssh_import_modal(window, cx);
                        }))
                        .child(Icon::new(IconName::Download))
                        .child(SharedString::from(import_label)),
                ),
        )
}

fn tag_filter_pill(
    id: impl Into<gpui_kit::ElementId>,
    label: String,
    dot_color: Option<TagColor>,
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
            rgb_hsla(palette.bg_subtle),
            rgb_hsla(palette.text_secondary),
            rgba_hsla(palette.border_subtle),
        )
    };

    let mut pill = div()
        .id(id)
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(px(4.0))
        .px(px(7.0))
        .py(px(2.0))
        .rounded(px(RADIUS_PILL))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_xs()
        .text_color(fg)
        .hover(|s| s.bg(rgb_hsla(palette.bg_surface)))
        .on_click(on_click);
    if active {
        pill = pill.font_medium().shadow(palette.card_shadow());
    }
    if let Some(tag) = dot_color {
        let (_, dot_fg) = palette.tag_pair_hsla(tag);
        pill = pill.child(
            div()
                .w(px(5.0))
                .h(px(5.0))
                .rounded(px(RADIUS_PILL))
                .bg(dot_fg),
        );
    }
    pill.child(SharedString::from(label))
}

fn row_mini_btn(
    id: impl Into<gpui_kit::ElementId>,
    icon: IconName,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut gpui_kit::Window, &mut gpui_kit::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .cursor_pointer()
        .w(px(22.0))
        .h(px(22.0))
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
        .child(Icon::new(icon))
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
