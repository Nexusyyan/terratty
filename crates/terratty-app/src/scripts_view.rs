use std::collections::{BTreeSet, HashMap};

use chrono::Utc;
use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::Icon;
use gpui_kit::component::dock::{BasePanel, Panel, PanelEvent};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::{
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, Focusable, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Window,
    div, px,
};
use terratty_core::{QuickScript, ScriptParam, TagColor};
use uuid::Uuid;

use crate::state::AppState;
use crate::theme::{
    RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, WarmPalette, rgb_hsla, rgba_hsla,
};

/// Event emitted when a script requests insertion or execution in terminal pane(s).
#[derive(Debug, Clone)]
pub struct ScriptDispatchEvent {
    pub command: String,
    pub execute: bool,
    pub broadcast: bool,
}

struct ScriptEditorState {
    editing_id: Option<Uuid>,
    name_input: Entity<InputState>,
    category_input: Entity<InputState>,
    body_input: Entity<InputState>,
    auto_run: bool,
}

struct ParamPromptState {
    script: QuickScript,
    execute: bool,
    broadcast: bool,
    inputs: Vec<(String, Entity<InputState>)>,
}

struct BroadcastConfirmState {
    command: String,
    execute: bool,
}

/// Complete Quick Scripts panel wired to `terratty_core::Vault` with category filtering,
/// `{{var}}` parameter prompts, Insert/Run dispatch, and explicit broadcast safety confirmation.
pub struct ScriptsPanel {
    app_state: Entity<AppState>,
    focus_handle: FocusHandle,
    search_input: Entity<InputState>,
    selected_category: Option<String>,
    broadcast_mode: bool,
    editor: Option<ScriptEditorState>,
    param_prompt: Option<ParamPromptState>,
    broadcast_confirm: Option<BroadcastConfirmState>,
}

impl ScriptsPanel {
    pub fn new(app_state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search_placeholder = app_state
            .read(cx)
            .i18n
            .t("scripts.search_placeholder")
            .to_string();
        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder(search_placeholder));
        Self {
            app_state,
            focus_handle: cx.focus_handle(),
            search_input,
            selected_category: None,
            broadcast_mode: false,
            editor: None,
            param_prompt: None,
            broadcast_confirm: None,
        }
    }

    fn open_editor(
        &mut self,
        existing: Option<QuickScript>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (editing_id, name_val, cat_val, body_val, auto_run) = match existing {
            Some(s) => (Some(s.id), s.name, s.category, s.body, s.auto_run),
            None => (None, String::new(), "ops".to_string(), String::new(), false),
        };
        let i18n = self.app_state.read(cx).i18n;
        let name_ph = i18n.t("scripts.field.name").to_string();
        let cat_ph = i18n.t("scripts.field.category").to_string();
        let body_ph = i18n.t("scripts.field.body").to_string();

        let name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(name_ph)
                .default_value(name_val)
        });
        let category_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(cat_ph)
                .default_value(cat_val)
        });
        let body_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(body_ph)
                .default_value(body_val)
        });

        self.editor = Some(ScriptEditorState {
            editing_id,
            name_input,
            category_input,
            body_input,
            auto_run,
        });
        cx.notify();
    }

    fn save_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.editor.take() else {
            return;
        };
        let name = editor.name_input.read(cx).value().trim().to_string();
        let category = editor.category_input.read(cx).value().trim().to_string();
        let body = editor.body_input.read(cx).value().to_string();
        if name.is_empty() || body.trim().is_empty() {
            return;
        }
        let category = if category.is_empty() {
            "ops".to_string()
        } else {
            category
        };
        let param_names = QuickScript::extract_param_names(&body);
        let params: Vec<ScriptParam> = param_names
            .into_iter()
            .map(|p| ScriptParam {
                label: p.clone(),
                name: p,
                default_value: None,
                required: true,
            })
            .collect();

        let now = Utc::now();
        let script = QuickScript {
            id: editor.editing_id.unwrap_or_else(Uuid::new_v4),
            name,
            category,
            body,
            params,
            auto_run: editor.auto_run,
            created_at: now,
            updated_at: now,
        };
        self.app_state.update(cx, |state, _| {
            let _ = state.upsert_script(script);
        });
        cx.notify();
    }

    fn trigger_script(
        &mut self,
        script: QuickScript,
        execute: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let names = QuickScript::extract_param_names(&script.body);
        if !names.is_empty() {
            let mut inputs = Vec::with_capacity(names.len());
            for name in names {
                let default = script
                    .params
                    .iter()
                    .find(|p| p.name == name)
                    .and_then(|p| p.default_value.clone())
                    .unwrap_or_default();
                let label = name.clone();
                let input = cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder(label)
                        .default_value(default)
                });
                inputs.push((name, input));
            }
            self.param_prompt = Some(ParamPromptState {
                script,
                execute,
                broadcast: self.broadcast_mode,
                inputs,
            });
            cx.notify();
            return;
        }

        self.dispatch_or_confirm(script.body, execute, self.broadcast_mode, cx);
    }

    fn dispatch_or_confirm(
        &mut self,
        command: String,
        execute: bool,
        broadcast: bool,
        cx: &mut Context<Self>,
    ) {
        if broadcast {
            self.broadcast_confirm = Some(BroadcastConfirmState { command, execute });
            cx.notify();
        } else {
            cx.emit(ScriptDispatchEvent {
                command,
                execute,
                broadcast: false,
            });
        }
    }

    fn submit_param_prompt(&mut self, cx: &mut Context<Self>) {
        let Some(prompt) = self.param_prompt.take() else {
            return;
        };
        let mut values = HashMap::new();
        for (name, input) in &prompt.inputs {
            values.insert(name.clone(), input.read(cx).value().to_string());
        }
        let rendered = prompt.script.render(&values);
        self.dispatch_or_confirm(rendered, prompt.execute, prompt.broadcast, cx);
    }
}

impl EventEmitter<PanelEvent> for ScriptsPanel {}
impl EventEmitter<ScriptDispatchEvent> for ScriptsPanel {}

impl Focusable for ScriptsPanel {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl BasePanel for ScriptsPanel {
    fn panel_name(&self) -> &'static str {
        "scripts_panel"
    }
}

impl Panel for ScriptsPanel {
    fn tab_name(&self, cx: &App) -> Option<SharedString> {
        Some(SharedString::from(
            self.app_state.read(cx).i18n.t("scripts.title").to_string(),
        ))
    }

    fn title(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        SharedString::from(self.app_state.read(cx).i18n.t("scripts.title").to_string())
    }
}

impl Render for ScriptsPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let system_dark = matches!(
            window.appearance(),
            gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
        );
        let state = self.app_state.read(cx);
        let palette = state.palette(system_dark);
        let i18n = state.i18n;
        let query = self
            .search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();

        let categories: BTreeSet<String> =
            state.scripts.iter().map(|s| s.category.clone()).collect();

        let filtered: Vec<QuickScript> = state
            .scripts
            .iter()
            .filter(|s| {
                if let Some(ref cat) = self.selected_category
                    && &s.category != cat
                {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                s.name.to_ascii_lowercase().contains(&query)
                    || s.body.to_ascii_lowercase().contains(&query)
                    || s.category.to_ascii_lowercase().contains(&query)
            })
            .cloned()
            .collect();

        let title = i18n.t("scripts.title").to_string();
        let add_label = i18n.t("scripts.add").to_string();
        let all_label = i18n.t("scripts.all_categories").to_string();
        let broadcast_label = i18n.t("scripts.broadcast_mode").to_string();
        let insert_label = i18n.t("scripts.insert").to_string();
        let run_label = i18n.t("scripts.run").to_string();
        let empty_title = i18n.t("scripts.empty_title").to_string();
        let empty_hint = i18n.t("scripts.empty_hint").to_string();
        let save_label = i18n.t("common.save").to_string();
        let cancel_label = i18n.t("common.cancel").to_string();
        let confirm_broadcast = i18n.t("scripts.run_broadcast").to_string();
        let broadcast_warning = i18n.t("scripts.broadcast_warning").to_string();
        let params_title = i18n.t("scripts.params_title").to_string();

        let mut cat_strip = div().flex().flex_wrap().gap(px(5.0)).child(category_pill(
            "scripts-cat-all",
            all_label,
            self.selected_category.is_none(),
            palette,
            cx.listener(|this, _, _, cx| {
                this.selected_category = None;
                cx.notify();
            }),
        ));

        for cat in categories {
            let active = self.selected_category.as_deref() == Some(cat.as_str());
            let cat_clone = cat.clone();
            cat_strip = cat_strip.child(category_pill(
                SharedString::from(format!("scripts-cat-{cat}")),
                cat,
                active,
                palette,
                cx.listener(move |this, _, _, cx| {
                    this.selected_category = Some(cat_clone.clone());
                    cx.notify();
                }),
            ));
        }

        let mut container = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb_hsla(palette.bg_canvas))
            .p(px(24.0))
            .gap(px(14.0))
            // Header
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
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
                                    .bg(palette.tag_pair_hsla(TagColor::Lilac).0)
                                    .text_color(palette.tag_pair_hsla(TagColor::Lilac).1)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(Icon::new(IconName::Code).w(px(19.0)).h(px(19.0))),
                            )
                            .child(
                                div()
                                    .text_size(px(17.0))
                                    .font_semibold()
                                    .text_color(rgb_hsla(palette.text_primary))
                                    .child(SharedString::from(title)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .id("scripts-broadcast-toggle")
                                    .cursor_pointer()
                                    .h(px(34.0))
                                    .px(px(12.0))
                                    .rounded(px(RADIUS_PILL))
                                    .bg(if self.broadcast_mode {
                                        rgb_hsla(palette.warn_soft)
                                    } else {
                                        rgb_hsla(palette.bg_subtle)
                                    })
                                    .border_1()
                                    .border_color(rgba_hsla(palette.border_subtle))
                                    .flex()
                                    .items_center()
                                    .text_size(px(13.0))
                                    .font_medium()
                                    .text_color(if self.broadcast_mode {
                                        rgb_hsla(palette.warn)
                                    } else {
                                        rgb_hsla(palette.text_secondary)
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.broadcast_mode = !this.broadcast_mode;
                                        cx.notify();
                                    }))
                                    .child(SharedString::from(broadcast_label)),
                            )
                            .child(
                                div()
                                    .id("scripts-new-btn")
                                    .cursor_pointer()
                                    .h(px(36.0))
                                    .px(px(15.0))
                                    .rounded(px(RADIUS_MD))
                                    .bg(rgb_hsla(palette.accent))
                                    .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                                    .shadow(palette.card_shadow())
                                    .text_color(rgb_hsla(palette.on_accent))
                                    .text_size(px(14.0))
                                    .font_semibold()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_editor(None, window, cx);
                                    }))
                                    .child(Icon::new(IconName::Plus).w(px(15.0)).h(px(15.0)))
                                    .child(SharedString::from(add_label)),
                            ),
                    ),
            )
            .child(
                Input::new(&self.search_input)
                    .prefix(
                        Icon::new(IconName::Search)
                            .w(px(15.0))
                            .h(px(15.0))
                            .text_color(rgb_hsla(palette.text_muted)),
                    )
                    .h(px(36.0)),
            )
            .child(cat_strip);

        // Broadcast confirmation banner
        if let Some(ref pending) = self.broadcast_confirm {
            let cmd = pending.command.clone();
            let exec = pending.execute;
            container = container.child(
                div()
                    .p(px(12.0))
                    .rounded(px(RADIUS_LG))
                    .bg(rgb_hsla(palette.warn_soft))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_strong))
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb_hsla(palette.warn))
                            .child(SharedString::from(broadcast_warning)),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.bg_surface))
                            .text_xs()
                            .text_color(rgb_hsla(palette.text_primary))
                            .child(SharedString::from(cmd.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("scripts-confirm-broadcast")
                                    .cursor_pointer()
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.danger))
                                    .text_color(rgb_hsla(palette.on_accent))
                                    .text_xs()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.broadcast_confirm = None;
                                        cx.emit(ScriptDispatchEvent {
                                            command: cmd.clone(),
                                            execute: exec,
                                            broadcast: true,
                                        });
                                        cx.notify();
                                    }))
                                    .child(SharedString::from(confirm_broadcast)),
                            )
                            .child(
                                div()
                                    .id("scripts-cancel-broadcast")
                                    .cursor_pointer()
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.bg_surface))
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.broadcast_confirm = None;
                                        cx.notify();
                                    }))
                                    .child(SharedString::from(cancel_label.clone())),
                            ),
                    ),
            );
        }

        // Inline add/edit form
        if let Some(ref editor) = self.editor {
            container = container.child(
                div()
                    .p(px(12.0))
                    .rounded(px(RADIUS_LG))
                    .bg(rgb_hsla(palette.bg_surface))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_strong))
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(Input::new(&editor.name_input))
                    .child(Input::new(&editor.category_input))
                    .child(Input::new(&editor.body_input))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("script-editor-cancel")
                                    .cursor_pointer()
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.bg_subtle))
                                    .text_color(rgb_hsla(palette.text_secondary))
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.editor = None;
                                        cx.notify();
                                    }))
                                    .child(SharedString::from(cancel_label.clone())),
                            )
                            .child(
                                div()
                                    .id("script-editor-save")
                                    .cursor_pointer()
                                    .px(px(12.0))
                                    .py(px(5.0))
                                    .rounded(px(RADIUS_SM))
                                    .bg(rgb_hsla(palette.accent))
                                    .text_color(rgb_hsla(palette.on_accent))
                                    .text_xs()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_editor(cx);
                                    }))
                                    .child(SharedString::from(save_label)),
                            ),
                    ),
            );
        }

        // Inline {{var}} parameter prompt
        if let Some(ref prompt) = self.param_prompt {
            let mut prompt_box = div()
                .p(px(12.0))
                .rounded(px(RADIUS_LG))
                .bg(rgb_hsla(palette.bg_surface))
                .border_1()
                .border_color(rgba_hsla(palette.accent_border))
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb_hsla(palette.text_primary))
                        .child(SharedString::from(format!(
                            "{params_title}: {}",
                            prompt.script.name
                        ))),
                );

            for (name, input) in &prompt.inputs {
                prompt_box = prompt_box.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb_hsla(palette.text_muted))
                                .child(SharedString::from(format!("{{{{{name}}}}}"))),
                        )
                        .child(Input::new(input)),
                );
            }

            prompt_box = prompt_box.child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("script-param-cancel")
                            .cursor_pointer()
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.bg_subtle))
                            .text_color(rgb_hsla(palette.text_secondary))
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.param_prompt = None;
                                cx.notify();
                            }))
                            .child(SharedString::from(cancel_label)),
                    )
                    .child(
                        div()
                            .id("script-param-submit")
                            .cursor_pointer()
                            .px(px(12.0))
                            .py(px(5.0))
                            .rounded(px(RADIUS_SM))
                            .bg(rgb_hsla(palette.accent))
                            .text_color(rgb_hsla(palette.on_accent))
                            .text_xs()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.submit_param_prompt(cx);
                            }))
                            .child(SharedString::from(if prompt.execute {
                                run_label.clone()
                            } else {
                                insert_label.clone()
                            })),
                    ),
            );
            container = container.child(prompt_box);
        }

        // Script cards list
        let mut cards = div()
            .id("scripts-cards-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .overflow_y_scroll()
            .gap(px(8.0));

        if filtered.is_empty() {
            cards = cards.child(
                div()
                    .p(px(20.0))
                    .rounded(px(RADIUS_LG))
                    .bg(rgb_hsla(palette.bg_surface))
                    .border_1()
                    .border_color(rgba_hsla(palette.border_subtle))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_sm()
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
            for script in filtered {
                let script_id = script.id;
                let (pill_bg, pill_fg) =
                    palette.tag_pair_hsla(TagColor::for_category(&script.category));
                let s_insert = script.clone();
                let s_run = script.clone();
                let s_edit = script.clone();
                let group = SharedString::from(format!("script-card-{script_id}"));

                cards = cards.child(
                    div()
                        .id(("script-card", script_id.as_u128() as usize))
                        .group(group.clone())
                        .p(px(16.0))
                        .rounded(px(RADIUS_LG))
                        .bg(rgb_hsla(palette.bg_surface))
                        .border_1()
                        .border_color(rgba_hsla(palette.border_subtle))
                        .shadow(palette.card_shadow())
                        .hover(|s| s.border_color(rgba_hsla(palette.border_strong)))
                        .flex()
                        .flex_col()
                        .gap(px(10.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .text_size(px(15.0))
                                                .font_semibold()
                                                .text_color(rgb_hsla(palette.text_primary))
                                                .child(SharedString::from(script.name.clone())),
                                        )
                                        .child(
                                            div()
                                                .px(px(8.0))
                                                .py(px(2.0))
                                                .rounded(px(RADIUS_PILL))
                                                .bg(pill_bg)
                                                .text_color(pill_fg)
                                                .text_size(px(12.5))
                                                .font_medium()
                                                .child(SharedString::from(script.category.clone())),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .id(("script-edit", script_id.as_u128() as usize))
                                                .cursor_pointer()
                                                .p(px(5.0))
                                                .rounded(px(RADIUS_SM))
                                                .opacity(0.0)
                                                .group_hover(group.clone(), |s| s.opacity(1.0))
                                                .text_color(rgb_hsla(palette.text_secondary))
                                                .hover(|s| {
                                                    s.bg(rgba_hsla(palette.bg_hover))
                                                        .text_color(rgb_hsla(palette.text_primary))
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.open_editor(
                                                            Some(s_edit.clone()),
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(
                                                    Icon::new(IconName::Pencil)
                                                        .w(px(15.0))
                                                        .h(px(15.0)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id(("script-del", script_id.as_u128() as usize))
                                                .cursor_pointer()
                                                .p(px(5.0))
                                                .rounded(px(RADIUS_SM))
                                                .opacity(0.0)
                                                .group_hover(group, |s| s.opacity(1.0))
                                                .text_color(rgb_hsla(palette.danger))
                                                .hover(|s| s.bg(rgb_hsla(palette.danger_soft)))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.app_state.update(cx, |st, _| {
                                                        let _ = st.delete_script(script_id);
                                                    });
                                                    cx.notify();
                                                }))
                                                .child(
                                                    Icon::new(IconName::Delete)
                                                        .w(px(15.0))
                                                        .h(px(15.0)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id(("script-insert", script_id.as_u128() as usize))
                                                .cursor_pointer()
                                                .px(px(12.0))
                                                .py(px(5.0))
                                                .rounded(px(RADIUS_SM))
                                                .bg(rgb_hsla(palette.bg_subtle))
                                                .border_1()
                                                .border_color(rgba_hsla(palette.border_subtle))
                                                .hover(|s| s.bg(rgb_hsla(palette.bg_selected)))
                                                .text_size(px(13.0))
                                                .font_medium()
                                                .text_color(rgb_hsla(palette.text_primary))
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.trigger_script(
                                                            s_insert.clone(),
                                                            false,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(SharedString::from(insert_label.clone())),
                                        )
                                        .child(
                                            div()
                                                .id(("script-run", script_id.as_u128() as usize))
                                                .cursor_pointer()
                                                .px(px(12.0))
                                                .py(px(5.0))
                                                .rounded(px(RADIUS_SM))
                                                .bg(rgb_hsla(palette.accent))
                                                .hover(|s| s.bg(rgb_hsla(palette.accent_hover)))
                                                .text_color(rgb_hsla(palette.on_accent))
                                                .text_size(px(13.0))
                                                .font_semibold()
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.trigger_script(
                                                            s_run.clone(),
                                                            true,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(SharedString::from(run_label.clone())),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .px(px(12.0))
                                .py(px(9.0))
                                .rounded(px(RADIUS_SM))
                                .bg(rgba_hsla(palette.bg_inset))
                                .border_1()
                                .border_color(rgba_hsla(palette.border_subtle))
                                .text_size(px(13.0))
                                .text_color(rgb_hsla(palette.text_secondary))
                                .child(SharedString::from(script.body.clone())),
                        ),
                );
            }
        }

        container.child(cards)
    }
}

fn category_pill(
    id: impl Into<gpui_kit::ElementId>,
    label: String,
    active: bool,
    palette: WarmPalette,
    on_click: impl Fn(&gpui_kit::ClickEvent, &mut Window, &mut App) + 'static,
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
    div()
        .id(id)
        .cursor_pointer()
        .px(px(12.0))
        .py(px(4.0))
        .rounded(px(RADIUS_PILL))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_size(px(13.0))
        .font_medium()
        .text_color(fg)
        .on_click(on_click)
        .child(SharedString::from(label))
}
