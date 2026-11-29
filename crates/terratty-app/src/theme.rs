use gpui_kit::component::theme::{Theme, ThemeMode as ComponentThemeMode};
use gpui_kit::{App, BoxShadow, Hsla, Pixels, Rgba, point, px};
use terratty_core::{TagColor, ThemeMode};
use terratty_term::{TermRgb, TermRgba};

/// Radius ladder locked to `DESIGN.md` (`04-notion-arc-warm`).
pub const RADIUS_XS: f32 = 6.0;
pub const RADIUS_SM: f32 = 9.0;
pub const RADIUS_MD: f32 = 10.0;
pub const RADIUS_LG: f32 = 14.0;
pub const RADIUS_CARD: f32 = 16.0;
#[allow(dead_code)]
pub const RADIUS_XL: f32 = 18.0;
pub const RADIUS_MODAL: f32 = 20.0;
pub const RADIUS_PILL: f32 = 9999.0;

pub const TITLEBAR_HEIGHT_MACOS: f32 = 42.0;
pub const TITLEBAR_HEIGHT_WINDOWS: f32 = 44.0;
pub const SIDEBAR_WIDTH: f32 = 216.0;

/// Crisp readable desktop typography scale (replaces tiny 11-12px default text).
#[allow(dead_code)]
pub const FONT_XS: f32 = 12.0;
pub const FONT_SM: f32 = 13.0;
pub const FONT_BASE: f32 = 14.0;
pub const FONT_MD: f32 = 15.0;
pub const FONT_LG: f32 = 17.0;

/// Helper for converting an opaque `TermRgb` to GPUI `Hsla`.
pub fn rgb_hsla(rgb: TermRgb) -> Hsla {
    Rgba {
        r: f32::from(rgb.r) / 255.0,
        g: f32::from(rgb.g) / 255.0,
        b: f32::from(rgb.b) / 255.0,
        a: 1.0,
    }
    .into()
}

/// Helper for converting a translucent `TermRgba` to GPUI `Hsla`.
pub fn rgba_hsla(color: TermRgba) -> Hsla {
    Rgba {
        r: f32::from(color.r) / 255.0,
        g: f32::from(color.g) / 255.0,
        b: f32::from(color.b) / 255.0,
        a: f32::from(color.a) / 255.0,
    }
    .into()
}

const fn rgba_bytes(r: u8, g: u8, b: u8, alpha: f32) -> TermRgba {
    let a = (alpha * 255.0 + 0.5) as u8;
    TermRgba::new(r, g, b, a)
}

/// Exact 1:1 Rust port of `04-notion-arc-warm.css` (Light + Dark).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarmPalette {
    pub is_dark: bool,

    // Unified semantic surfaces
    pub bg_chrome: TermRgb,
    pub bg_sidebar: TermRgb,
    pub bg_canvas: TermRgb,
    pub bg_surface: TermRgb,
    pub bg_elevated: TermRgb,
    pub bg_subtle: TermRgb,
    pub bg_selected: TermRgb,
    pub bg_inset: TermRgba,
    pub bg_hover: TermRgba,
    pub bg_press: TermRgba,

    // Unified semantic borders (warm alpha hairlines)
    pub border_subtle: TermRgba,
    pub border_control: TermRgba,
    pub border_strong: TermRgba,

    // Unified semantic typography
    pub text_primary: TermRgb,
    pub text_secondary: TermRgb,
    pub text_muted: TermRgb,

    // Unified semantic accent (Terracotta / Coral)
    pub accent: TermRgb,
    pub accent_hover: TermRgb,
    pub accent_text: TermRgb,
    pub on_accent: TermRgb,
    pub accent_soft: TermRgba,
    pub accent_border: TermRgba,
    pub accent_dot: TermRgb,
    pub accent_row: TermRgba,

    // Unified semantic status
    pub ok: TermRgb,
    pub ok_soft: TermRgb,
    pub warn: TermRgb,
    pub warn_soft: TermRgb,
    pub danger: TermRgb,
    pub danger_soft: TermRgb,

    // Controls, scrim, toast
    pub focus: TermRgb,
    pub scrim: TermRgba,
    pub sw_on: TermRgb,
    pub sw_off: TermRgb,
    pub toast_bg: TermRgb,
    pub toast_fg: TermRgb,
}

impl WarmPalette {
    /// Light mode tokens (`04-notion-arc-warm.css` `:root[data-theme="light"]`).
    pub const fn light() -> Self {
        Self {
            is_dark: false,
            bg_chrome: TermRgb::from_hex(0xf5f3ef),
            bg_sidebar: TermRgb::from_hex(0xf5f3ef),
            bg_canvas: TermRgb::from_hex(0xfbfaf8),
            bg_surface: TermRgb::from_hex(0xffffff),
            bg_elevated: TermRgb::from_hex(0xffffff),
            bg_subtle: TermRgb::from_hex(0xf8f6f2),
            bg_selected: TermRgb::from_hex(0xf1ede6),
            bg_inset: rgba_bytes(70, 52, 28, 0.075),
            bg_hover: rgba_bytes(70, 52, 28, 0.055),
            bg_press: rgba_bytes(70, 52, 28, 0.09),
            border_subtle: rgba_bytes(70, 52, 28, 0.12),
            border_control: rgba_bytes(70, 52, 28, 0.20),
            border_strong: rgba_bytes(70, 52, 28, 0.20),
            text_primary: TermRgb::from_hex(0x2b2926),
            text_secondary: TermRgb::from_hex(0x625c53),
            text_muted: TermRgb::from_hex(0x6e685e),
            accent: TermRgb::from_hex(0xcf4529),
            accent_hover: TermRgb::from_hex(0xbd3d23),
            accent_text: TermRgb::from_hex(0xb43a21),
            on_accent: TermRgb::from_hex(0xffffff),
            accent_soft: rgba_bytes(226, 87, 58, 0.11),
            accent_border: rgba_bytes(226, 87, 58, 0.32),
            accent_dot: TermRgb::from_hex(0xe2573a),
            accent_row: rgba_bytes(226, 87, 58, 0.065),
            ok: TermRgb::from_hex(0x2c7a4b),
            ok_soft: TermRgb::from_hex(0xe4efe2),
            warn: TermRgb::from_hex(0x8a6a07),
            warn_soft: TermRgb::from_hex(0xf6eccb),
            danger: TermRgb::from_hex(0xb3382c),
            danger_soft: TermRgb::from_hex(0xf6e2e2),
            focus: TermRgb::from_hex(0xcf4529),
            scrim: rgba_bytes(40, 30, 18, 0.40),
            sw_on: TermRgb::from_hex(0x2b2926),
            sw_off: TermRgb::from_hex(0x948c80),
            toast_bg: TermRgb::from_hex(0x2b2926),
            toast_fg: TermRgb::from_hex(0xfbfaf8),
        }
    }

    /// Dark mode tokens (`04-notion-arc-warm.css` `:root[data-theme="dark"]`).
    pub const fn dark() -> Self {
        Self {
            is_dark: true,
            bg_chrome: TermRgb::from_hex(0x262523),
            bg_sidebar: TermRgb::from_hex(0x262523),
            bg_canvas: TermRgb::from_hex(0x1f1e1c),
            bg_surface: TermRgb::from_hex(0x2a2927),
            bg_elevated: TermRgb::from_hex(0x302e2b),
            bg_subtle: TermRgb::from_hex(0x302e2b),
            bg_selected: TermRgb::from_hex(0x34322e),
            bg_inset: rgba_bytes(18, 15, 11, 0.28),
            bg_hover: rgba_bytes(255, 240, 220, 0.055),
            bg_press: rgba_bytes(255, 240, 220, 0.10),
            border_subtle: rgba_bytes(255, 240, 220, 0.09),
            border_control: rgba_bytes(255, 240, 220, 0.17),
            border_strong: rgba_bytes(255, 240, 220, 0.17),
            text_primary: TermRgb::from_hex(0xeeeae3),
            text_secondary: TermRgb::from_hex(0xb4ada2),
            text_muted: TermRgb::from_hex(0xa39c91),
            accent: TermRgb::from_hex(0xf0785d),
            accent_hover: TermRgb::from_hex(0xf58d75),
            accent_text: TermRgb::from_hex(0xf59a84),
            on_accent: TermRgb::from_hex(0x1f1e1c),
            accent_soft: rgba_bytes(240, 120, 93, 0.16),
            accent_border: rgba_bytes(240, 120, 93, 0.36),
            accent_dot: TermRgb::from_hex(0xf0785d),
            accent_row: rgba_bytes(240, 120, 93, 0.08),
            ok: TermRgb::from_hex(0x74c493),
            ok_soft: TermRgb::from_hex(0x2c3a2c),
            warn: TermRgb::from_hex(0xe2bd5a),
            warn_soft: TermRgb::from_hex(0x3d3720),
            danger: TermRgb::from_hex(0xf28b7d),
            danger_soft: TermRgb::from_hex(0x432b2b),
            focus: TermRgb::from_hex(0xf58d75),
            scrim: rgba_bytes(15, 12, 8, 0.56),
            sw_on: TermRgb::from_hex(0xeeeae3),
            sw_off: TermRgb::from_hex(0x7d766b),
            toast_bg: TermRgb::from_hex(0xeeeae3),
            toast_fg: TermRgb::from_hex(0x1f1e1c),
        }
    }

    pub const fn for_dark(is_dark: bool) -> Self {
        if is_dark { Self::dark() } else { Self::light() }
    }

    /// Return the calibrated `(background, foreground)` pastel pair for any `TagColor`.
    pub const fn tag_pair(self, color: TagColor) -> (TermRgb, TermRgb) {
        if self.is_dark {
            match color {
                TagColor::Sand => (TermRgb::from_hex(0x3a352b), TermRgb::from_hex(0xdcc9a0)),
                TagColor::Sage => (TermRgb::from_hex(0x2c3a2c), TermRgb::from_hex(0xa9d3a3)),
                TagColor::Sky => (TermRgb::from_hex(0x283643), TermRgb::from_hex(0x9cc4e6)),
                TagColor::Lilac => (TermRgb::from_hex(0x352f43), TermRgb::from_hex(0xc5b3ea)),
                TagColor::Butter => (TermRgb::from_hex(0x3d3720), TermRgb::from_hex(0xe5cf85)),
                TagColor::Rose => (TermRgb::from_hex(0x432b2b), TermRgb::from_hex(0xefaaa8)),
                TagColor::Teal => (TermRgb::from_hex(0x243a3a), TermRgb::from_hex(0x8fd0d0)),
                TagColor::Peach => (TermRgb::from_hex(0x43302a), TermRgb::from_hex(0xf2b394)),
                TagColor::Gray => (TermRgb::from_hex(0x34322f), TermRgb::from_hex(0xbdb7ad)),
            }
        } else {
            match color {
                TagColor::Sand => (TermRgb::from_hex(0xf1ebe0), TermRgb::from_hex(0x6b5a3a)),
                TagColor::Sage => (TermRgb::from_hex(0xe4efe2), TermRgb::from_hex(0x35653a)),
                TagColor::Sky => (TermRgb::from_hex(0xe1ecf5), TermRgb::from_hex(0x2f5d86)),
                TagColor::Lilac => (TermRgb::from_hex(0xece6f4), TermRgb::from_hex(0x5d4687)),
                TagColor::Butter => (TermRgb::from_hex(0xf6eccb), TermRgb::from_hex(0x745410)),
                TagColor::Rose => (TermRgb::from_hex(0xf6e2e2), TermRgb::from_hex(0x8a3a3a)),
                TagColor::Teal => (TermRgb::from_hex(0xdcefee), TermRgb::from_hex(0x25666a)),
                TagColor::Peach => (TermRgb::from_hex(0xfae5d8), TermRgb::from_hex(0x94461f)),
                TagColor::Gray => (TermRgb::from_hex(0xeceae6), TermRgb::from_hex(0x5d5850)),
            }
        }
    }

    pub fn tag_pair_hsla(self, color: TagColor) -> (Hsla, Hsla) {
        let (bg, fg) = self.tag_pair(color);
        (rgb_hsla(bg), rgb_hsla(fg))
    }

    pub const fn titlebar_height() -> Pixels {
        if cfg!(target_os = "macos") {
            px(TITLEBAR_HEIGHT_MACOS)
        } else {
            px(TITLEBAR_HEIGHT_WINDOWS)
        }
    }

    /// Whisper warm-tinted elevation shadow for paper cards and lifted controls (`04-notion-arc-warm`).
    pub fn card_shadow(self) -> Vec<BoxShadow> {
        if self.is_dark {
            vec![BoxShadow {
                color: rgba_hsla(rgba_bytes(10, 8, 5, 0.34)),
                offset: point(px(0.0), px(1.0)),
                blur_radius: px(2.0),
                spread_radius: px(0.0),
                inset: false,
            }]
        } else {
            vec![
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(60, 40, 10, 0.07)),
                    offset: point(px(0.0), px(1.0)),
                    blur_radius: px(2.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(60, 40, 10, 0.04)),
                    offset: point(px(0.0), px(1.0)),
                    blur_radius: px(1.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
            ]
        }
    }

    /// Warm floating shadow for hover overlays and popovers (`04-notion-arc-warm`).
    pub fn popover_shadow(self) -> Vec<BoxShadow> {
        if self.is_dark {
            vec![BoxShadow {
                color: rgba_hsla(rgba_bytes(10, 8, 5, 0.48)),
                offset: point(px(0.0), px(6.0)),
                blur_radius: px(16.0),
                spread_radius: px(-2.0),
                inset: false,
            }]
        } else {
            vec![
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(60, 40, 10, 0.10)),
                    offset: point(px(0.0), px(6.0)),
                    blur_radius: px(16.0),
                    spread_radius: px(-2.0),
                    inset: false,
                },
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(60, 40, 10, 0.07)),
                    offset: point(px(0.0), px(1.0)),
                    blur_radius: px(3.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
            ]
        }
    }

    /// Deep warm shadow for centered modal dialogs (`04-notion-arc-warm`).
    pub fn modal_shadow(self) -> Vec<BoxShadow> {
        if self.is_dark {
            vec![
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(10, 8, 5, 0.65)),
                    offset: point(px(0.0), px(24.0)),
                    blur_radius: px(56.0),
                    spread_radius: px(-10.0),
                    inset: false,
                },
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(10, 8, 5, 0.40)),
                    offset: point(px(0.0), px(6.0)),
                    blur_radius: px(16.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
            ]
        } else {
            vec![
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(60, 40, 10, 0.24)),
                    offset: point(px(0.0), px(20.0)),
                    blur_radius: px(48.0),
                    spread_radius: px(-10.0),
                    inset: false,
                },
                BoxShadow {
                    color: rgba_hsla(rgba_bytes(60, 40, 10, 0.10)),
                    offset: point(px(0.0), px(6.0)),
                    blur_radius: px(16.0),
                    spread_radius: px(0.0),
                    inset: false,
                },
            ]
        }
    }
}

/// Resolve effective dark/light flag from `ThemeMode` and OS appearance.
pub const fn resolve_is_dark(mode: ThemeMode, system_is_dark: bool) -> bool {
    match mode {
        ThemeMode::System => system_is_dark,
        ThemeMode::Light => false,
        ThemeMode::Dark => true,
    }
}

/// Apply the locked `04-notion-arc-warm` Light or Dark palette onto `gpui_kit`'s global `Theme`
/// so all `gpui-component` widgets (`DockArea`, `DataTable`, `Input`, `Button`, `TitleBar`,
/// `Scrollbar`) render with strictly warm paper/charcoal surfaces and zero cool gray.
pub fn apply_warm_theme(mode: ThemeMode, system_is_dark: bool, cx: &mut App) -> WarmPalette {
    let is_dark = resolve_is_dark(mode, system_is_dark);
    let p = WarmPalette::for_dark(is_dark);

    let comp_mode = if is_dark {
        ComponentThemeMode::Dark
    } else {
        ComponentThemeMode::Light
    };
    Theme::change(comp_mode, None, cx);

    Theme::update(cx, |theme| {
        theme.radius = px(RADIUS_MD);
        theme.radius_lg = px(RADIUS_CARD);
        theme.shadow = true;
        theme.font_size = px(14.0);
        theme.mono_font_size = px(13.5);

        let c = &mut theme.colors;
        c.background = rgb_hsla(p.bg_canvas);
        c.foreground = rgb_hsla(p.text_primary);
        c.border = rgba_hsla(p.border_subtle);
        c.window_border = rgba_hsla(p.border_strong);
        c.drag_border = rgb_hsla(p.accent);
        c.drop_target = rgba_hsla(p.accent_soft);
        c.ring = rgb_hsla(p.focus);
        c.caret = rgb_hsla(p.accent);
        c.selection = rgba_hsla(p.accent_soft);
        c.overlay = rgba_hsla(p.scrim);

        // Chrome, sidebar, tabs, status bar
        c.title_bar = rgb_hsla(p.bg_chrome);
        c.title_bar_border = rgba_hsla(p.border_subtle);
        c.status_bar = rgb_hsla(p.bg_chrome);
        c.status_bar_border = rgba_hsla(p.border_subtle);

        c.sidebar = rgb_hsla(p.bg_sidebar);
        c.sidebar_foreground = rgb_hsla(p.text_primary);
        c.sidebar_border = rgba_hsla(p.border_subtle);
        c.sidebar_accent = rgb_hsla(p.bg_selected);
        c.sidebar_accent_foreground = rgb_hsla(p.text_primary);
        c.sidebar_primary = rgb_hsla(p.accent);
        c.sidebar_primary_foreground = rgb_hsla(p.on_accent);

        c.tab_bar = rgb_hsla(p.bg_chrome);
        c.tab_bar_segmented = rgb_hsla(p.bg_subtle);
        c.tab = rgb_hsla(p.bg_chrome);
        c.tab_foreground = rgb_hsla(p.text_secondary);
        c.tab_active = rgb_hsla(p.bg_surface);
        c.tab_active_foreground = rgb_hsla(p.text_primary);

        // Primary / Accent / Secondary / Muted
        c.primary = rgb_hsla(p.accent);
        c.primary_hover = rgb_hsla(p.accent_hover);
        c.primary_active = rgb_hsla(p.accent_hover);
        c.primary_foreground = rgb_hsla(p.on_accent);

        c.accent = rgb_hsla(p.bg_selected);
        c.accent_foreground = rgb_hsla(p.text_primary);

        c.secondary = rgb_hsla(p.bg_surface);
        c.secondary_hover = rgb_hsla(p.bg_subtle);
        c.secondary_active = rgb_hsla(p.bg_selected);
        c.secondary_foreground = rgb_hsla(p.text_primary);

        c.muted = rgb_hsla(p.bg_subtle);
        c.muted_foreground = rgb_hsla(p.text_muted);

        c.button = rgb_hsla(p.bg_surface);
        c.button_hover = rgb_hsla(p.bg_subtle);
        c.button_active = rgb_hsla(p.bg_selected);
        c.button_foreground = rgb_hsla(p.text_primary);
        c.button_primary = rgb_hsla(p.accent);
        c.button_primary_hover = rgb_hsla(p.accent_hover);
        c.button_primary_active = rgb_hsla(p.accent_hover);
        c.button_primary_foreground = rgb_hsla(p.on_accent);
        c.button_secondary = rgb_hsla(p.bg_surface);
        c.button_secondary_hover = rgb_hsla(p.bg_subtle);
        c.button_secondary_active = rgb_hsla(p.bg_selected);
        c.button_secondary_foreground = rgb_hsla(p.text_primary);
        c.button_danger = rgb_hsla(p.danger);
        c.button_danger_hover = rgb_hsla(p.danger);
        c.button_danger_active = rgb_hsla(p.danger);
        c.button_danger_foreground = rgb_hsla(p.on_accent);

        // Popovers, inputs, group boxes, switches
        c.popover = rgb_hsla(p.bg_elevated);
        c.popover_foreground = rgb_hsla(p.text_primary);
        c.group_box = rgb_hsla(p.bg_surface);
        c.group_box_foreground = rgb_hsla(p.text_primary);
        c.input = rgba_hsla(p.border_control);
        c.switch = rgb_hsla(p.sw_off);
        c.switch_thumb = rgb_hsla(p.bg_surface);

        // Lists & Tables
        c.list = rgb_hsla(p.bg_surface);
        c.list_head = rgb_hsla(p.bg_subtle);
        c.list_even = rgb_hsla(p.bg_surface);
        c.list_hover = rgba_hsla(p.bg_hover);
        c.list_active = rgb_hsla(p.bg_selected);
        c.list_active_border = rgba_hsla(p.accent_border);
        c.list_highlight_foreground = rgb_hsla(p.accent_text);

        c.table = rgb_hsla(p.bg_surface);
        c.table_head = rgb_hsla(p.bg_subtle);
        c.table_head_foreground = rgb_hsla(p.text_secondary);
        c.table_foot = rgb_hsla(p.bg_subtle);
        c.table_foot_foreground = rgb_hsla(p.text_secondary);
        c.table_even = rgb_hsla(p.bg_surface);
        c.table_hover = rgba_hsla(p.bg_hover);
        c.table_active = rgb_hsla(p.bg_selected);
        c.table_active_border = rgba_hsla(p.accent_border);
        c.table_row_border = rgba_hsla(p.border_subtle);

        // Status & Links
        c.success = rgb_hsla(p.ok);
        c.success_foreground = rgb_hsla(p.on_accent);
        c.warning = rgb_hsla(p.warn);
        c.warning_foreground = rgb_hsla(p.on_accent);
        c.danger = rgb_hsla(p.danger);
        c.danger_foreground = rgb_hsla(p.on_accent);
        c.link = rgb_hsla(p.accent_text);
        c.link_hover = rgb_hsla(p.accent);
        c.link_active = rgb_hsla(p.accent_hover);
        c.progress_bar = rgb_hsla(p.accent);

        // Warm scrollbars
        c.scrollbar = rgba_hsla(TermRgba::new(0, 0, 0, 0));
        c.scrollbar_thumb = rgba_hsla(p.border_control);
        c.scrollbar_thumb_hover = rgba_hsla(p.border_strong);
    });

    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_cool_slate_or_pure_black_in_both_themes() {
        let forbidden = [
            TermRgb::from_hex(0x000000),
            TermRgb::from_hex(0x0f172a),
            TermRgb::from_hex(0xf8fafc),
            TermRgb::from_hex(0x1e293b),
            TermRgb::from_hex(0x3b82f6),
        ];

        for palette in [WarmPalette::light(), WarmPalette::dark()] {
            let neutrals = [
                palette.bg_chrome,
                palette.bg_sidebar,
                palette.bg_canvas,
                palette.bg_surface,
                palette.bg_elevated,
                palette.bg_subtle,
                palette.bg_selected,
                palette.text_primary,
                palette.text_secondary,
                palette.text_muted,
            ];
            for color in neutrals {
                for bad in forbidden {
                    assert_ne!(
                        color, bad,
                        "forbidden cool/black token {bad:?} found in dark={}",
                        palette.is_dark
                    );
                }
                // Warm neutral invariant: red channel >= blue channel (zero cool blue-gray).
                assert!(
                    color.r >= color.b,
                    "cool neutral {color:?} violates warm-temperature purity (dark={})",
                    palette.is_dark
                );
            }
        }
    }

    #[test]
    fn wcag_aa_contrast_verified_for_all_text_and_pastel_tags() {
        for palette in [WarmPalette::light(), WarmPalette::dark()] {
            // Primary & secondary text on every neutral surface >= 4.5:1.
            for surface in [
                palette.bg_canvas,
                palette.bg_surface,
                palette.bg_sidebar,
                palette.bg_chrome,
            ] {
                let primary_ratio = palette.text_primary.contrast_ratio(surface);
                let secondary_ratio = palette.text_secondary.contrast_ratio(surface);
                let muted_ratio = palette.text_muted.contrast_ratio(surface);
                assert!(
                    primary_ratio >= 7.0,
                    "primary contrast {primary_ratio:.2} < 7.0 (dark={})",
                    palette.is_dark
                );
                assert!(
                    secondary_ratio >= 4.5,
                    "secondary contrast {secondary_ratio:.2} < 4.5 (dark={})",
                    palette.is_dark
                );
                assert!(
                    muted_ratio >= 4.5,
                    "muted contrast {muted_ratio:.2} < 4.5 (dark={})",
                    palette.is_dark
                );
            }

            // Primary CTA contrast & accent link text contrast.
            let cta_ratio = palette.on_accent.contrast_ratio(palette.accent);
            assert!(
                cta_ratio >= 4.5,
                "CTA contrast {cta_ratio:.2} < 4.5 (dark={})",
                palette.is_dark
            );
            let accent_text_ratio = palette.accent_text.contrast_ratio(palette.bg_canvas);
            assert!(
                accent_text_ratio >= 4.5,
                "accent_text contrast {accent_text_ratio:.2} < 4.5 (dark={})",
                palette.is_dark
            );

            // Toast contrast.
            let toast_ratio = palette.toast_fg.contrast_ratio(palette.toast_bg);
            assert!(
                toast_ratio >= 7.0,
                "toast contrast {toast_ratio:.2} < 7.0 (dark={})",
                palette.is_dark
            );

            // All 9 Notion/Arc pastel tag pairs >= 4.5:1 in both themes.
            for tag in TagColor::ALL {
                let (bg, fg) = palette.tag_pair(tag);
                let ratio = fg.contrast_ratio(bg);
                assert!(
                    ratio >= 4.5,
                    "pastel tag {tag:?} (dark={}) contrast {ratio:.2} < 4.5",
                    palette.is_dark
                );
            }
        }
    }
}
