use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::color::Colors as DynamicColors;
use serde::{Deserialize, Serialize};
use terratty_core::ThemeMode;
use vte::ansi::{Color as VteColor, NamedColor, Rgb as VteRgb};

/// 24-bit sRGB color value used for terminal rendering snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TermRgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl TermRgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Construct from a `0xRRGGBB` hex literal.
    pub const fn from_hex(hex: u32) -> Self {
        Self {
            r: ((hex >> 16) & 0xff) as u8,
            g: ((hex >> 8) & 0xff) as u8,
            b: (hex & 0xff) as u8,
        }
    }

    /// Convert to packed `0xRRGGBB`.
    pub const fn to_u32(self) -> u32 {
        ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Linearly blend `self` toward `other` by `factor` in `0.0..=1.0`.
    pub fn blend(self, other: Self, factor: f32) -> Self {
        let t = factor.clamp(0.0, 1.0);
        let inv = 1.0 - t;
        let r = (self.r as f32 * inv + other.r as f32 * t).round() as u8;
        let g = (self.g as f32 * inv + other.g as f32 * t).round() as u8;
        let b = (self.b as f32 * inv + other.b as f32 * t).round() as u8;
        Self { r, g, b }
    }

    /// Compute WCAG 2.1 relative luminance in `0.0..=1.0`.
    pub fn relative_luminance(self) -> f64 {
        fn linearize(channel: u8) -> f64 {
            let s = f64::from(channel) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    /// Compute WCAG 2.1 contrast ratio (`1.0..=21.0`).
    pub fn contrast_ratio(self, other: Self) -> f64 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }
}

impl From<VteRgb> for TermRgb {
    fn from(value: VteRgb) -> Self {
        Self::new(value.r, value.g, value.b)
    }
}

/// 32-bit sRGBA color value for translucent terminal overlays (selection, search highlights).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TermRgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl TermRgba {
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub fn from_rgb_alpha(rgb: TermRgb, alpha: f32) -> Self {
        let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
        Self::new(rgb.r, rgb.g, rgb.b, a)
    }

    pub fn composite_over(self, backdrop: TermRgb) -> TermRgb {
        let alpha = f32::from(self.a) / 255.0;
        backdrop.blend(TermRgb::new(self.r, self.g, self.b), alpha)
    }
}

/// Complete `04-notion-arc-warm` dual-theme terminal color palette.
///
/// Locked to `DESIGN.md`: warm cream paper canvas (`#fbfaf8`) in Light mode and
/// warm espresso charcoal canvas (`#1c1b19`) in Dark mode, with calibrated warm
/// 16-color ANSI accents derived from the 9 Notion/Arc pastel hues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmTermPalette {
    pub is_dark: bool,
    pub background: TermRgb,
    pub foreground: TermRgb,
    pub cursor: TermRgb,
    pub cursor_text: TermRgb,
    pub selection_bg: TermRgba,
    pub search_match_bg: TermRgba,
    pub search_active_bg: TermRgba,
    pub ansi: [TermRgb; 16],
}

impl WarmTermPalette {
    /// Light mode warm paper terminal palette (`#fbfaf8` bg / `#2b2926` fg).
    pub fn light() -> Self {
        Self {
            is_dark: false,
            background: TermRgb::from_hex(0xfbfaf8),
            foreground: TermRgb::from_hex(0x2b2926),
            cursor: TermRgb::from_hex(0xcf4529),
            cursor_text: TermRgb::from_hex(0xfbfaf8),
            selection_bg: TermRgba::from_rgb_alpha(TermRgb::from_hex(0xe2573a), 0.18),
            search_match_bg: TermRgba::from_rgb_alpha(TermRgb::from_hex(0xf6eccb), 0.88),
            search_active_bg: TermRgba::from_rgb_alpha(TermRgb::from_hex(0xcf4529), 0.34),
            ansi: [
                TermRgb::from_hex(0x2b2926), // 0: Black (warm ink)
                TermRgb::from_hex(0xb3382c), // 1: Red (rose/danger)
                TermRgb::from_hex(0x2c7a4b), // 2: Green (sage/ok)
                TermRgb::from_hex(0x8a6408), // 3: Yellow (butter/warn)
                TermRgb::from_hex(0x2b5e8c), // 4: Blue (sky)
                TermRgb::from_hex(0x6d458f), // 5: Magenta (lilac)
                TermRgb::from_hex(0x1f6e70), // 6: Cyan (teal)
                TermRgb::from_hex(0x6e685e), // 7: White (muted warm gray)
                TermRgb::from_hex(0x625c53), // 8: Bright Black (secondary ink)
                TermRgb::from_hex(0xbd3d23), // 9: Bright Red (terracotta AA text on paper)
                TermRgb::from_hex(0x2f7549), // 10: Bright Green (deep sage)
                TermRgb::from_hex(0x7c5a09), // 11: Bright Yellow (ochre)
                TermRgb::from_hex(0x2a5a85), // 12: Bright Blue (deep sky)
                TermRgb::from_hex(0x68438c), // 13: Bright Magenta (deep lilac)
                TermRgb::from_hex(0x20686b), // 14: Bright Cyan (deep teal)
                TermRgb::from_hex(0x2b2926), // 15: Bright White (primary ink on light)
            ],
        }
    }

    /// Dark mode warm espresso charcoal terminal palette (`#1c1b19` bg / `#eeeae3` fg).
    pub fn dark() -> Self {
        Self {
            is_dark: true,
            background: TermRgb::from_hex(0x1c1b19),
            foreground: TermRgb::from_hex(0xeeeae3),
            cursor: TermRgb::from_hex(0xf0785d),
            cursor_text: TermRgb::from_hex(0x1c1b19),
            selection_bg: TermRgba::from_rgb_alpha(TermRgb::from_hex(0xf0785d), 0.24),
            search_match_bg: TermRgba::from_rgb_alpha(TermRgb::from_hex(0x524829), 0.88),
            search_active_bg: TermRgba::from_rgb_alpha(TermRgb::from_hex(0xf0785d), 0.42),
            ansi: [
                TermRgb::from_hex(0x2a2927), // 0: Black (elevated warm stone)
                TermRgb::from_hex(0xe87a6b), // 1: Red (warm coral/rose)
                TermRgb::from_hex(0x7bc490), // 2: Green (pastel sage)
                TermRgb::from_hex(0xe2bd5a), // 3: Yellow (pastel butter)
                TermRgb::from_hex(0x7fb1de), // 4: Blue (pastel sky)
                TermRgb::from_hex(0xc5a3e6), // 5: Magenta (pastel lilac)
                TermRgb::from_hex(0x74c2c2), // 6: Cyan (pastel teal)
                TermRgb::from_hex(0xd5cfc5), // 7: White (warm parchment)
                TermRgb::from_hex(0x878075), // 8: Bright Black (warm muted stone)
                TermRgb::from_hex(0xf29587), // 9: Bright Red (light coral)
                TermRgb::from_hex(0x95d6a7), // 10: Bright Green (bright sage)
                TermRgb::from_hex(0xedd07c), // 11: Bright Yellow (bright butter)
                TermRgb::from_hex(0x9cc4e6), // 12: Bright Blue (bright sky)
                TermRgb::from_hex(0xd4baf0), // 13: Bright Magenta (bright lilac)
                TermRgb::from_hex(0x8fd6d6), // 14: Bright Cyan (bright teal)
                TermRgb::from_hex(0xf7f4ee), // 15: Bright White (warm ivory)
            ],
        }
    }

    /// Select the active terminal palette given theme preference, OS dark flag,
    /// and the user's `"Always use dark terminal canvas"` setting.
    pub fn for_theme(theme: ThemeMode, system_is_dark: bool, always_dark_terminal: bool) -> Self {
        if always_dark_terminal {
            return Self::dark();
        }
        let use_dark = match theme {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::System => system_is_dark,
        };
        if use_dark {
            Self::dark()
        } else {
            Self::light()
        }
    }

    /// Resolve a standard 256-color xterm index (`0..=255`).
    pub fn resolve_indexed(&self, index: u8) -> TermRgb {
        match index {
            0..=15 => self.ansi[index as usize],
            16..=231 => {
                const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
                let idx = index - 16;
                let r = LEVELS[(idx / 36) as usize];
                let g = LEVELS[((idx % 36) / 6) as usize];
                let b = LEVELS[(idx % 6) as usize];
                TermRgb::new(r, g, b)
            }
            232..=255 => {
                let gray = 8 + (index - 232) * 10;
                TermRgb::new(gray, gray, gray)
            }
        }
    }

    /// Resolve a `vte::ansi::Color` into concrete `TermRgb`, taking dynamic OSC overrides,
    /// dim, and bold-as-bright flags into account.
    pub fn resolve_vte_color(
        &self,
        color: VteColor,
        dynamic_colors: Option<&DynamicColors>,
        flags: Flags,
        is_foreground: bool,
    ) -> TermRgb {
        let mut resolved = match color {
            VteColor::Spec(rgb) => TermRgb::from(rgb),
            VteColor::Indexed(idx) => {
                let effective_idx = if is_foreground && flags.contains(Flags::BOLD) && idx < 8 {
                    idx + 8
                } else {
                    idx
                };
                if let Some(rgb) = dynamic_colors.and_then(|c| c[effective_idx as usize]) {
                    TermRgb::from(rgb)
                } else {
                    self.resolve_indexed(effective_idx)
                }
            }
            VteColor::Named(named) => {
                let effective_named = if is_foreground && flags.contains(Flags::BOLD) {
                    promote_named_to_bright(named)
                } else {
                    named
                };
                if let Some(rgb) = dynamic_colors.and_then(|c| c[effective_named]) {
                    TermRgb::from(rgb)
                } else {
                    self.resolve_named(effective_named)
                }
            }
        };

        if is_foreground && flags.contains(Flags::DIM) {
            resolved = resolved.blend(self.background, 0.34);
        }

        resolved
    }

    /// Resolve final `(fg, bg)` pair for a terminal cell, handling `INVERSE` and `HIDDEN`.
    pub fn resolve_cell_colors(
        &self,
        cell: &Cell,
        dynamic_colors: Option<&DynamicColors>,
    ) -> (TermRgb, TermRgb) {
        let mut fg = self.resolve_vte_color(cell.fg, dynamic_colors, cell.flags, true);
        let mut bg = self.resolve_vte_color(cell.bg, dynamic_colors, cell.flags, false);

        if cell.flags.contains(Flags::INVERSE) {
            std::mem::swap(&mut fg, &mut bg);
        }
        if cell.flags.contains(Flags::HIDDEN) {
            fg = bg;
        }
        (fg, bg)
    }

    fn resolve_named(&self, named: NamedColor) -> TermRgb {
        match named {
            NamedColor::Black => self.ansi[0],
            NamedColor::Red => self.ansi[1],
            NamedColor::Green => self.ansi[2],
            NamedColor::Yellow => self.ansi[3],
            NamedColor::Blue => self.ansi[4],
            NamedColor::Magenta => self.ansi[5],
            NamedColor::Cyan => self.ansi[6],
            NamedColor::White => self.ansi[7],
            NamedColor::BrightBlack => self.ansi[8],
            NamedColor::BrightRed => self.ansi[9],
            NamedColor::BrightGreen => self.ansi[10],
            NamedColor::BrightYellow => self.ansi[11],
            NamedColor::BrightBlue => self.ansi[12],
            NamedColor::BrightMagenta => self.ansi[13],
            NamedColor::BrightCyan => self.ansi[14],
            NamedColor::BrightWhite => self.ansi[15],
            NamedColor::Foreground | NamedColor::BrightForeground => self.foreground,
            NamedColor::Background => self.background,
            NamedColor::Cursor => self.cursor,
            NamedColor::DimBlack => self.ansi[0].blend(self.background, 0.34),
            NamedColor::DimRed => self.ansi[1].blend(self.background, 0.34),
            NamedColor::DimGreen => self.ansi[2].blend(self.background, 0.34),
            NamedColor::DimYellow => self.ansi[3].blend(self.background, 0.34),
            NamedColor::DimBlue => self.ansi[4].blend(self.background, 0.34),
            NamedColor::DimMagenta => self.ansi[5].blend(self.background, 0.34),
            NamedColor::DimCyan => self.ansi[6].blend(self.background, 0.34),
            NamedColor::DimWhite => self.ansi[7].blend(self.background, 0.34),
            NamedColor::DimForeground => self.foreground.blend(self.background, 0.34),
        }
    }
}

fn promote_named_to_bright(named: NamedColor) -> NamedColor {
    match named {
        NamedColor::Black => NamedColor::BrightBlack,
        NamedColor::Red => NamedColor::BrightRed,
        NamedColor::Green => NamedColor::BrightGreen,
        NamedColor::Yellow => NamedColor::BrightYellow,
        NamedColor::Blue => NamedColor::BrightBlue,
        NamedColor::Magenta => NamedColor::BrightMagenta,
        NamedColor::Cyan => NamedColor::BrightCyan,
        NamedColor::White => NamedColor::BrightWhite,
        NamedColor::Foreground => NamedColor::BrightForeground,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_and_dark_primary_pairs_exceed_wcag_aaa_and_stay_warm() {
        let light = WarmTermPalette::light();
        let dark = WarmTermPalette::dark();

        // Exact locked DESIGN.md canvas & foreground tokens.
        assert_eq!(light.background, TermRgb::from_hex(0xfbfaf8));
        assert_eq!(light.foreground, TermRgb::from_hex(0x2b2926));
        assert_eq!(light.cursor, TermRgb::from_hex(0xcf4529));

        assert_eq!(dark.background, TermRgb::from_hex(0x1c1b19));
        assert_eq!(dark.foreground, TermRgb::from_hex(0xeeeae3));
        assert_eq!(dark.cursor, TermRgb::from_hex(0xf0785d));

        // Zero pure #000000 and zero cool blue-slate drift (warm neutrals satisfy r >= g >= b).
        assert_ne!(dark.background, TermRgb::new(0, 0, 0));
        assert_ne!(light.foreground, TermRgb::new(0, 0, 0));
        assert!(light.background.r >= light.background.b);
        assert!(dark.background.r >= dark.background.b);
        assert!(light.foreground.r >= light.foreground.b);
        assert!(dark.foreground.r >= dark.foreground.b);

        // WCAG AA (>= 4.5:1) and AAA (>= 7.0:1) primary text contrast.
        let light_ratio = light.foreground.contrast_ratio(light.background);
        let dark_ratio = dark.foreground.contrast_ratio(dark.background);
        assert!(
            light_ratio >= 7.0,
            "light primary contrast too low: {light_ratio:.2}"
        );
        assert!(
            dark_ratio >= 7.0,
            "dark primary contrast too low: {dark_ratio:.2}"
        );

        // All chromatic ANSI colors (1..=6 and 9..=14) must meet WCAG AA (>= 4.5:1).
        for palette in [&light, &dark] {
            for idx in [1usize, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14] {
                let ratio = palette.ansi[idx].contrast_ratio(palette.background);
                assert!(
                    ratio >= 4.5,
                    "ANSI {idx} (dark={}) contrast {ratio:.2} < 4.5 against canvas",
                    palette.is_dark
                );
            }
        }
    }

    #[test]
    fn resolves_256_cube_grayscale_truecolor_bold_dim_and_inverse() {
        let dark = WarmTermPalette::dark();
        assert_eq!(dark.resolve_indexed(16), TermRgb::new(0, 0, 0));
        assert_eq!(dark.resolve_indexed(231), TermRgb::new(255, 255, 255));
        assert_eq!(dark.resolve_indexed(232), TermRgb::new(8, 8, 8));
        assert_eq!(dark.resolve_indexed(255), TermRgb::new(238, 238, 238));

        let mut cell = Cell {
            fg: VteColor::Spec(VteRgb {
                r: 0xaa,
                g: 0x55,
                b: 0x22,
            }),
            bg: VteColor::Named(NamedColor::Background),
            ..Default::default()
        };
        let (fg, bg) = dark.resolve_cell_colors(&cell, None);
        assert_eq!(fg, TermRgb::new(0xaa, 0x55, 0x22));
        assert_eq!(bg, dark.background);

        // Inverse swaps fg and bg.
        cell.flags = Flags::INVERSE;
        let (inv_fg, inv_bg) = dark.resolve_cell_colors(&cell, None);
        assert_eq!(inv_fg, dark.background);
        assert_eq!(inv_bg, TermRgb::new(0xaa, 0x55, 0x22));

        // Bold promotes named standard color to bright variant.
        cell.fg = VteColor::Named(NamedColor::Red);
        cell.flags = Flags::BOLD;
        let (bold_fg, _) = dark.resolve_cell_colors(&cell, None);
        assert_eq!(bold_fg, dark.ansi[9]);

        // Dim pulls foreground toward canvas background.
        cell.flags = Flags::DIM;
        let (dim_fg, _) = dark.resolve_cell_colors(&cell, None);
        assert_ne!(dim_fg, dark.ansi[1]);
        assert!(dim_fg.relative_luminance() < dark.ansi[1].relative_luminance());
    }

    #[test]
    fn theme_mode_and_always_dark_terminal_override() {
        assert!(!WarmTermPalette::for_theme(ThemeMode::Light, true, false).is_dark);
        assert!(WarmTermPalette::for_theme(ThemeMode::Light, false, true).is_dark);
        assert!(WarmTermPalette::for_theme(ThemeMode::Dark, false, false).is_dark);
        assert!(WarmTermPalette::for_theme(ThemeMode::System, true, false).is_dark);
        assert!(!WarmTermPalette::for_theme(ThemeMode::System, false, false).is_dark);
    }
}
