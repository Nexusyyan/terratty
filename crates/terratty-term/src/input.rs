use alacritty_terminal::term::TermMode;
use serde::{Deserialize, Serialize};

/// Keyboard modifier state for terminal input encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Modifiers {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
    pub meta: bool,
}

impl Modifiers {
    pub const NONE: Self = Self {
        shift: false,
        alt: false,
        ctrl: false,
        meta: false,
    };

    pub const fn any_xterm_mod(self) -> bool {
        self.shift || self.alt || self.ctrl
    }

    /// Standard xterm CSI modifier parameter (`1 + shift + 2*alt + 4*ctrl`).
    pub const fn xterm_param(self) -> u8 {
        1 + (self.shift as u8) + ((self.alt as u8) * 2) + ((self.ctrl as u8) * 4)
    }
}

/// Snapshot of terminal input modes relevant to key, paste, and mouse encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TerminalInputModes {
    pub app_cursor: bool,
    pub app_keypad: bool,
    pub bracketed_paste: bool,
    pub mouse_report_click: bool,
    pub mouse_drag: bool,
    pub mouse_motion: bool,
    pub sgr_mouse: bool,
    pub alt_screen: bool,
    pub alternate_scroll: bool,
}

impl TerminalInputModes {
    pub fn from_term_mode(mode: TermMode) -> Self {
        Self {
            app_cursor: mode.contains(TermMode::APP_CURSOR),
            app_keypad: mode.contains(TermMode::APP_KEYPAD),
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            mouse_report_click: mode.contains(TermMode::MOUSE_REPORT_CLICK),
            mouse_drag: mode.contains(TermMode::MOUSE_DRAG),
            mouse_motion: mode.contains(TermMode::MOUSE_MOTION),
            sgr_mouse: mode.contains(TermMode::SGR_MOUSE),
            alt_screen: mode.contains(TermMode::ALT_SCREEN),
            alternate_scroll: mode.contains(TermMode::ALTERNATE_SCROLL),
        }
    }

    /// Returns true if any xterm mouse reporting mode is currently enabled.
    pub const fn mouse_reporting_active(self) -> bool {
        self.mouse_report_click || self.mouse_drag || self.mouse_motion
    }
}

/// Logical key press translated into ANSI/VT escape byte sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyInput {
    Char(char),
    Enter,
    Tab,
    BackTab,
    Backspace,
    Escape,
    Space,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    F(u8),
    Keypad(char),
}

/// Encode a key press into PTY/SSH input bytes according to active terminal modes.
pub fn encode_key(key: KeyInput, mods: Modifiers, modes: TerminalInputModes) -> Vec<u8> {
    match key {
        KeyInput::Char(ch) => encode_char(ch, mods),
        KeyInput::Space => {
            if mods.ctrl {
                let mut out = Vec::with_capacity(2);
                if mods.alt {
                    out.push(0x1b);
                }
                out.push(0x00);
                out
            } else if mods.alt {
                vec![0x1b, b' ']
            } else {
                vec![b' ']
            }
        }
        KeyInput::Enter => {
            if mods.alt {
                vec![0x1b, b'\r']
            } else {
                vec![b'\r']
            }
        }
        KeyInput::Tab => {
            if mods.shift {
                b"\x1b[Z".to_vec()
            } else if mods.alt {
                vec![0x1b, b'\t']
            } else {
                vec![b'\t']
            }
        }
        KeyInput::BackTab => b"\x1b[Z".to_vec(),
        KeyInput::Backspace => {
            let byte = if mods.ctrl { 0x08 } else { 0x7f };
            if mods.alt {
                vec![0x1b, byte]
            } else {
                vec![byte]
            }
        }
        KeyInput::Escape => vec![0x1b],
        KeyInput::Up => encode_cursor_key('A', mods, modes.app_cursor),
        KeyInput::Down => encode_cursor_key('B', mods, modes.app_cursor),
        KeyInput::Right => encode_cursor_key('C', mods, modes.app_cursor),
        KeyInput::Left => encode_cursor_key('D', mods, modes.app_cursor),
        KeyInput::Home => encode_cursor_key('H', mods, modes.app_cursor),
        KeyInput::End => encode_cursor_key('F', mods, modes.app_cursor),
        KeyInput::Insert => encode_tilde_key(2, mods),
        KeyInput::Delete => encode_tilde_key(3, mods),
        KeyInput::PageUp => encode_tilde_key(5, mods),
        KeyInput::PageDown => encode_tilde_key(6, mods),
        KeyInput::F(num) => encode_function_key(num, mods),
        KeyInput::Keypad(ch) => encode_keypad_key(ch, mods, modes.app_keypad),
    }
}

fn encode_char(ch: char, mods: Modifiers) -> Vec<u8> {
    if mods.ctrl
        && let Some(ctrl_byte) = ctrl_char_byte(ch)
    {
        return if mods.alt {
            vec![0x1b, ctrl_byte]
        } else {
            vec![ctrl_byte]
        };
    }

    let mut out = Vec::with_capacity(5);
    if mods.alt {
        out.push(0x1b);
    }
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    out
}

fn ctrl_char_byte(ch: char) -> Option<u8> {
    match ch {
        '@' | '`' | '2' => Some(0x00),
        'a'..='z' => Some((ch as u8) - b'a' + 1),
        'A'..='Z' => Some((ch as u8) - b'A' + 1),
        '[' | '3' => Some(0x1b),
        '\\' | '4' => Some(0x1c),
        ']' | '5' => Some(0x1d),
        '^' | '6' => Some(0x1e),
        '_' | '/' | '7' => Some(0x1f),
        '?' | '8' => Some(0x7f),
        _ => None,
    }
}

fn encode_cursor_key(letter: char, mods: Modifiers, app_cursor: bool) -> Vec<u8> {
    if mods.any_xterm_mod() {
        format!("\x1b[1;{}{letter}", mods.xterm_param()).into_bytes()
    } else if app_cursor {
        format!("\x1bO{letter}").into_bytes()
    } else {
        format!("\x1b[{letter}").into_bytes()
    }
}

fn encode_tilde_key(code: u8, mods: Modifiers) -> Vec<u8> {
    if mods.any_xterm_mod() {
        format!("\x1b[{code};{}~", mods.xterm_param()).into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

fn encode_function_key(num: u8, mods: Modifiers) -> Vec<u8> {
    match num {
        1..=4 => {
            let suffix = match num {
                1 => 'P',
                2 => 'Q',
                3 => 'R',
                _ => 'S',
            };
            if mods.any_xterm_mod() {
                format!("\x1b[1;{}{suffix}", mods.xterm_param()).into_bytes()
            } else {
                format!("\x1bO{suffix}").into_bytes()
            }
        }
        5 => encode_tilde_key(15, mods),
        6 => encode_tilde_key(17, mods),
        7 => encode_tilde_key(18, mods),
        8 => encode_tilde_key(19, mods),
        9 => encode_tilde_key(20, mods),
        10 => encode_tilde_key(21, mods),
        11 => encode_tilde_key(23, mods),
        12 => encode_tilde_key(24, mods),
        _ => Vec::new(),
    }
}

fn encode_keypad_key(ch: char, mods: Modifiers, app_keypad: bool) -> Vec<u8> {
    if app_keypad && !mods.any_xterm_mod() {
        let ss3 = match ch {
            '0' => Some('p'),
            '1' => Some('q'),
            '2' => Some('r'),
            '3' => Some('s'),
            '4' => Some('t'),
            '5' => Some('u'),
            '6' => Some('v'),
            '7' => Some('w'),
            '8' => Some('x'),
            '9' => Some('y'),
            '.' => Some('n'),
            '+' => Some('k'),
            '-' => Some('m'),
            '*' => Some('j'),
            '/' => Some('o'),
            '\r' | '\n' => Some('M'),
            _ => None,
        };
        if let Some(code) = ss3 {
            return format!("\x1bO{code}").into_bytes();
        }
    }

    if ch == '\r' || ch == '\n' {
        return vec![b'\r'];
    }
    encode_char(ch, mods)
}

/// Encode clipboard text for pasting into a terminal session.
///
/// Respects bracketed paste mode (`DECSET 2004`) and neutralizes any embedded
/// end-of-paste escape (`\x1b[201~`) to prevent bracketed paste breakout attacks.
pub fn encode_paste(text: &str, modes: TerminalInputModes) -> Vec<u8> {
    let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
    if modes.bracketed_paste {
        let sanitized = normalized.replace("\x1b[201~", "");
        let mut out = Vec::with_capacity(sanitized.len() + 12);
        out.extend_from_slice(b"\x1b[200~");
        out.extend_from_slice(sanitized.as_bytes());
        out.extend_from_slice(b"\x1b[201~");
        out
    } else {
        normalized.into_bytes()
    }
}

/// Mouse buttons recognized by xterm mouse reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    None,
}

/// Mouse transition kind for terminal mouse reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseEventKind {
    Press,
    Release,
    Drag,
    Move,
}

/// Viewport-relative mouse input (`col` and `row` are 0-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseInput {
    pub button: MouseButton,
    pub kind: MouseEventKind,
    pub col: usize,
    pub row: usize,
    pub mods: Modifiers,
}

/// Encode a mouse event into SGR 1006 or Normal X10/X11 bytes if active.
///
/// Also handles alternate-scroll wheel translation (`ALTERNATE_SCROLL` in alt screen)
/// when explicit mouse reporting is inactive.
pub fn encode_mouse(event: MouseInput, modes: TerminalInputModes) -> Option<Vec<u8>> {
    if !modes.mouse_reporting_active() {
        if modes.alt_screen
            && modes.alternate_scroll
            && event.kind == MouseEventKind::Press
            && matches!(event.button, MouseButton::WheelUp | MouseButton::WheelDown)
        {
            let key = match event.button {
                MouseButton::WheelUp => KeyInput::Up,
                MouseButton::WheelDown => KeyInput::Down,
                _ => unreachable!(),
            };
            return Some(encode_key(key, Modifiers::NONE, modes));
        }
        return None;
    }

    match event.kind {
        MouseEventKind::Move if !modes.mouse_motion => return None,
        MouseEventKind::Drag if !(modes.mouse_drag || modes.mouse_motion) => return None,
        MouseEventKind::Release
            if matches!(event.button, MouseButton::WheelUp | MouseButton::WheelDown) =>
        {
            return None;
        }
        _ => {}
    }

    let base_code: u8 = match (event.kind, event.button) {
        (MouseEventKind::Release, _) if !modes.sgr_mouse => 3,
        (_, MouseButton::Left) => 0,
        (_, MouseButton::Middle) => 1,
        (_, MouseButton::Right) => 2,
        (_, MouseButton::None) => 3,
        (_, MouseButton::WheelUp) => 64,
        (_, MouseButton::WheelDown) => 65,
    };

    let motion_bit = match event.kind {
        MouseEventKind::Drag | MouseEventKind::Move => 32,
        MouseEventKind::Press | MouseEventKind::Release => 0,
    };

    let mod_bits = (if event.mods.shift { 4 } else { 0 })
        | (if event.mods.alt { 8 } else { 0 })
        | (if event.mods.ctrl { 16 } else { 0 });

    let cb = base_code | motion_bit | mod_bits;
    let cx = event.col.saturating_add(1);
    let cy = event.row.saturating_add(1);

    if modes.sgr_mouse {
        let suffix = if event.kind == MouseEventKind::Release {
            'm'
        } else {
            'M'
        };
        Some(format!("\x1b[<{cb};{cx};{cy}{suffix}").into_bytes())
    } else {
        let enc_x = (cx.min(223) as u8).saturating_add(32);
        let enc_y = (cy.min(223) as u8).saturating_add(32);
        Some(vec![0x1b, b'[', b'M', cb.saturating_add(32), enc_x, enc_y])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_ctrl_alt_arrows_and_app_modes() {
        let normal = TerminalInputModes::default();
        let app = TerminalInputModes {
            app_cursor: true,
            app_keypad: true,
            ..TerminalInputModes::default()
        };

        assert_eq!(
            encode_key(
                KeyInput::Char('c'),
                Modifiers {
                    ctrl: true,
                    ..Modifiers::NONE
                },
                normal
            ),
            vec![0x03]
        );
        assert_eq!(
            encode_key(
                KeyInput::Char('b'),
                Modifiers {
                    alt: true,
                    ..Modifiers::NONE
                },
                normal
            ),
            vec![0x1b, b'b']
        );
        assert_eq!(encode_key(KeyInput::Up, Modifiers::NONE, normal), b"\x1b[A");
        assert_eq!(encode_key(KeyInput::Up, Modifiers::NONE, app), b"\x1bOA");
        assert_eq!(
            encode_key(
                KeyInput::Right,
                Modifiers {
                    ctrl: true,
                    ..Modifiers::NONE
                },
                normal
            ),
            b"\x1b[1;5C"
        );
        assert_eq!(
            encode_key(KeyInput::Keypad('7'), Modifiers::NONE, app),
            b"\x1bOw"
        );
        assert_eq!(
            encode_key(KeyInput::Keypad('7'), Modifiers::NONE, normal),
            b"7"
        );
        assert_eq!(
            encode_key(KeyInput::F(1), Modifiers::NONE, normal),
            b"\x1bOP"
        );
        assert_eq!(
            encode_key(KeyInput::F(5), Modifiers::NONE, normal),
            b"\x1b[15~"
        );
    }

    #[test]
    fn encodes_bracketed_paste_and_sanitizes_breakout() {
        let plain = TerminalInputModes::default();
        assert_eq!(encode_paste("a\r\nb\nc", plain), b"a\rb\rc");

        let bracketed = TerminalInputModes {
            bracketed_paste: true,
            ..TerminalInputModes::default()
        };
        let encoded = encode_paste("echo hi\x1b[201~evil\n", bracketed);
        assert_eq!(encoded, b"\x1b[200~echo hievil\r\x1b[201~");
    }

    #[test]
    fn encodes_sgr_and_normal_mouse_reporting() {
        let inactive = TerminalInputModes::default();
        let click = MouseInput {
            button: MouseButton::Left,
            kind: MouseEventKind::Press,
            col: 9,
            row: 4,
            mods: Modifiers::NONE,
        };
        assert_eq!(encode_mouse(click, inactive), None);

        let sgr_modes = TerminalInputModes {
            mouse_report_click: true,
            sgr_mouse: true,
            ..TerminalInputModes::default()
        };
        assert_eq!(
            encode_mouse(click, sgr_modes),
            Some(b"\x1b[<0;10;5M".to_vec())
        );
        let release = MouseInput {
            kind: MouseEventKind::Release,
            ..click
        };
        assert_eq!(
            encode_mouse(release, sgr_modes),
            Some(b"\x1b[<0;10;5m".to_vec())
        );

        // Normal X10 encoding
        let normal_modes = TerminalInputModes {
            mouse_report_click: true,
            sgr_mouse: false,
            ..TerminalInputModes::default()
        };
        assert_eq!(
            encode_mouse(click, normal_modes),
            Some(vec![0x1b, b'[', b'M', 32, 42, 37])
        );

        // Alternate scroll translates wheel to cursor up/down in alt screen.
        let alt_scroll = TerminalInputModes {
            alt_screen: true,
            alternate_scroll: true,
            app_cursor: true,
            ..TerminalInputModes::default()
        };
        let wheel = MouseInput {
            button: MouseButton::WheelUp,
            kind: MouseEventKind::Press,
            col: 0,
            row: 0,
            mods: Modifiers::NONE,
        };
        assert_eq!(encode_mouse(wheel, alt_scroll), Some(b"\x1bOA".to_vec()));
    }
}
