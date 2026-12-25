pub mod coalescer;
pub mod engine;
pub mod input;
pub mod palette;

pub use coalescer::{
    CoalescerConfig, CoalescerStats, DEFAULT_COALESCE_MAX_MS, DEFAULT_COALESCE_MIN_MS,
    DEFAULT_ENGINE_FEED_CHUNK_BYTES, DEFAULT_MAX_BATCH_BYTES, DEFAULT_UI_FRAME_INTERVAL_MS,
    FrameCoalescer,
};
pub use engine::{
    CellStyleFlags, CursorKind, DEFAULT_SCROLLBACK_LINES, MIN_COLS, MIN_ROWS, RenderCell,
    RenderCursor, RenderRow, RenderSnapshot, SearchHighlight, SearchMatch, SelectionMode,
    StyledRun, TermError, TermEventProxy, TerminalEngine,
};
pub use input::{
    KeyInput, Modifiers, MouseButton, MouseEventKind, MouseInput, TerminalInputModes, encode_key,
    encode_mouse, encode_paste,
};
pub use palette::{TermRgb, TermRgba, WarmTermPalette};

/// Smoke check confirming `terratty-term` and its dependencies are wired cleanly.
pub fn crate_ready() -> bool {
    let _ = WarmTermPalette::dark();
    true
}
