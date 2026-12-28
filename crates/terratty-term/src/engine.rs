use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, Term, TermMode, point_to_viewport, viewport_to_point};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vte::ansi::{CursorShape, Processor};

use crate::input::TerminalInputModes;
use crate::palette::{TermRgb, WarmTermPalette};

/// Default per-tab scrollback line cap (~0.8-1.5 MB/tab per memory budget guardrail).
pub const DEFAULT_SCROLLBACK_LINES: usize = 5_000;

/// Minimum supported terminal width (2 columns required for fullwidth CJK cells).
pub const MIN_COLS: usize = 2;

/// Minimum supported terminal height.
pub const MIN_ROWS: usize = 1;

/// Error type for `terratty-term`.
#[derive(Debug, Error)]
pub enum TermError {
    #[error("invalid terminal dimensions: {cols}x{rows}")]
    InvalidDimensions { cols: usize, rows: usize },
}

/// Simple `Dimensions` adapter for creating and resizing `alacritty_terminal::Term`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GridDimensions {
    cols: usize,
    rows: usize,
}

impl GridDimensions {
    fn new(cols: usize, rows: usize) -> Self {
        Self {
            cols: cols.max(MIN_COLS),
            rows: rows.max(MIN_ROWS),
        }
    }
}

impl Dimensions for GridDimensions {
    fn total_lines(&self) -> usize {
        self.rows
    }

    fn screen_lines(&self) -> usize {
        self.rows
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

#[derive(Debug, Default)]
struct ProxyState {
    title: Option<String>,
    bell_count: u64,
    wakeup_count: u64,
    pty_writes: Vec<Vec<u8>>,
    clipboard_stores: Vec<String>,
}

/// Event listener bridged into `alacritty_terminal::Term`.
#[derive(Debug, Clone, Default)]
pub struct TermEventProxy {
    state: Arc<Mutex<ProxyState>>,
}

impl TermEventProxy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn title(&self) -> Option<String> {
        self.state.lock().ok().and_then(|s| s.title.clone())
    }

    pub fn bell_count(&self) -> u64 {
        self.state.lock().map(|s| s.bell_count).unwrap_or(0)
    }

    pub fn wakeup_count(&self) -> u64 {
        self.state.lock().map(|s| s.wakeup_count).unwrap_or(0)
    }

    pub fn drain_pty_writes(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .map(|mut s| std::mem::take(&mut s.pty_writes))
            .unwrap_or_default()
    }

    pub fn drain_clipboard_stores(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|mut s| std::mem::take(&mut s.clipboard_stores))
            .unwrap_or_default()
    }
}

impl EventListener for TermEventProxy {
    fn send_event(&self, event: Event) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        match event {
            Event::Title(title) => state.title = Some(title),
            Event::ResetTitle => state.title = None,
            Event::Bell => state.bell_count = state.bell_count.saturating_add(1),
            Event::Wakeup => state.wakeup_count = state.wakeup_count.saturating_add(1),
            Event::PtyWrite(text) => state.pty_writes.push(text.into_bytes()),
            Event::ClipboardStore(_, text) => state.clipboard_stores.push(text),
            _ => {}
        }
    }
}

/// Visual cursor style exposed in `RenderSnapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CursorKind {
    Block,
    Underline,
    Beam,
    HollowBlock,
    Hidden,
}

impl From<CursorShape> for CursorKind {
    fn from(shape: CursorShape) -> Self {
        match shape {
            CursorShape::Block => CursorKind::Block,
            CursorShape::Underline => CursorKind::Underline,
            CursorShape::Beam => CursorKind::Beam,
            CursorShape::HollowBlock => CursorKind::HollowBlock,
            CursorShape::Hidden => CursorKind::Hidden,
        }
    }
}

/// Compact cell style bitflags carried into `RenderSnapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct CellStyleFlags(u16);

impl CellStyleFlags {
    pub const NONE: u16 = 0;
    pub const BOLD: u16 = 1 << 0;
    pub const ITALIC: u16 = 1 << 1;
    pub const UNDERLINE: u16 = 1 << 2;
    pub const DOUBLE_UNDERLINE: u16 = 1 << 3;
    pub const UNDERCURL: u16 = 1 << 4;
    pub const STRIKEOUT: u16 = 1 << 5;
    pub const DIM: u16 = 1 << 6;
    pub const WIDE_CHAR: u16 = 1 << 7;
    pub const WIDE_CHAR_SPACER: u16 = 1 << 8;
    pub const HYPERLINK: u16 = 1 << 9;

    pub fn from_cell(flags: Flags, has_hyperlink: bool) -> Self {
        let mut bits = 0u16;
        if flags.contains(Flags::BOLD) {
            bits |= Self::BOLD;
        }
        if flags.contains(Flags::ITALIC) {
            bits |= Self::ITALIC;
        }
        if flags.intersects(Flags::UNDERLINE | Flags::DOTTED_UNDERLINE | Flags::DASHED_UNDERLINE) {
            bits |= Self::UNDERLINE;
        }
        if flags.contains(Flags::DOUBLE_UNDERLINE) {
            bits |= Self::DOUBLE_UNDERLINE;
        }
        if flags.contains(Flags::UNDERCURL) {
            bits |= Self::UNDERCURL;
        }
        if flags.contains(Flags::STRIKEOUT) {
            bits |= Self::STRIKEOUT;
        }
        if flags.contains(Flags::DIM) {
            bits |= Self::DIM;
        }
        if flags.contains(Flags::WIDE_CHAR) {
            bits |= Self::WIDE_CHAR;
        }
        if flags.contains(Flags::WIDE_CHAR_SPACER) {
            bits |= Self::WIDE_CHAR_SPACER;
        }
        if has_hyperlink {
            bits |= Self::HYPERLINK;
        }
        Self(bits)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn is_bold(self) -> bool {
        (self.0 & Self::BOLD) != 0
    }

    pub const fn is_italic(self) -> bool {
        (self.0 & Self::ITALIC) != 0
    }

    pub const fn is_underline(self) -> bool {
        (self.0 & (Self::UNDERLINE | Self::DOUBLE_UNDERLINE | Self::UNDERCURL)) != 0
    }

    pub const fn is_strikeout(self) -> bool {
        (self.0 & Self::STRIKEOUT) != 0
    }

    pub const fn is_dim(self) -> bool {
        (self.0 & Self::DIM) != 0
    }

    pub const fn is_wide(self) -> bool {
        (self.0 & Self::WIDE_CHAR) != 0
    }

    pub const fn is_wide_spacer(self) -> bool {
        (self.0 & Self::WIDE_CHAR_SPACER) != 0
    }

    pub const fn has_hyperlink(self) -> bool {
        (self.0 & Self::HYPERLINK) != 0
    }

    /// Mask stripping per-cell width bits so consecutive normal/wide cells with identical
    /// visual style can coalesce into a single `StyledRun`.
    pub const fn visual_style_key(self) -> u16 {
        self.0 & !(Self::WIDE_CHAR | Self::WIDE_CHAR_SPACER)
    }
}

/// Highlight classification for a search match cell/run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SearchHighlight {
    #[default]
    None,
    Match,
    ActiveMatch,
}

/// Single rendered cell in the visible viewport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderCell {
    pub col: usize,
    pub c: char,
    pub zerowidth: Option<Vec<char>>,
    pub fg: TermRgb,
    pub bg: TermRgb,
    pub flags: CellStyleFlags,
    pub selected: bool,
    pub search_highlight: SearchHighlight,
}

/// Contiguous run of cells sharing identical visual styling for efficient GPUI shaping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StyledRun {
    pub start_col: usize,
    pub col_span: usize,
    pub text: String,
    pub fg: TermRgb,
    pub bg: TermRgb,
    pub flags: CellStyleFlags,
    pub selected: bool,
    pub search_highlight: SearchHighlight,
}

/// Single visible viewport row in `RenderSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderRow {
    pub row: usize,
    pub content_hash: u128,
    pub cells: Vec<RenderCell>,
    pub runs: Vec<StyledRun>,
}

/// Viewport-relative cursor descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderCursor {
    pub col: usize,
    pub row: usize,
    pub shape: CursorKind,
    pub visible: bool,
}

/// Single match location inside the terminal grid (scrollback + live viewport).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SearchMatch {
    /// Grid line index (`< 0` in scrollback history, `0..rows` in live viewport).
    pub line: i32,
    pub start_col: usize,
    pub end_col: usize,
}

/// Selection granularity passed to `TerminalEngine::start_selection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionMode {
    Char,
    Word,
    Line,
    Block,
}

impl From<SelectionMode> for SelectionType {
    fn from(mode: SelectionMode) -> Self {
        match mode {
            SelectionMode::Char => SelectionType::Simple,
            SelectionMode::Word => SelectionType::Semantic,
            SelectionMode::Line => SelectionType::Lines,
            SelectionMode::Block => SelectionType::Block,
        }
    }
}

/// Zero-bloat snapshot containing ONLY the currently visible viewport rows and metadata.
///
/// Scrollback history is never copied into `RenderSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub lines: Vec<RenderRow>,
    pub cursor: RenderCursor,
    pub display_offset: usize,
    pub history_size: usize,
    pub title: Option<String>,
    pub bell_count: u64,
    pub input_modes: TerminalInputModes,
    pub has_selection: bool,
    pub search_match_count: usize,
    pub active_search_index: Option<usize>,
    pub palette: WarmTermPalette,
}

impl RenderSnapshot {
    /// Allocate an empty snapshot shell that can be reused across frames via
    /// [`TerminalEngine::render_snapshot_into`].
    pub fn empty(palette: WarmTermPalette) -> Self {
        Self {
            cols: 0,
            rows: 0,
            lines: Vec::new(),
            cursor: RenderCursor {
                col: 0,
                row: 0,
                shape: CursorKind::Block,
                visible: false,
            },
            display_offset: 0,
            history_size: 0,
            title: None,
            bell_count: 0,
            input_modes: TerminalInputModes::default(),
            has_selection: false,
            search_match_count: 0,
            active_search_index: None,
            palette,
        }
    }

    /// Release cached viewport row allocations when a terminal pane becomes hidden.
    pub fn clear_and_shrink(&mut self) {
        self.cols = 0;
        self.rows = 0;
        self.lines.clear();
        self.lines.shrink_to_fit();
        self.title = None;
    }
}

/// Pure-Rust headless terminal emulator wrapping `alacritty_terminal::Term` and `vte::ansi::Processor`.
pub struct TerminalEngine {
    term: Term<TermEventProxy>,
    processor: Processor,
    proxy: TermEventProxy,
    cwd_tracker: OscCwdTracker,
    clear_tracker: ClearScrollbackTracker,
    scrollback_limit: usize,
    search_query: Option<String>,
    search_matches: Vec<SearchMatch>,
    active_search_index: Option<usize>,
    search_dirty: bool,
    content_generation: u64,
}

impl TerminalEngine {
    /// Create a new terminal engine with explicit dimensions and scrollback line cap.
    pub fn new(cols: usize, rows: usize, scrollback_lines: usize) -> Self {
        let dims = GridDimensions::new(cols, rows);
        let config = Config {
            scrolling_history: scrollback_lines,
            ..Config::default()
        };
        let proxy = TermEventProxy::new();
        let mut term = Term::new(config, &dims, proxy.clone());
        term.is_focused = true;
        Self {
            term,
            processor: Processor::new(),
            proxy,
            cwd_tracker: OscCwdTracker::default(),
            clear_tracker: ClearScrollbackTracker::default(),
            scrollback_limit: scrollback_lines,
            search_query: None,
            search_matches: Vec::new(),
            active_search_index: None,
            search_dirty: false,
            content_generation: 1,
        }
    }

    /// Create a terminal engine with the standard `DEFAULT_SCROLLBACK_LINES` (`5,000`) cap.
    pub fn with_default_scrollback(cols: usize, rows: usize) -> Self {
        Self::new(cols, rows, DEFAULT_SCROLLBACK_LINES)
    }

    /// Monotonic counter incremented whenever visible grid, cursor, selection, or search state changes.
    pub fn content_generation(&self) -> u64 {
        self.content_generation
    }

    fn bump_generation(&mut self) {
        self.content_generation = self.content_generation.wrapping_add(1);
    }

    fn advance_terminal_bytes(&mut self, bytes: &[u8]) {
        let mut seg_start = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            if self.clear_tracker.feed_byte(b) {
                self.processor
                    .advance(&mut self.term, &bytes[seg_start..=idx]);
                if !self.term.mode().contains(TermMode::ALT_SCREEN) {
                    self.term.grid_mut().clear_history();
                    self.term.scroll_display(Scroll::Bottom);
                }
                seg_start = idx + 1;
            }
        }
        if seg_start < bytes.len() {
            self.processor.advance(&mut self.term, &bytes[seg_start..]);
        }
    }

    /// Feed raw PTY / SSH output bytes into the VT/ANSI state machine.
    pub fn feed_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.cwd_tracker.advance(bytes);
        self.advance_terminal_bytes(bytes);
        if self.search_query.is_some() {
            self.search_dirty = false;
            self.recompute_search_matches(false);
        }
        self.bump_generation();
    }

    /// Feed raw PTY / SSH output bytes while deferring expensive scrollback search rescanning.
    ///
    /// Returns `true` when an active search query now requires a debounced
    /// [`Self::sync_search_if_dirty`] pass.
    pub fn feed_bytes_deferred_search(&mut self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return self.search_dirty;
        }
        self.cwd_tracker.advance(bytes);
        self.advance_terminal_bytes(bytes);
        self.bump_generation();
        if self.search_query.is_some() {
            self.search_dirty = true;
            true
        } else {
            false
        }
    }

    /// Recompute search matches if prior [`Self::feed_bytes_deferred_search`] calls dirtied them.
    ///
    /// Returns `true` if a rescan actually ran.
    pub fn sync_search_if_dirty(&mut self) -> bool {
        if !self.search_dirty {
            return false;
        }
        self.search_dirty = false;
        if self.search_query.is_some() {
            self.recompute_search_matches(false);
            self.bump_generation();
            true
        } else {
            false
        }
    }

    /// Resize the terminal grid (clamped to at least 2x1).
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let dims = GridDimensions::new(cols, rows);
        tracing::trace!(cols = dims.cols, rows = dims.rows, "resizing terminal grid");
        self.term.resize(dims);
        if self.search_query.is_some() {
            self.search_dirty = false;
            self.recompute_search_matches(false);
        }
        self.bump_generation();
    }

    /// Current `(cols, rows)` viewport size.
    pub fn size(&self) -> (usize, usize) {
        (self.term.columns(), self.term.screen_lines())
    }

    /// Configured maximum scrollback lines retained in memory.
    pub fn scrollback_limit(&self) -> usize {
        self.scrollback_limit
    }

    /// Dynamically update the scrollback history cap (immediately shrinking excess lines).
    pub fn set_scrollback_limit(&mut self, lines: usize) {
        self.scrollback_limit = lines;
        let config = Config {
            scrolling_history: lines,
            ..Config::default()
        };
        self.term.set_options(config);
        self.bump_generation();
    }

    /// Update terminal focus state (controls hollow vs solid block cursor).
    pub fn set_focused(&mut self, focused: bool) {
        if self.term.is_focused != focused {
            self.term.is_focused = focused;
            self.bump_generation();
        }
    }

    /// Read active keyboard/paste/mouse modes.
    pub fn input_modes(&self) -> TerminalInputModes {
        TerminalInputModes::from_term_mode(*self.term.mode())
    }

    /// Latest OSC window title emitted by the remote/local shell.
    pub fn title(&self) -> Option<String> {
        self.proxy.title()
    }

    /// Latest working directory reported via explicit OSC 7, OSC 9;9, or OSC 777;cwd.
    pub fn live_osc_cwd(&self) -> Option<String> {
        self.cwd_tracker.live_osc_cwd().map(str::to_string)
    }

    /// Best-effort working directory parsed from an OSC 0 / OSC 2 shell window title.
    pub fn title_cwd(&self) -> Option<String> {
        self.cwd_tracker.title_cwd().map(str::to_string)
    }

    /// Latest working directory reported via OSC 7, OSC 9;9, or OSC 777;cwd,
    /// falling back to a shell-title CWD or initial restored CWD.
    pub fn current_cwd(&self) -> Option<String> {
        self.cwd_tracker.current_cwd().map(str::to_string)
    }

    /// Seed an initial working directory (for restored tabs before the shell emits a new OSC update).
    pub fn set_initial_cwd(&mut self, cwd: Option<String>) {
        self.cwd_tracker.set_initial_cwd(cwd);
    }

    /// Monotonic count of BEL (`0x07`) events observed.
    pub fn bell_count(&self) -> u64 {
        self.proxy.bell_count()
    }

    /// Drain pending terminal query responses (e.g., DSR/DA replies) to write back to PTY/SSH.
    pub fn drain_pty_writes(&self) -> Vec<Vec<u8>> {
        self.proxy.drain_pty_writes()
    }

    /// Drain pending OSC-52 clipboard copy requests.
    pub fn drain_clipboard_stores(&self) -> Vec<String> {
        self.proxy.drain_clipboard_stores()
    }

    /// Current scrollback viewport offset (`0` means live bottom).
    pub fn display_offset(&self) -> usize {
        self.term.grid().display_offset()
    }

    /// Current number of lines stored in scrollback history (`<= scrollback_limit()`).
    pub fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    /// Scroll the viewport by `delta` lines (positive scrolls up into history, negative down).
    pub fn scroll_lines(&mut self, delta: i32) {
        let before = self.term.grid().display_offset();
        self.term.scroll_display(Scroll::Delta(delta));
        if self.term.grid().display_offset() != before {
            self.bump_generation();
        }
    }

    pub fn scroll_page_up(&mut self) {
        let before = self.term.grid().display_offset();
        self.term.scroll_display(Scroll::PageUp);
        if self.term.grid().display_offset() != before {
            self.bump_generation();
        }
    }

    pub fn scroll_page_down(&mut self) {
        let before = self.term.grid().display_offset();
        self.term.scroll_display(Scroll::PageDown);
        if self.term.grid().display_offset() != before {
            self.bump_generation();
        }
    }

    pub fn scroll_to_top(&mut self) {
        let before = self.term.grid().display_offset();
        self.term.scroll_display(Scroll::Top);
        if self.term.grid().display_offset() != before {
            self.bump_generation();
        }
    }

    pub fn scroll_to_bottom(&mut self) {
        if self.term.grid().display_offset() != 0 {
            self.term.scroll_display(Scroll::Bottom);
            self.bump_generation();
        }
    }

    /// Drop all scrollback history immediately to reclaim memory.
    pub fn clear_scrollback(&mut self) {
        self.term.grid_mut().clear_history();
        self.term.scroll_display(Scroll::Bottom);
        if self.search_query.is_some() {
            self.search_dirty = false;
            self.recompute_search_matches(false);
        }
        self.bump_generation();
    }

    /// Clear scrollback history and visible screen content outside the active logical
    /// prompt/command line (similar to macOS Terminal.app `Cmd+K` / `clear`), lifting the
    /// active line to row 0 without sending control bytes into the PTY/SSH stream.
    ///
    /// Returns `false` as a safe no-op while in alternate-screen mode (`vim`, `htop`, `less`).
    pub fn clear_screen_and_scrollback(&mut self) -> bool {
        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            return false;
        }

        let grid = self.term.grid_mut();
        let screen_lines = grid.screen_lines();
        let cols = grid.columns();
        if screen_lines == 0 || cols == 0 {
            return false;
        }

        let max_line = (screen_lines as i32) - 1;
        let cursor_line = grid.cursor.point.line.0.clamp(0, max_line);

        let mut start_line = cursor_line;
        while start_line > 0
            && grid[Line(start_line - 1)][Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE)
        {
            start_line -= 1;
        }

        let mut end_line = cursor_line;
        while end_line < max_line
            && grid[Line(end_line)][Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE)
        {
            end_line += 1;
        }

        let shift = start_line as usize;
        if shift > 0 {
            let region = Line(0)..Line(screen_lines as i32);
            grid.scroll_up(&region, shift);
            grid.cursor.point.line = Line(cursor_line - start_line);
            grid.saved_cursor.point.line =
                Line((grid.saved_cursor.point.line.0 - start_line).max(0));
            end_line -= start_line;
        }

        let clear_from = end_line + 1;
        if (clear_from as usize) < screen_lines {
            grid.reset_region(Line(clear_from)..Line(screen_lines as i32));
        }

        grid.clear_history();
        self.term.selection = None;
        self.term.scroll_display(Scroll::Bottom);
        if self.search_query.is_some() {
            self.search_dirty = false;
            self.recompute_search_matches(false);
        }
        self.bump_generation();
        true
    }

    // -------------------------------------------------------------------------
    // Selection
    // -------------------------------------------------------------------------

    /// Begin a new text selection at viewport coordinates `(col, row)`.
    pub fn start_selection(&mut self, col: usize, row: usize, mode: SelectionMode) {
        let point = self.viewport_coords_to_point(col, row);
        let selection = Selection::new(mode.into(), point, Side::Left);
        self.term.selection = Some(selection);
        self.bump_generation();
    }

    /// Extend the active selection to viewport coordinates `(col, row)`.
    pub fn update_selection(&mut self, col: usize, row: usize) {
        let point = self.viewport_coords_to_point(col, row);
        if let Some(selection) = self.term.selection.as_mut() {
            selection.update(point, Side::Right);
            self.bump_generation();
        }
    }

    /// Clear any active selection.
    pub fn clear_selection(&mut self) {
        if self.term.selection.take().is_some() {
            self.bump_generation();
        }
    }

    /// Returns `true` when a terminal text selection is active.
    pub fn has_selection(&self) -> bool {
        self.term.selection.is_some()
    }

    /// Select all non-empty lines across scrollback history and the live viewport.
    ///
    /// Trims trailing blank rows below the last line with content so copying does not include
    /// empty trailing viewport lines. Returns `true` if at least one line was selected.
    pub fn select_all(&mut self) -> bool {
        let grid = self.term.grid();
        let cols = grid.columns();
        if cols == 0 {
            return false;
        }
        let top = grid.topmost_line().0;
        let bottom = grid.bottommost_line().0;

        let mut last_non_empty: Option<i32> = None;
        for line_idx in (top..=bottom).rev() {
            let row = &grid[Line(line_idx)];
            let has_content = (0..cols).any(|col| {
                let cell = &row[Column(col)];
                cell.c != ' ' || cell.zerowidth().is_some()
            });
            if has_content {
                last_non_empty = Some(line_idx);
                break;
            }
        }

        let Some(end_line) = last_non_empty else {
            self.clear_selection();
            return false;
        };

        let start = Point::new(Line(top), Column(0));
        let end = Point::new(Line(end_line), Column(cols.saturating_sub(1)));
        let mut selection = Selection::new(SelectionType::Lines, start, Side::Left);
        selection.update(end, Side::Right);
        self.term.selection = Some(selection);
        self.bump_generation();
        true
    }

    /// Extract the currently selected text, if any.
    pub fn selected_text(&self) -> Option<String> {
        self.term.selection_to_string()
    }

    fn viewport_coords_to_point(&self, col: usize, row: usize) -> Point {
        let max_col = self.term.columns().saturating_sub(1);
        let max_row = self.term.screen_lines().saturating_sub(1);
        let clamped_col = Column(col.min(max_col));
        let clamped_row = row.min(max_row);
        viewport_to_point(
            self.term.grid().display_offset(),
            Point::new(clamped_row, clamped_col),
        )
    }

    // -------------------------------------------------------------------------
    // Scrollback Search (Case-Insensitive Substring)
    // -------------------------------------------------------------------------

    /// Search across all scrollback history and live viewport lines (case-insensitive).
    /// Returns the total number of matches and scrolls to the most recent match.
    pub fn search(&mut self, query: &str) -> usize {
        if query.is_empty() {
            self.clear_search();
            return 0;
        }
        self.search_query = Some(query.to_string());
        self.search_dirty = false;
        self.recompute_search_matches(true);
        self.bump_generation();
        self.search_matches.len()
    }

    pub fn clear_search(&mut self) {
        self.search_query = None;
        self.search_matches.clear();
        self.active_search_index = None;
        self.search_dirty = false;
        self.bump_generation();
    }

    pub fn search_query(&self) -> Option<&str> {
        self.search_query.as_deref()
    }

    pub fn search_matches(&self) -> &[SearchMatch] {
        &self.search_matches
    }

    pub fn active_search_match(&self) -> Option<(usize, SearchMatch)> {
        self.active_search_index
            .and_then(|idx| self.search_matches.get(idx).copied().map(|m| (idx, m)))
    }

    /// Jump to the next search match (wrapping around) and scroll it into view.
    pub fn next_match(&mut self) -> Option<SearchMatch> {
        self.sync_search_if_dirty();
        if self.search_matches.is_empty() {
            return None;
        }
        let next = match self.active_search_index {
            Some(idx) => (idx + 1) % self.search_matches.len(),
            None => 0,
        };
        self.active_search_index = Some(next);
        let matched = self.search_matches[next];
        self.scroll_grid_line_into_view(matched.line);
        self.bump_generation();
        Some(matched)
    }

    /// Jump to the previous search match (wrapping around) and scroll it into view.
    pub fn prev_match(&mut self) -> Option<SearchMatch> {
        self.sync_search_if_dirty();
        if self.search_matches.is_empty() {
            return None;
        }
        let prev = match self.active_search_index {
            Some(0) | None => self.search_matches.len() - 1,
            Some(idx) => idx - 1,
        };
        self.active_search_index = Some(prev);
        let matched = self.search_matches[prev];
        self.scroll_grid_line_into_view(matched.line);
        self.bump_generation();
        Some(matched)
    }

    fn recompute_search_matches(&mut self, jump_to_latest: bool) {
        self.search_matches.clear();
        let Some(query) = self.search_query.as_deref() else {
            self.active_search_index = None;
            return;
        };

        let needle = query.to_lowercase();
        let needle_chars: Vec<char> = needle.chars().collect();
        if needle_chars.is_empty() {
            self.active_search_index = None;
            return;
        }

        let grid = self.term.grid();
        let top = grid.topmost_line().0;
        let bottom = grid.bottommost_line().0;
        let cols = grid.columns();

        for line_idx in top..=bottom {
            let row = &grid[Line(line_idx)];
            let mut chars: Vec<(usize, char)> = Vec::with_capacity(cols);
            for col in 0..cols {
                let cell = &row[Column(col)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                for lowered in cell.c.to_lowercase() {
                    chars.push((col, lowered));
                }
            }

            if chars.len() < needle_chars.len() {
                continue;
            }

            let mut i = 0;
            while i + needle_chars.len() <= chars.len() {
                let matched = (0..needle_chars.len()).all(|j| chars[i + j].1 == needle_chars[j]);
                if matched {
                    let start_col = chars[i].0;
                    let last_col = chars[i + needle_chars.len() - 1].0;
                    let end_col = if row[Column(last_col)].flags.contains(Flags::WIDE_CHAR)
                        && last_col + 1 < cols
                    {
                        last_col + 1
                    } else {
                        last_col
                    };
                    self.search_matches.push(SearchMatch {
                        line: line_idx,
                        start_col,
                        end_col,
                    });
                    i += needle_chars.len();
                } else {
                    i += 1;
                }
            }
        }

        if self.search_matches.is_empty() {
            self.active_search_index = None;
        } else if jump_to_latest {
            let latest = self.search_matches.len() - 1;
            self.active_search_index = Some(latest);
            let target_line = self.search_matches[latest].line;
            self.scroll_grid_line_into_view(target_line);
        } else if let Some(idx) = self.active_search_index
            && idx >= self.search_matches.len()
        {
            self.active_search_index = Some(self.search_matches.len() - 1);
        }
    }

    fn scroll_grid_line_into_view(&mut self, line: i32) {
        let target = Point::new(Line(line), Column(0));
        self.term.scroll_to_point(target);
    }

    // -------------------------------------------------------------------------
    // Hyperlink & URL Detection
    // -------------------------------------------------------------------------

    /// Detect an OSC-8 hyperlink or `http(s)://` URL under viewport coordinates `(col, row)`.
    pub fn url_at(&self, col: usize, row: usize) -> Option<String> {
        let cols = self.term.columns();
        let rows = self.term.screen_lines();
        if col >= cols || row >= rows {
            return None;
        }

        let point = self.viewport_coords_to_point(col, row);
        let grid = self.term.grid();

        // 1. Check explicit OSC-8 hyperlink metadata first (checking left cell if on wide spacer).
        let cell = &grid[point.line][point.column];
        if let Some(link) = cell.hyperlink() {
            return Some(link.uri().to_string());
        }
        if cell.flags.contains(Flags::WIDE_CHAR_SPACER)
            && point.column.0 > 0
            && let Some(link) = grid[point.line][Column(point.column.0 - 1)].hyperlink()
        {
            return Some(link.uri().to_string());
        }

        // 2. Gather logical wrapped line containing `point.line` and scan for http(s):// URLs.
        let top_limit = grid.topmost_line().0;
        let bottom_limit = grid.bottommost_line().0;

        let mut start_line = point.line.0;
        while start_line > top_limit {
            let prev = &grid[Line(start_line - 1)];
            if prev[Column(cols - 1)].flags.contains(Flags::WRAPLINE) {
                start_line -= 1;
            } else {
                break;
            }
        }

        let mut end_line = point.line.0;
        while end_line < bottom_limit {
            let cur = &grid[Line(end_line)];
            if cur[Column(cols - 1)].flags.contains(Flags::WRAPLINE) {
                end_line += 1;
            } else {
                break;
            }
        }

        let mut logical_text = String::new();
        let mut target_byte_pos: Option<usize> = None;
        for l in start_line..=end_line {
            let line_row = &grid[Line(l)];
            for c_idx in 0..cols {
                let c_cell = &line_row[Column(c_idx)];
                if c_cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                if l == point.line.0 && c_idx == point.column.0 {
                    target_byte_pos = Some(logical_text.len());
                }
                logical_text.push(c_cell.c);
            }
        }

        let target_byte = target_byte_pos?;
        find_url_spanning_byte(&logical_text, target_byte)
    }

    // -------------------------------------------------------------------------
    // Viewport-Only Render Snapshot
    // -------------------------------------------------------------------------

    /// Viewport-relative `(col, row)` of the terminal cursor regardless of DECTCEM visibility.
    ///
    /// TUI applications such as Pi hide the hardware cursor (`CSI ? 25 l`) while still moving
    /// it to the active input caret so native IME candidate windows and preedit overlays align.
    pub fn cursor_viewport_position(&self) -> Option<(usize, usize)> {
        let content = self.term.renderable_content();
        let cols = self.term.columns();
        let rows = self.term.screen_lines();
        point_to_viewport(content.display_offset, content.cursor.point)
            .filter(|pt| pt.line < rows)
            .map(|pt| (pt.column.0.min(cols.saturating_sub(1)), pt.line))
    }

    /// Best-effort `(col, row)` cursor coordinate for native IME anchor placement.
    ///
    /// Prefers the current viewport position (even when DECTCEM hides the hardware cursor) and
    /// falls back to the live-screen position if the viewport is currently scrolled into history.
    pub fn cursor_ime_position(&self) -> (usize, usize) {
        let content = self.term.renderable_content();
        let cols = self.term.columns();
        let rows = self.term.screen_lines();
        let to_clamped = |offset: usize| {
            point_to_viewport(offset, content.cursor.point)
                .filter(|pt| pt.line < rows)
                .map(|pt| (pt.column.0.min(cols.saturating_sub(1)), pt.line))
        };
        to_clamped(content.display_offset)
            .or_else(|| to_clamped(0))
            .unwrap_or((0, 0))
    }

    /// Extract a self-contained snapshot of ONLY the visible viewport rows for GPUI painting.
    pub fn render_snapshot(&self, palette: &WarmTermPalette) -> RenderSnapshot {
        let mut out = RenderSnapshot::empty(palette.clone());
        self.render_snapshot_into(palette, &mut out);
        out
    }

    /// Populate `out` in place with ONLY the visible viewport rows, reusing existing row,
    /// cell, run, and string capacities across frames to eliminate steady-state heap churn.
    pub fn render_snapshot_into(&self, palette: &WarmTermPalette, out: &mut RenderSnapshot) {
        let content = self.term.renderable_content();
        let cols = self.term.columns();
        let rows = self.term.screen_lines();
        let display_offset = content.display_offset;
        let selection = content.selection;
        let dynamic_colors = Some(content.colors);

        // Pre-index only search matches that fall inside the visible viewport; skip
        // allocating per-row match vectors entirely when search is inactive.
        let active_idx = self.active_search_index;
        let visible_matches: Option<Vec<Vec<(usize, usize, bool)>>> =
            if self.search_matches.is_empty() {
                None
            } else {
                let mut per_row: Vec<Vec<(usize, usize, bool)>> = vec![Vec::new(); rows];
                for (idx, m) in self.search_matches.iter().enumerate() {
                    let vp_line = m.line + display_offset as i32;
                    if vp_line >= 0 && (vp_line as usize) < rows {
                        per_row[vp_line as usize].push((
                            m.start_col,
                            m.end_col,
                            active_idx == Some(idx),
                        ));
                    }
                }
                Some(per_row)
            };

        if out.lines.len() > rows {
            out.lines.truncate(rows);
        } else if out.lines.len() < rows {
            out.lines.reserve(rows - out.lines.len());
            for row_idx in out.lines.len()..rows {
                out.lines.push(RenderRow {
                    row: row_idx,
                    content_hash: 0,
                    cells: Vec::with_capacity(cols),
                    runs: Vec::new(),
                });
            }
        }

        let grid = self.term.grid();
        for row_idx in 0..rows {
            let grid_line = Line(row_idx as i32 - display_offset as i32);
            let grid_row = &grid[grid_line];
            let row_matches: &[(usize, usize, bool)] = visible_matches
                .as_ref()
                .map(|m| m[row_idx].as_slice())
                .unwrap_or(&[]);
            let out_row = &mut out.lines[row_idx];
            out_row.row = row_idx;
            out_row.cells.clear();
            if out_row.cells.capacity() < cols {
                out_row.cells.reserve(cols - out_row.cells.capacity());
            }

            for col_idx in 0..cols {
                let cell = &grid_row[Column(col_idx)];
                let point = Point::new(grid_line, Column(col_idx));
                let (fg, bg) = palette.resolve_cell_colors(cell, dynamic_colors);
                let flags = CellStyleFlags::from_cell(cell.flags, cell.hyperlink().is_some());
                let selected = selection.is_some_and(|sel| sel.contains(point));
                let search_highlight = if row_matches.is_empty() {
                    SearchHighlight::None
                } else {
                    classify_search_highlight(row_matches, col_idx)
                };

                out_row.cells.push(RenderCell {
                    col: col_idx,
                    c: cell.c,
                    zerowidth: cell.zerowidth().map(|slice| slice.to_vec()),
                    fg,
                    bg,
                    flags,
                    selected,
                    search_highlight,
                });
            }

            build_styled_runs_into(&out_row.cells, &mut out_row.runs);
            out_row.content_hash = compute_row_content_hash(&out_row.runs, &out_row.cells);
        }

        let cursor_vp = point_to_viewport(display_offset, content.cursor.point);
        let cursor_shape: CursorKind = content.cursor.shape.into();
        let (cursor_col, cursor_row, cursor_visible) = match cursor_vp {
            Some(pt) if pt.line < rows => (
                pt.column.0.min(cols.saturating_sub(1)),
                pt.line,
                cursor_shape != CursorKind::Hidden,
            ),
            _ => (0, 0, false),
        };

        out.cols = cols;
        out.rows = rows;
        out.cursor = RenderCursor {
            col: cursor_col,
            row: cursor_row,
            shape: cursor_shape,
            visible: cursor_visible,
        };
        out.display_offset = display_offset;
        out.history_size = self.history_size();
        out.title = self.title();
        out.bell_count = self.bell_count();
        out.input_modes = TerminalInputModes::from_term_mode(content.mode);
        out.has_selection = selection.is_some();
        out.search_match_count = self.search_matches.len();
        out.active_search_index = self.active_search_index;
        if out.palette != *palette {
            out.palette = palette.clone();
        }
    }
}

fn classify_search_highlight(row_matches: &[(usize, usize, bool)], col: usize) -> SearchHighlight {
    let mut result = SearchHighlight::None;
    for &(start, end, is_active) in row_matches {
        if col >= start && col <= end {
            if is_active {
                return SearchHighlight::ActiveMatch;
            }
            result = SearchHighlight::Match;
        }
    }
    result
}

fn build_styled_runs_into(cells: &[RenderCell], runs: &mut Vec<StyledRun>) {
    let mut active_len: usize = 0;
    for cell in cells {
        if cell.flags.is_wide_spacer() {
            continue;
        }
        let span = if cell.flags.is_wide() { 2 } else { 1 };
        let can_merge = active_len > 0 && {
            let prev = &runs[active_len - 1];
            prev.start_col + prev.col_span == cell.col
                && prev.fg == cell.fg
                && prev.bg == cell.bg
                && prev.flags.visual_style_key() == cell.flags.visual_style_key()
                && prev.selected == cell.selected
                && prev.search_highlight == cell.search_highlight
        };

        if can_merge {
            let prev = &mut runs[active_len - 1];
            prev.col_span += span;
            prev.text.push(cell.c);
            if let Some(zw) = &cell.zerowidth {
                for &ch in zw {
                    prev.text.push(ch);
                }
            }
        } else if active_len < runs.len() {
            let slot = &mut runs[active_len];
            slot.start_col = cell.col;
            slot.col_span = span;
            slot.text.clear();
            slot.text.push(cell.c);
            if let Some(zw) = &cell.zerowidth {
                for &ch in zw {
                    slot.text.push(ch);
                }
            }
            slot.fg = cell.fg;
            slot.bg = cell.bg;
            slot.flags = cell.flags;
            slot.selected = cell.selected;
            slot.search_highlight = cell.search_highlight;
            active_len += 1;
        } else {
            let mut text = String::new();
            text.push(cell.c);
            if let Some(zw) = &cell.zerowidth {
                for &ch in zw {
                    text.push(ch);
                }
            }
            runs.push(StyledRun {
                start_col: cell.col,
                col_span: span,
                text,
                fg: cell.fg,
                bg: cell.bg,
                flags: cell.flags,
                selected: cell.selected,
                search_highlight: cell.search_highlight,
            });
            active_len += 1;
        }
    }
    runs.truncate(active_len);
}

#[inline]
fn mix_hash_u64(h1: &mut u64, h2: &mut u64, value: u64) {
    *h1 ^= value;
    *h1 = h1.wrapping_mul(0x1000_0000_01b3);
    *h2 = h2.wrapping_add(value.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    *h2 = h2.rotate_left(27).wrapping_mul(0x94d0_49bb_1331_11eb);
}

#[inline]
fn mix_hash_bytes(h1: &mut u64, h2: &mut u64, bytes: &[u8]) {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        mix_hash_u64(h1, h2, word);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        mix_hash_u64(h1, h2, u64::from_le_bytes(tail));
    }
    mix_hash_u64(h1, h2, bytes.len() as u64);
}

/// Compute a collision-resistant 128-bit visual fingerprint for a viewport row so the GPU
/// renderer can reuse shaped lines across frames and scrolling without re-shaping unchanged rows.
fn compute_row_content_hash(runs: &[StyledRun], cells: &[RenderCell]) -> u128 {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    mix_hash_u64(&mut h1, &mut h2, runs.len() as u64);
    for run in runs {
        let highlight_tag: u64 = match run.search_highlight {
            SearchHighlight::None => 0,
            SearchHighlight::Match => 1,
            SearchHighlight::ActiveMatch => 2,
        };
        let meta = ((run.start_col as u64) << 32) | (run.col_span as u64);
        let style = ((run.fg.to_u32() as u64) << 40)
            | ((run.bg.to_u32() as u64) << 16)
            | (run.flags.visual_style_key() as u64);
        let state = (u64::from(run.selected) << 2) | highlight_tag;
        mix_hash_u64(&mut h1, &mut h2, meta);
        mix_hash_u64(&mut h1, &mut h2, style);
        mix_hash_u64(&mut h1, &mut h2, state);
        mix_hash_bytes(&mut h1, &mut h2, run.text.as_bytes());
        if !run.text.is_ascii() {
            // Non-ASCII runs align individual cells onto grid slots based on each cell's
            // column and wide-char flag; fold those exact slot attributes into the hash.
            let end_col = (run.start_col + run.col_span).min(cells.len());
            for cell in &cells[run.start_col..end_col] {
                if cell.flags.is_wide_spacer() {
                    continue;
                }
                let cell_meta = ((cell.col as u64) << 16) | u64::from(cell.flags.bits());
                mix_hash_u64(&mut h1, &mut h2, cell_meta);
            }
        }
    }
    ((h1 as u128) << 64) | (h2 as u128)
}

fn find_url_spanning_byte(text: &str, target_byte: usize) -> Option<String> {
    let mut offset = 0;
    while offset < text.len() {
        let rest = &text[offset..];
        let next_http = rest.find("http://");
        let next_https = rest.find("https://");
        let rel_start = match (next_http, next_https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };

        let start = offset + rel_start;
        let mut end = start;
        for (idx, ch) in text[start..].char_indices() {
            if ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\'' | '`' | '{' | '}' | '|') {
                break;
            }
            end = start + idx + ch.len_utf8();
        }

        let trimmed = trim_url_trailing_punctuation(&text[start..end]);
        let trimmed_end = start + trimmed.len();

        if target_byte >= start && target_byte < trimmed_end && trimmed.len() > 8 {
            return Some(trimmed.to_string());
        }

        offset = end.max(start + 1);
    }
    None
}

fn trim_url_trailing_punctuation(mut url: &str) -> &str {
    while let Some(last) = url.chars().last() {
        match last {
            '.' | ',' | ';' | ':' | '!' | '?' => {
                url = &url[..url.len() - last.len_utf8()];
            }
            ')' => {
                let opens = url.matches('(').count();
                let closes = url.matches(')').count();
                if closes > opens {
                    url = &url[..url.len() - 1];
                } else {
                    break;
                }
            }
            ']' => {
                let opens = url.matches('[').count();
                let closes = url.matches(']').count();
                if closes > opens {
                    url = &url[..url.len() - 1];
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    url
}

const MAX_OSC_CWD_BYTES: usize = 4096;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ClearScanState {
    #[default]
    Idle,
    SawEsc,
    InCsi,
}

/// Detects the ncurses/macOS `clear` sequence ordering (`CSI 3 J` followed by `CSI 2 J`,
/// e.g. `\x1b[3J\x1b[H\x1b[2J`). `alacritty_terminal` scrolls the pre-clear viewport into
/// scrollback on `CSI 2 J`; clearing scrollback right after that paired `CSI 2 J` prevents
/// stale pre-clear lines (such as the `clear` command itself) from re-entering history,
/// while preserving scrollback on plain `Ctrl+L` (`CSI H` + `CSI 2 J` without `CSI 3 J`).
#[derive(Debug, Default)]
struct ClearScrollbackTracker {
    state: ClearScanState,
    pending_clear_saved: bool,
    param_buf: [u8; 24],
    param_len: usize,
    param_overflow: bool,
}

impl ClearScrollbackTracker {
    #[inline]
    fn feed_byte(&mut self, b: u8) -> bool {
        match self.state {
            ClearScanState::Idle => {
                if b == 0x1b {
                    self.state = ClearScanState::SawEsc;
                } else {
                    self.pending_clear_saved = false;
                }
                false
            }
            ClearScanState::SawEsc => {
                if b == b'[' {
                    self.state = ClearScanState::InCsi;
                    self.param_len = 0;
                    self.param_overflow = false;
                } else if b == 0x1b {
                    self.pending_clear_saved = false;
                } else {
                    self.pending_clear_saved = false;
                    self.state = ClearScanState::Idle;
                }
                false
            }
            ClearScanState::InCsi => {
                if (0x20..=0x3f).contains(&b) {
                    if self.param_len < self.param_buf.len() {
                        self.param_buf[self.param_len] = b;
                        self.param_len += 1;
                    } else {
                        self.param_overflow = true;
                    }
                    return false;
                }
                if (0x40..=0x7e).contains(&b) {
                    self.state = ClearScanState::Idle;
                    let params = &self.param_buf[..self.param_len];
                    if !self.param_overflow && b == b'J' && params == b"3" {
                        self.pending_clear_saved = true;
                        return false;
                    }
                    if self.pending_clear_saved
                        && !self.param_overflow
                        && b == b'J'
                        && params == b"2"
                    {
                        self.pending_clear_saved = false;
                        return true;
                    }
                    if self.pending_clear_saved {
                        let benign_intermediate = !self.param_overflow
                            && (matches!(b, b'H' | b'f' | b'm' | b'K')
                                || (matches!(b, b'h' | b'l')
                                    && matches!(params, b"?25" | b"?2026")));
                        if !benign_intermediate {
                            self.pending_clear_saved = false;
                        }
                    }
                    return false;
                }
                self.pending_clear_saved = false;
                self.state = if b == 0x1b {
                    ClearScanState::SawEsc
                } else {
                    ClearScanState::Idle
                };
                false
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum OscScanState {
    #[default]
    Ground,
    SawEsc,
    InOsc,
    InOscEsc,
    IgnoreOsc,
    IgnoreOscEsc,
}

#[derive(Debug, Default)]
struct OscCwdTracker {
    state: OscScanState,
    buf: Vec<u8>,
    osc_cwd: Option<String>,
    title_cwd: Option<String>,
    initial_cwd: Option<String>,
}

impl OscCwdTracker {
    fn live_osc_cwd(&self) -> Option<&str> {
        self.osc_cwd.as_deref()
    }

    fn title_cwd(&self) -> Option<&str> {
        self.title_cwd.as_deref()
    }

    fn current_cwd(&self) -> Option<&str> {
        self.osc_cwd
            .as_deref()
            .or(self.title_cwd.as_deref())
            .or(self.initial_cwd.as_deref())
    }

    fn set_initial_cwd(&mut self, cwd: Option<String>) {
        if self.initial_cwd.is_none() {
            self.initial_cwd = cwd.and_then(|raw| normalize_cwd_candidate(&raw));
        }
    }

    fn advance(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match self.state {
                OscScanState::Ground => {
                    if b == 0x1b {
                        self.state = OscScanState::SawEsc;
                    }
                }
                OscScanState::SawEsc => {
                    if b == b']' {
                        self.buf.clear();
                        self.state = OscScanState::InOsc;
                    } else if b == 0x1b {
                        self.state = OscScanState::SawEsc;
                    } else {
                        self.state = OscScanState::Ground;
                    }
                }
                OscScanState::InOsc => {
                    if b == 0x07 {
                        self.finish_osc();
                        self.state = OscScanState::Ground;
                    } else if b == 0x1b {
                        self.state = OscScanState::InOscEsc;
                    } else if self.buf.len() < MAX_OSC_CWD_BYTES {
                        self.buf.push(b);
                    } else {
                        self.buf.clear();
                        self.state = OscScanState::IgnoreOsc;
                    }
                }
                OscScanState::InOscEsc => {
                    if b == b'\\' {
                        self.finish_osc();
                        self.state = OscScanState::Ground;
                    } else if b == b']' {
                        self.buf.clear();
                        self.state = OscScanState::InOsc;
                    } else {
                        self.buf.clear();
                        self.state = OscScanState::Ground;
                    }
                }
                OscScanState::IgnoreOsc => {
                    if b == 0x07 {
                        self.state = OscScanState::Ground;
                    } else if b == 0x1b {
                        self.state = OscScanState::IgnoreOscEsc;
                    }
                }
                OscScanState::IgnoreOscEsc => {
                    if b == b'\\' {
                        self.state = OscScanState::Ground;
                    } else if b == b']' {
                        self.buf.clear();
                        self.state = OscScanState::InOsc;
                    } else {
                        self.state = OscScanState::IgnoreOsc;
                    }
                }
            }
        }
    }

    fn finish_osc(&mut self) {
        if let Ok(payload) = std::str::from_utf8(&self.buf) {
            if let Some(parsed) = parse_osc_cwd_payload(payload) {
                self.osc_cwd = Some(parsed);
            } else if let Some(title) = payload
                .strip_prefix("0;")
                .or_else(|| payload.strip_prefix("2;"))
                && let Some(parsed) = parse_osc_title_cwd(title)
            {
                self.title_cwd = Some(parsed);
            }
        }
        self.buf.clear();
    }
}

fn parse_osc_cwd_payload(payload: &str) -> Option<String> {
    if let Some(rest) = payload.strip_prefix("7;") {
        return parse_osc7_uri(rest);
    }
    if let Some(rest) = payload.strip_prefix("9;9;") {
        return normalize_cwd_candidate(rest);
    }
    if let Some(rest) = payload.strip_prefix("777;cwd;") {
        return normalize_cwd_candidate(rest);
    }
    None
}

fn parse_osc_title_cwd(title: &str) -> Option<String> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Strip optional leading `(venv) ` / `(chroot)` tags emitted by default bash/zsh prompts.
    let mut after_tags = trimmed;
    while let Some(rest) = after_tags.strip_prefix('(') {
        let Some(close) = rest.find(')') else {
            break;
        };
        if close == 0 || close > 48 {
            break;
        }
        after_tags = rest[close + 1..].trim_start();
    }

    // Match standard `user@host: /path` or `user@host:~/path` shell titles.
    if let Some((prefix, rest)) = after_tags.split_once(':')
        && is_user_at_host_prefix(prefix.trim())
    {
        return parse_strict_dir_path(rest.trim(), true);
    }

    // Fall back to bare directory titles (e.g. `~/dev/terratty`, `/var/log`, `C:\Users\demo`),
    // rejecting window titles formatted as `<file> - <App>`.
    if trimmed.contains(" - ") {
        return None;
    }
    parse_strict_dir_path(trimmed, false)
}

fn is_user_at_host_prefix(prefix: &str) -> bool {
    let Some((user, host)) = prefix.split_once('@') else {
        return false;
    };
    if user.is_empty() || host.is_empty() || host.contains('@') {
        return false;
    }
    let valid_part = |s: &str| {
        s.chars()
            .all(|c| !c.is_whitespace() && !c.is_control() && c != '/' && c != '\\')
    };
    valid_part(user) && valid_part(host)
}

fn parse_strict_dir_path(candidate: &str, from_host_prefix: bool) -> Option<String> {
    let cleaned = normalize_cwd_candidate(candidate)?;
    let lower = cleaned.to_ascii_lowercase();
    if [".exe", ".cmd", ".bat", ".com", ".ps1"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        return None;
    }
    if cleaned == "~" || cleaned.starts_with("~/") {
        return Some(cleaned);
    }
    if cleaned.starts_with('/') && (from_host_prefix || !cleaned.starts_with("//")) {
        return Some(cleaned);
    }
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Some(cleaned);
    }
    None
}

fn parse_osc7_uri(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    let after_scheme = trimmed
        .strip_prefix("file://")
        .or_else(|| trimmed.strip_prefix("FILE://"))?;
    let slash_idx = after_scheme.find('/')?;
    let raw_path = &after_scheme[slash_idx..];
    let decoded = percent_decode_utf8(raw_path)?;
    // Convert Windows drive URIs like `/C:/Users/demo` into `C:\Users\demo`.
    let bytes = decoded.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        let win_path = decoded[1..].replace('/', "\\");
        return normalize_cwd_candidate(&win_path);
    }
    normalize_cwd_candidate(&decoded)
}

fn percent_decode_utf8(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_cwd_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OSC_CWD_BYTES {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_text(snapshot: &RenderSnapshot, row: usize) -> String {
        snapshot.lines[row]
            .cells
            .iter()
            .filter(|c| !c.flags.is_wide_spacer())
            .map(|c| c.c)
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[test]
    fn renders_ansi_sgr_truecolor_and_title() {
        let mut engine = TerminalEngine::with_default_scrollback(80, 24);
        let palette = WarmTermPalette::dark();

        // Set OSC title, BEL, bold green text, and 24-bit TrueColor text.
        engine.feed_bytes(
            b"\x1b]0;prod-web-01\x07\x07\x1b[1;32mOK\x1b[0m \x1b[38;2;207;69;41mWarm\x1b[0m",
        );

        let snap = engine.render_snapshot(&palette);
        assert_eq!(snap.title.as_deref(), Some("prod-web-01"));
        assert_eq!(snap.bell_count, 1);
        assert_eq!(row_text(&snap, 0), "OK Warm");

        // Bold green maps to BrightGreen (ansi[10]).
        assert_eq!(snap.lines[0].cells[0].c, 'O');
        assert!(snap.lines[0].cells[0].flags.is_bold());
        assert_eq!(snap.lines[0].cells[0].fg, palette.ansi[10]);

        // TrueColor terracotta `#cf4529`.
        assert_eq!(snap.lines[0].cells[3].c, 'W');
        assert_eq!(snap.lines[0].cells[3].fg, TermRgb::new(207, 69, 41));
        assert!(snap.cursor.visible);
        assert_eq!(snap.cursor.col, 7);
        assert_eq!(snap.cursor.row, 0);
    }

    #[test]
    fn handles_cjk_double_width_characters_and_runs() {
        let mut engine = TerminalEngine::with_default_scrollback(40, 10);
        let palette = WarmTermPalette::light();

        // Feed "Hi " + Chinese characters ("zhong wen" via pure ASCII unicode escapes) + "!"
        let sample = "Hi \u{4e2d}\u{6587}!";
        engine.feed_bytes(sample.as_bytes());

        let snap = engine.render_snapshot(&palette);
        assert_eq!(row_text(&snap, 0), sample);

        // Col 3 holds first CJK wide char, col 4 is its wide spacer.
        assert_eq!(snap.lines[0].cells[3].c, '\u{4e2d}');
        assert!(snap.lines[0].cells[3].flags.is_wide());
        assert!(snap.lines[0].cells[4].flags.is_wide_spacer());

        // Col 5 holds second CJK wide char, col 6 is its wide spacer.
        assert_eq!(snap.lines[0].cells[5].c, '\u{6587}');
        assert!(snap.lines[0].cells[5].flags.is_wide());
        assert!(snap.lines[0].cells[6].flags.is_wide_spacer());

        // Col 7 holds '!', cursor at col 8.
        assert_eq!(snap.lines[0].cells[7].c, '!');
        assert_eq!(snap.cursor.col, 8);

        // StyledRun coalesces the uniform row prefix cleanly and spans 8 columns for the text + remaining spaces.
        assert_eq!(snap.lines[0].runs.len(), 1);
        assert_eq!(snap.lines[0].runs[0].col_span, 40);
        assert!(snap.lines[0].runs[0].text.starts_with(sample));
    }

    #[test]
    fn hidden_hardware_cursor_preserves_coordinates_for_ime() {
        let mut engine = TerminalEngine::with_default_scrollback(80, 24);
        let palette = WarmTermPalette::dark();

        // Simulate Pi regular-mode synchronized render + positionHardwareCursor + DECTCEM hide.
        engine
            .feed_bytes(b"\x1b[?2026hline 0\r\nline 1\r\nline 2\r\n> prompt\r\nstatus\x1b[?2026l");
        engine.feed_bytes(b"\x1b[1A\x1b[9G\x1b[?25l");

        let snap = engine.render_snapshot(&palette);
        assert!(!snap.cursor.visible);
        assert_eq!(snap.cursor.shape, CursorKind::Hidden);
        assert_eq!((snap.cursor.col, snap.cursor.row), (8, 3));
        assert_eq!(engine.cursor_viewport_position(), Some((8, 3)));
        assert_eq!(engine.cursor_ime_position(), (8, 3));

        // Simulate Pi fullscreen-mode absolute CUP + DECTCEM hide inside synchronized output.
        engine.feed_bytes(b"\x1b[?2026h\x1b[19;15H\x1b[?25l\x1b[?2026l");
        let snap_fs = engine.render_snapshot(&palette);
        assert!(!snap_fs.cursor.visible);
        assert_eq!(snap_fs.cursor.shape, CursorKind::Hidden);
        assert_eq!((snap_fs.cursor.col, snap_fs.cursor.row), (14, 18));
        assert_eq!(engine.cursor_viewport_position(), Some((14, 18)));
        assert_eq!(engine.cursor_ime_position(), (14, 18));

        // When scrolled into history, IME position still falls back to live cursor instead of (0, 0).
        let mut scrolled = TerminalEngine::with_default_scrollback(40, 5);
        for i in 0..12 {
            scrolled.feed_bytes(format!("line {i}\r\n").as_bytes());
        }
        scrolled.feed_bytes(b"\x1b[4;12H\x1b[?25l");
        scrolled.scroll_lines(6);
        assert_eq!(scrolled.cursor_viewport_position(), None);
        assert_eq!(scrolled.cursor_ime_position(), (11, 3));
    }

    #[test]
    fn handles_alt_screen_and_restores_primary_buffer() {
        let mut engine = TerminalEngine::with_default_scrollback(40, 10);
        let palette = WarmTermPalette::dark();

        engine.feed_bytes(b"primary line");
        assert!(!engine.input_modes().alt_screen);

        // Enter alt screen (DECSET 1049), home cursor, + enable bracketed paste & SGR mouse.
        engine.feed_bytes(b"\x1b[?1049h\x1b[H\x1b[?2004h\x1b[?1000h\x1b[?1006hALT CONTENT");
        let alt_snap = engine.render_snapshot(&palette);
        assert!(alt_snap.input_modes.alt_screen);
        assert!(alt_snap.input_modes.bracketed_paste);
        assert!(alt_snap.input_modes.sgr_mouse);
        assert!(alt_snap.input_modes.mouse_reporting_active());
        assert_eq!(row_text(&alt_snap, 0), "ALT CONTENT");

        // Leave alt screen (DECRST 1049) -> primary content restored.
        engine.feed_bytes(b"\x1b[?1049l");
        let back_snap = engine.render_snapshot(&palette);
        assert!(!back_snap.input_modes.alt_screen);
        assert_eq!(row_text(&back_snap, 0), "primary line");
    }

    #[test]
    fn selection_extracts_selected_substring() {
        let mut engine = TerminalEngine::with_default_scrollback(40, 10);
        let palette = WarmTermPalette::dark();
        engine.feed_bytes(b"alpha beta gamma\r\nsecond line");

        engine.start_selection(6, 0, SelectionMode::Char);
        engine.update_selection(9, 0);

        let selected = engine.selected_text().expect("expected active selection");
        assert_eq!(selected, "beta");

        let snap = engine.render_snapshot(&palette);
        assert!(snap.has_selection);
        assert!(snap.lines[0].cells[6].selected);
        assert!(snap.lines[0].cells[9].selected);
        assert!(!snap.lines[0].cells[0].selected);

        engine.clear_selection();
        assert_eq!(engine.selected_text(), None);
    }

    #[test]
    fn search_across_scrollback_and_navigates_matches() {
        let mut engine = TerminalEngine::new(40, 5, 200);
        let palette = WarmTermPalette::light();

        for i in 0..30 {
            let line = if i == 3 || i == 25 {
                format!("line {i:02}: TargetMarker here\r\n")
            } else {
                format!("line {i:02}: filler content\r\n")
            };
            engine.feed_bytes(line.as_bytes());
        }

        let count = engine.search("targetmarker");
        assert_eq!(count, 2);

        // Latest match (line 25) is active first.
        let (idx, m_latest) = engine.active_search_match().unwrap();
        assert_eq!(idx, 1);

        // Previous jumps back into scrollback history (line 3) and scrolls viewport up!
        let m_earlier = engine.prev_match().unwrap();
        assert!(m_earlier.line < m_latest.line);
        assert!(engine.display_offset() > 0);

        let snap = engine.render_snapshot(&palette);
        assert_eq!(snap.search_match_count, 2);
        assert_eq!(snap.active_search_index, Some(0));
        let has_active_highlight = snap.lines.iter().any(|r| {
            r.cells
                .iter()
                .any(|c| c.search_highlight == SearchHighlight::ActiveMatch)
        });
        assert!(has_active_highlight);

        // Next wraps forward back to latest match.
        let m_next = engine.next_match().unwrap();
        assert_eq!(m_next, m_latest);
    }

    #[test]
    fn detects_osc8_and_plain_http_urls() {
        let mut engine = TerminalEngine::with_default_scrollback(80, 10);
        engine.feed_bytes(
            b"Docs: (https://example.com/path_(v1)/docs).\r\n\x1b]8;;https://rust-lang.org\x1b\\Rust\x1b]8;;\x1b\\",
        );

        // Plain URL inside parentheses + trailing period trimmed cleanly.
        assert_eq!(
            engine.url_at(10, 0).as_deref(),
            Some("https://example.com/path_(v1)/docs")
        );
        assert_eq!(engine.url_at(0, 0), None);

        // OSC-8 hyperlink on row 1 cols 0..4.
        assert_eq!(
            engine.url_at(1, 1).as_deref(),
            Some("https://rust-lang.org")
        );
        assert_eq!(engine.url_at(10, 1), None);
    }

    #[test]
    fn enforces_scrollback_cap_under_multi_megabyte_flood() {
        let cap = 500usize;
        let mut engine = TerminalEngine::new(80, 24, cap);
        let palette = WarmTermPalette::dark();

        // Generate > 3 MB of terminal output (40,000 lines * ~82 bytes = ~3.28 MB).
        let chunk =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\r\n"
                .repeat(100);
        let mut total_bytes = 0usize;
        for _ in 0..400 {
            engine.feed_bytes(chunk.as_bytes());
            total_bytes += chunk.len();
        }
        assert!(total_bytes > 3_000_000);

        // History size must never exceed configured cap.
        assert!(
            engine.history_size() <= cap,
            "history_size {} exceeded cap {cap}",
            engine.history_size()
        );

        // RenderSnapshot must contain ONLY the 24 visible viewport rows.
        let snap = engine.render_snapshot(&palette);
        assert_eq!(snap.lines.len(), 24);
        assert_eq!(snap.history_size, engine.history_size());
    }

    #[test]
    fn tracks_osc7_osc99_and_osc777_cwd_across_chunk_boundaries() {
        let mut engine = TerminalEngine::new(80, 24, 100);
        assert_eq!(engine.current_cwd(), None);

        // OSC 7 POSIX path with percent-encoded space and CJK UTF-8 bytes.
        engine.feed_bytes(b"\x1b]7;file://MacBook/Users/dev/My%20Work/%E6%A1%8C%E9%9D%A2\x07");
        assert_eq!(
            engine.current_cwd().as_deref(),
            Some("/Users/dev/My Work/\u{684c}\u{9762}")
        );

        // OSC 7 Windows drive URI (`file:///C:/Users/demo/project`).
        engine.feed_bytes(b"\x1b]7;file:///C:/Users/demo/project\x1b\\");
        assert_eq!(
            engine.current_cwd().as_deref(),
            Some(r"C:\Users\demo\project")
        );

        // OSC 9;9 (Windows Terminal / PowerShell / Oh My Posh).
        engine.feed_bytes(b"\x1b]9;9;D:\\Backup\\Notes\x1b\\");
        assert_eq!(engine.current_cwd().as_deref(), Some(r"D:\Backup\Notes"));

        // OSC 777;cwd split across arbitrary byte chunks.
        engine.feed_bytes(b"prompt \x1b]777;cw");
        engine.feed_bytes(b"d;C:\\Users\\demo\\Desk");
        engine.feed_bytes(b"top\\terratty\x1b\\$ ");
        assert_eq!(
            engine.current_cwd().as_deref(),
            Some(r"C:\Users\demo\Desktop\terratty")
        );

        // Oversized malformed OSC must be discarded without overwriting the valid CWD.
        let mut junk = b"\x1b]7;file://host/".to_vec();
        junk.extend(std::iter::repeat_n(b'a', 5000));
        junk.push(0x07);
        engine.feed_bytes(&junk);
        assert_eq!(
            engine.current_cwd().as_deref(),
            Some(r"C:\Users\demo\Desktop\terratty")
        );
    }

    #[test]
    fn tracks_title_cwd_fallback_without_shadowing_explicit_osc_or_initial_cwd() {
        let mut engine = TerminalEngine::new(80, 24, 100);
        engine.set_initial_cwd(Some("/Users/dev/restored".to_string()));
        assert_eq!(engine.live_osc_cwd(), None);
        assert_eq!(engine.title_cwd(), None);
        assert_eq!(engine.current_cwd().as_deref(), Some("/Users/dev/restored"));

        // Standard Linux SSH bash/zsh OSC 0 title (`user@host: path`).
        engine.feed_bytes(b"\x1b]0;dev@ubuntu-prod: /var/log/nginx\x07");
        assert_eq!(engine.live_osc_cwd(), None);
        assert_eq!(engine.title_cwd().as_deref(), Some("/var/log/nginx"));
        assert_eq!(engine.current_cwd().as_deref(), Some("/var/log/nginx"));

        // Chroot / virtualenv prefix before `user@host:~/rel`.
        engine.feed_bytes(b"\x1b]2;(venv) root@edge-01:~/projects/api\x1b\\");
        assert_eq!(engine.title_cwd().as_deref(), Some("~/projects/api"));

        // Non-directory application titles must not overwrite the remembered title CWD.
        for non_dir in [
            b"\x1b]0;vim /etc/hosts\x07".as_slice(),
            b"\x1b]0;dev@ubuntu-prod: htop\x07".as_slice(),
            b"\x1b]0;Administrator: C:\\Windows\\System32\\cmd.exe\x07".as_slice(),
            b"\x1b]2;~/README.md - Vim\x07".as_slice(),
            b"\x1b]0;https://example.com/status\x07".as_slice(),
        ] {
            engine.feed_bytes(non_dir);
            assert_eq!(engine.title_cwd().as_deref(), Some("~/projects/api"));
        }

        // Bare home/POSIX directory title updates title_cwd cleanly.
        engine.feed_bytes(b"\x1b]2;/opt/terratty\x07");
        assert_eq!(engine.title_cwd().as_deref(), Some("/opt/terratty"));

        // Explicit OSC 7 takes precedence over title_cwd and is never shadowed by subsequent titles.
        engine.feed_bytes(b"\x1b]7;file://edge-01/srv/app\x07");
        engine.feed_bytes(b"\x1b]0;root@edge-01: /tmp\x07");
        assert_eq!(engine.live_osc_cwd().as_deref(), Some("/srv/app"));
        assert_eq!(engine.title_cwd().as_deref(), Some("/tmp"));
        assert_eq!(engine.current_cwd().as_deref(), Some("/srv/app"));
    }

    #[test]
    fn render_snapshot_into_reuses_buffers_and_matches_fresh_snapshot() {
        let mut engine = TerminalEngine::with_default_scrollback(40, 6);
        let palette = WarmTermPalette::light();
        let mut reused = RenderSnapshot::empty(palette.clone());

        engine.feed_bytes(b"\x1b[32mhello\x1b[0m world\r\nsecond line \xe4\xb8\xad\xe6\x96\x87");
        engine.render_snapshot_into(&palette, &mut reused);
        assert_eq!(reused, engine.render_snapshot(&palette));

        let rows_cap_before = reused.lines.capacity();
        let first_row_cells_cap = reused.lines[0].cells.capacity();

        // Steady-state update reuses existing allocations without growing capacities.
        engine.feed_bytes(b"\r\n\x1b[1;31mthird\x1b[0m line");
        engine.render_snapshot_into(&palette, &mut reused);
        assert_eq!(reused, engine.render_snapshot(&palette));
        assert_eq!(reused.lines.capacity(), rows_cap_before);
        assert_eq!(reused.lines[0].cells.capacity(), first_row_cells_cap);

        // Resizing down then up keeps snapshot output exact.
        engine.resize(24, 3);
        engine.render_snapshot_into(&palette, &mut reused);
        assert_eq!(reused, engine.render_snapshot(&palette));
        assert_eq!(reused.lines.len(), 3);

        engine.resize(60, 8);
        engine.render_snapshot_into(&palette, &mut reused);
        assert_eq!(reused, engine.render_snapshot(&palette));
        assert_eq!(reused.lines.len(), 8);

        reused.clear_and_shrink();
        assert!(reused.lines.is_empty());
        assert_eq!(reused.cols, 0);
        assert_eq!(reused.rows, 0);
    }

    #[test]
    fn row_content_hash_is_stable_across_scrolling_and_tracks_changes() {
        let mut engine = TerminalEngine::new(40, 4, 100);
        let palette = WarmTermPalette::dark();

        let gen0 = engine.content_generation();
        engine.feed_bytes(b"row-a\r\nrow-b \xe4\xb8\xad\xe6\x96\x87\r\nrow-c\r\nrow-d");
        let gen1 = engine.content_generation();
        assert!(gen1 > gen0);

        let snap1 = engine.render_snapshot(&palette);
        assert_eq!(engine.content_generation(), gen1);
        let hash_b = snap1.lines[1].content_hash;
        let hash_c = snap1.lines[2].content_hash;
        assert_ne!(hash_b, hash_c);

        // Scroll up by one line: old row 1 ("row-b ...") moves to row 0 and old row 2 ("row-c")
        // moves to row 1; their content hashes must remain identical for zero-reshape reuse.
        engine.feed_bytes(b"\r\nrow-e");
        let snap2 = engine.render_snapshot(&palette);
        assert_eq!(snap2.lines[0].content_hash, hash_b);
        assert_eq!(snap2.lines[1].content_hash, hash_c);
        assert_ne!(snap2.lines[3].content_hash, hash_c);

        // Selecting text on row 0 must change its visual hash.
        engine.start_selection(0, 0, SelectionMode::Char);
        engine.update_selection(4, 0);
        let snap3 = engine.render_snapshot(&palette);
        assert_ne!(snap3.lines[0].content_hash, hash_b);
    }

    #[test]
    fn deferred_search_skips_rescan_until_explicit_sync_or_navigation() {
        let mut engine = TerminalEngine::new(40, 5, 200);
        engine.feed_bytes(b"alpha match\r\n");
        assert_eq!(engine.search("match"), 1);

        // Streaming batches with deferred search must not rescan scrollback on every chunk.
        assert!(engine.feed_bytes_deferred_search(b"second match\r\n"));
        assert!(engine.feed_bytes_deferred_search(b"third match\r\n"));
        assert_eq!(engine.search_matches().len(), 1);

        // Explicit debounced sync brings matches up to date.
        assert!(engine.sync_search_if_dirty());
        assert_eq!(engine.search_matches().len(), 3);
        assert!(!engine.sync_search_if_dirty());

        // Navigation also flushes any pending dirty search automatically.
        assert!(engine.feed_bytes_deferred_search(b"fourth match\r\n"));
        assert!(engine.next_match().is_some());
        assert_eq!(engine.search_matches().len(), 4);
    }

    #[test]
    fn clear_sequence_with_csi3j_before_csi2j_leaves_zero_scrollback() {
        let mut engine = TerminalEngine::new(40, 5, 200);
        for i in 0..15 {
            engine.feed_bytes(format!("old-line-{i:02}\r\n").as_bytes());
        }
        engine.feed_bytes(b"> clear\r\n");
        assert!(engine.history_size() > 0);

        // macOS / ncurses `clear` emits CSI 3 J before CSI H + CSI 2 J.
        // Neither pre-clear history nor the `> clear` command may remain in scrollback.
        engine.feed_bytes(b"\x1b[3J\x1b[H\x1b[2Jfresh-prompt> ");
        assert_eq!(engine.history_size(), 0);
        assert_eq!(engine.display_offset(), 0);
        engine.scroll_lines(10);
        assert_eq!(engine.display_offset(), 0);
        let snap = engine.render_snapshot(&WarmTermPalette::light());
        assert_eq!(row_text(&snap, 0), "fresh-prompt>");

        // Chunk-split CSI 3 J ... CSI H ... CSI 2 J must behave identically.
        for i in 0..8 {
            engine.feed_bytes(format!("round2-{i:02}\r\n").as_bytes());
        }
        assert!(engine.history_size() > 0);
        for &b in b"\x1b[3J\x1b[1;1H\x1b[2J" {
            engine.feed_bytes(&[b]);
        }
        assert_eq!(engine.history_size(), 0);

        // Plain Ctrl+L (CSI H + CSI 2 J without CSI 3 J) must still preserve scrollback.
        for i in 0..8 {
            engine.feed_bytes(format!("keep-{i:02}\r\n").as_bytes());
        }
        let history_before_ctrl_l = engine.history_size();
        assert!(history_before_ctrl_l > 0);
        engine.feed_bytes(b"\x1b[H\x1b[2J");
        assert!(engine.history_size() >= history_before_ctrl_l);

        // CSI 3 J + CSI 2 J inside alt-screen must never wipe primary scrollback history.
        let primary_history = engine.history_size();
        engine.feed_bytes(b"\x1b[?1049h\x1b[3J\x1b[H\x1b[2JALT\x1b[?1049l");
        assert_eq!(engine.history_size(), primary_history);
    }

    #[test]
    fn select_all_covers_scrollback_and_live_lines_without_trailing_blanks() {
        let mut empty = TerminalEngine::new(40, 5, 100);
        assert!(!empty.select_all());
        assert!(!empty.has_selection());

        let mut engine = TerminalEngine::new(40, 6, 100);
        for i in 0..12 {
            engine.feed_bytes(format!("line-{i:02}\r\n").as_bytes());
        }
        engine.feed_bytes(b"final-prompt>");
        assert!(engine.history_size() > 0);

        assert!(engine.select_all());
        assert!(engine.has_selection());
        let selected = engine
            .selected_text()
            .expect("expected full selection text");
        let lines: Vec<&str> = selected.lines().collect();
        assert_eq!(lines.first().copied(), Some("line-00"));
        assert_eq!(lines.last().copied(), Some("final-prompt>"));
        assert_eq!(lines.len(), 13);
    }

    #[test]
    fn clear_screen_and_scrollback_preserves_prompt_and_protects_alt_screen() {
        let mut engine = TerminalEngine::new(20, 6, 200);
        for i in 0..12 {
            engine.feed_bytes(format!("history-{i:02}\r\n").as_bytes());
        }
        engine.feed_bytes(b"user@host ~ % ls");
        assert!(engine.history_size() > 0);
        engine.search("history");
        assert!(!engine.search_matches().is_empty());

        assert!(engine.clear_screen_and_scrollback());
        assert_eq!(engine.history_size(), 0);
        assert_eq!(engine.display_offset(), 0);
        assert!(engine.search_matches().is_empty());

        let snap = engine.render_snapshot(&WarmTermPalette::light());
        assert_eq!(row_text(&snap, 0), "user@host ~ % ls");
        assert_eq!(snap.cursor.row, 0);
        assert_eq!(snap.cursor.col, 16);
        for r in 1..6 {
            assert_eq!(row_text(&snap, r), "");
        }

        // Wrapped multi-row command stays intact at the top after clearing.
        engine.feed_bytes(b"\r\nold-a\r\nold-b\r\n");
        engine.feed_bytes(b"prompt> 1234567890abcdefghij");
        assert!(engine.clear_screen_and_scrollback());
        assert_eq!(engine.history_size(), 0);
        let snap_wrapped = engine.render_snapshot(&WarmTermPalette::light());
        assert_eq!(row_text(&snap_wrapped, 0), "prompt> 1234567890ab");
        assert_eq!(row_text(&snap_wrapped, 1), "cdefghij");
        assert_eq!(snap_wrapped.cursor.row, 1);
        assert_eq!(snap_wrapped.cursor.col, 8);
        assert_eq!(row_text(&snap_wrapped, 2), "");

        // Alt-screen apps (vim/htop) must not be wiped or lose primary scrollback.
        engine.feed_bytes(b"\r\nkeep-a\r\nkeep-b\r\nkeep-c\r\nkeep-d\r\nkeep-e\r\nkeep-f\r\n");
        let saved_history = engine.history_size();
        assert!(saved_history > 0);
        engine.feed_bytes(b"\x1b[?1049h\x1b[HVIM_CONTENT");
        assert!(!engine.clear_screen_and_scrollback());
        let snap_alt = engine.render_snapshot(&WarmTermPalette::light());
        assert_eq!(row_text(&snap_alt, 0), "VIM_CONTENT");
        engine.feed_bytes(b"\x1b[?1049l");
        assert_eq!(engine.history_size(), saved_history);
    }
}
