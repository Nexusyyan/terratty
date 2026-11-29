use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, Term, point_to_viewport, viewport_to_point};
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

/// Pure-Rust headless terminal emulator wrapping `alacritty_terminal::Term` and `vte::ansi::Processor`.
pub struct TerminalEngine {
    term: Term<TermEventProxy>,
    processor: Processor,
    proxy: TermEventProxy,
    scrollback_limit: usize,
    search_query: Option<String>,
    search_matches: Vec<SearchMatch>,
    active_search_index: Option<usize>,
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
            scrollback_limit: scrollback_lines,
            search_query: None,
            search_matches: Vec::new(),
            active_search_index: None,
        }
    }

    /// Create a terminal engine with the standard `DEFAULT_SCROLLBACK_LINES` (`5,000`) cap.
    pub fn with_default_scrollback(cols: usize, rows: usize) -> Self {
        Self::new(cols, rows, DEFAULT_SCROLLBACK_LINES)
    }

    /// Feed raw PTY / SSH output bytes into the VT/ANSI state machine.
    pub fn feed_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.processor.advance(&mut self.term, bytes);
        if self.search_query.is_some() {
            self.recompute_search_matches(false);
        }
    }

    /// Resize the terminal grid (clamped to at least 2x1).
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let dims = GridDimensions::new(cols, rows);
        tracing::trace!(cols = dims.cols, rows = dims.rows, "resizing terminal grid");
        self.term.resize(dims);
        if self.search_query.is_some() {
            self.recompute_search_matches(false);
        }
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
    }

    /// Update terminal focus state (controls hollow vs solid block cursor).
    pub fn set_focused(&mut self, focused: bool) {
        self.term.is_focused = focused;
    }

    /// Read active keyboard/paste/mouse modes.
    pub fn input_modes(&self) -> TerminalInputModes {
        TerminalInputModes::from_term_mode(*self.term.mode())
    }

    /// Latest OSC window title emitted by the remote/local shell.
    pub fn title(&self) -> Option<String> {
        self.proxy.title()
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
        self.term.scroll_display(Scroll::Delta(delta));
    }

    pub fn scroll_page_up(&mut self) {
        self.term.scroll_display(Scroll::PageUp);
    }

    pub fn scroll_page_down(&mut self) {
        self.term.scroll_display(Scroll::PageDown);
    }

    pub fn scroll_to_top(&mut self) {
        self.term.scroll_display(Scroll::Top);
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    /// Drop all scrollback history immediately to reclaim memory.
    pub fn clear_scrollback(&mut self) {
        self.term.grid_mut().clear_history();
        self.term.scroll_display(Scroll::Bottom);
        if self.search_query.is_some() {
            self.recompute_search_matches(false);
        }
    }

    // -------------------------------------------------------------------------
    // Selection
    // -------------------------------------------------------------------------

    /// Begin a new text selection at viewport coordinates `(col, row)`.
    pub fn start_selection(&mut self, col: usize, row: usize, mode: SelectionMode) {
        let point = self.viewport_coords_to_point(col, row);
        let selection = Selection::new(mode.into(), point, Side::Left);
        self.term.selection = Some(selection);
    }

    /// Extend the active selection to viewport coordinates `(col, row)`.
    pub fn update_selection(&mut self, col: usize, row: usize) {
        let point = self.viewport_coords_to_point(col, row);
        if let Some(selection) = self.term.selection.as_mut() {
            selection.update(point, Side::Right);
        }
    }

    /// Clear any active selection.
    pub fn clear_selection(&mut self) {
        self.term.selection = None;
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
        self.recompute_search_matches(true);
        self.search_matches.len()
    }

    pub fn clear_search(&mut self) {
        self.search_query = None;
        self.search_matches.clear();
        self.active_search_index = None;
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
        Some(matched)
    }

    /// Jump to the previous search match (wrapping around) and scroll it into view.
    pub fn prev_match(&mut self) -> Option<SearchMatch> {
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

    /// Extract a self-contained snapshot of ONLY the visible viewport rows for GPUI painting.
    pub fn render_snapshot(&self, palette: &WarmTermPalette) -> RenderSnapshot {
        let content = self.term.renderable_content();
        let cols = self.term.columns();
        let rows = self.term.screen_lines();
        let display_offset = content.display_offset;
        let selection = content.selection;
        let dynamic_colors = Some(content.colors);

        // Pre-index only search matches that fall inside the visible viewport.
        let active_idx = self.active_search_index;
        let mut visible_matches: Vec<Vec<(usize, usize, bool)>> = vec![Vec::new(); rows];
        for (idx, m) in self.search_matches.iter().enumerate() {
            let vp_line = m.line + display_offset as i32;
            if vp_line >= 0 && (vp_line as usize) < rows {
                visible_matches[vp_line as usize].push((
                    m.start_col,
                    m.end_col,
                    active_idx == Some(idx),
                ));
            }
        }

        let mut lines = Vec::with_capacity(rows);
        for row_idx in 0..rows {
            lines.push(RenderRow {
                row: row_idx,
                cells: Vec::with_capacity(cols),
                runs: Vec::new(),
            });
        }

        let grid = self.term.grid();
        for row_idx in 0..rows {
            let grid_line = Line(row_idx as i32 - display_offset as i32);
            let grid_row = &grid[grid_line];
            let row_matches = &visible_matches[row_idx];
            let out_row = &mut lines[row_idx];

            for col_idx in 0..cols {
                let cell = &grid_row[Column(col_idx)];
                let point = Point::new(grid_line, Column(col_idx));
                let (fg, bg) = palette.resolve_cell_colors(cell, dynamic_colors);
                let flags = CellStyleFlags::from_cell(cell.flags, cell.hyperlink().is_some());
                let selected = selection.is_some_and(|sel| sel.contains(point));
                let search_highlight = classify_search_highlight(row_matches, col_idx);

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

            out_row.runs = build_styled_runs(&out_row.cells);
        }

        let cursor_vp = point_to_viewport(display_offset, content.cursor.point);
        let cursor_shape: CursorKind = content.cursor.shape.into();
        let (cursor_col, cursor_row, cursor_visible) = match cursor_vp {
            Some(pt) if pt.line < rows && cursor_shape != CursorKind::Hidden => {
                (pt.column.0.min(cols.saturating_sub(1)), pt.line, true)
            }
            _ => (0, 0, false),
        };

        RenderSnapshot {
            cols,
            rows,
            lines,
            cursor: RenderCursor {
                col: cursor_col,
                row: cursor_row,
                shape: cursor_shape,
                visible: cursor_visible,
            },
            display_offset,
            history_size: self.history_size(),
            title: self.title(),
            bell_count: self.bell_count(),
            input_modes: TerminalInputModes::from_term_mode(content.mode),
            has_selection: selection.is_some(),
            search_match_count: self.search_matches.len(),
            active_search_index: self.active_search_index,
            palette: palette.clone(),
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

fn build_styled_runs(cells: &[RenderCell]) -> Vec<StyledRun> {
    let mut runs: Vec<StyledRun> = Vec::new();
    for cell in cells {
        if cell.flags.is_wide_spacer() {
            continue;
        }
        let span = if cell.flags.is_wide() { 2 } else { 1 };
        let can_merge = runs.last().is_some_and(|prev| {
            prev.start_col + prev.col_span == cell.col
                && prev.fg == cell.fg
                && prev.bg == cell.bg
                && prev.flags.visual_style_key() == cell.flags.visual_style_key()
                && prev.selected == cell.selected
                && prev.search_highlight == cell.search_highlight
        });

        if can_merge && let Some(prev) = runs.last_mut() {
            prev.col_span += span;
            prev.text.push(cell.c);
            if let Some(zw) = &cell.zerowidth {
                for &ch in zw {
                    prev.text.push(ch);
                }
            }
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
        }
    }
    runs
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
}
