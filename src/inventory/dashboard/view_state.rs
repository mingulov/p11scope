//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/dashboard.rs

use super::*;

/// Bounded latest-wins handoff from capture to renderer. Capacity is
/// [`HANDOFF_CAPACITY`] (1): offering while a frame is unconsumed
/// drops the OBSOLETE frame (counted in `dropped_frames`) and keeps
/// the latest — a stalled terminal sheds display work, never
/// backpressures capture, and never loses a capture fact (facts live
/// in the coordinator/JSON, not in frames). The mutex guards only the
/// slot swap; neither side holds it across terminal I/O.
pub(crate) struct DisplayHandoff {
    pub(super) slot: Mutex<VecDeque<DisplayFrame>>,
    pub(super) offered: AtomicU64,
    pub(super) dropped_frames: AtomicU64,
    pub(super) consumed: AtomicU64,
}

impl DisplayHandoff {
    pub(crate) fn new() -> Self {
        Self {
            slot: Mutex::new(VecDeque::with_capacity(HANDOFF_CAPACITY)),
            offered: AtomicU64::new(0),
            dropped_frames: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
        }
    }

    /// The enforced bound (tests pin it behaviorally: offers past it
    /// shed oldest-first).
    #[cfg(test)]
    pub(crate) fn capacity() -> usize {
        HANDOFF_CAPACITY
    }

    /// Offer one frame; never blocks on the terminal. Past capacity,
    /// the oldest unconsumed frame sheds (counted) and the latest is
    /// kept — coalescing, not queueing.
    pub(crate) fn offer(&self, presentation: Arc<Presentation>, log: LogSnapshot) {
        let mut slot = self.slot.lock().expect("display handoff lock held");
        while slot.len() >= HANDOFF_CAPACITY {
            slot.pop_front();
            self.dropped_frames.fetch_add(1, Ordering::SeqCst);
        }
        slot.push_back(DisplayFrame { presentation, log });
        self.offered.fetch_add(1, Ordering::SeqCst);
    }

    /// Clone the latest offered presentation without consuming it,
    /// if any. Lets the promotion scheduler demand a pre-view
    /// baseline for the still-undrawn frame; the draw installs and
    /// commits it (or drops it coalesced) as usual.
    pub(crate) fn peek_latest(&self) -> Option<Arc<Presentation>> {
        let slot = self.slot.lock().expect("display handoff lock held");
        slot.back().map(|frame| Arc::clone(&frame.presentation))
    }

    /// Take the latest frame, if any (older queued frames shed with
    /// it — the renderer always shows the newest). Callers must
    /// release the handoff (this returns owned data) BEFORE writing
    /// the terminal.
    pub(crate) fn take(&self) -> Option<DisplayFrame> {
        let mut slot = self.slot.lock().expect("display handoff lock held");
        let mut frame = slot.pop_front()?;
        // Coalesce: skip to the newest queued frame.
        while let Some(newer) = slot.pop_front() {
            self.dropped_frames.fetch_add(1, Ordering::SeqCst);
            frame = newer;
        }
        self.consumed.fetch_add(1, Ordering::SeqCst);
        Some(frame)
    }

    pub(crate) fn offered(&self) -> u64 {
        self.offered.load(Ordering::SeqCst)
    }

    pub(crate) fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::SeqCst)
    }

    pub(crate) fn consumed(&self) -> u64 {
        self.consumed.load(Ordering::SeqCst)
    }
}

impl Default for DisplayHandoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Terminal size in chars. Originates from `TIOCGWINSZ` on the live
/// terminal (re-queried every frame, so resizes apply at the next
/// redraw) or constructed directly in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Viewport {
    pub width: usize,
    pub height: usize,
}

impl Viewport {
    /// Query the terminal size; `None` when the fd is not a terminal
    /// or reports a degenerate size (callers then degrade, never
    /// guess).
    pub(crate) fn from_fd(fd: std::os::fd::RawFd) -> Option<Self> {
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) } != 0 {
            return None;
        }
        if size.ws_col == 0 || size.ws_row == 0 {
            return None;
        }
        Some(Self {
            width: size.ws_col as usize,
            height: size.ws_row as usize,
        })
    }
}

/// Read-only detail page (F6): which bounded view the edge window
/// shows. Paging is view navigation like scrolling — every page
/// covers all of its items, with no selection or filtering (U2).
/// Tight viewports that shave summary detail keep every fact
/// reachable: evidence counters on the evidence page, gap rows (and
/// the gaps that name no edge) on the gaps page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum DetailPage {
    /// Per-edge summary blocks (identities, states, mechanisms,
    /// operations, riding gaps) with adaptive detail budgets.
    #[default]
    Summary,
    /// Per-edge usage coverage plus the operation-evidence counters
    /// (all nine per observed edge; the bare semantic label
    /// otherwise).
    Evidence,
    /// The coverage ledger: every gap with its caller/module
    /// attribution, including gaps that ride no edge block.
    Gaps,
}

impl DetailPage {
    /// The header tag naming the page (`[summary]` …).
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Evidence => "evidence",
            Self::Gaps => "gaps",
        }
    }
}

/// Read-only view state: the scroll position, the detail page and
/// the promotion cursor snapshot. There is no filtering (U2) and no
/// capture control; the promotion cursor is an identity-held row, not
/// a filter, and stays disabled until the runtime enables it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DashboardState {
    /// Index of the first visible item (edge or gap, per page).
    pub scroll: usize,
    /// Which detail page the window shows.
    pub detail: DetailPage,
    /// Wrapped body-line offset within the scrolled-to gap record
    /// (F6d): tall gap records span frames on the gaps page, one
    /// body line per Down key, before scrolling advances to the
    /// next record. Meaningless (always zero) off the gaps page.
    pub gap_line: usize,
    /// Promotion cursor snapshot: the selected pair held by identity
    /// plus the control state the last draw synced. Disabled renders
    /// and tracks nothing.
    pub promotion: PromotionUi,
}

impl DashboardState {
    pub(crate) fn new() -> Self {
        Self {
            scroll: 0,
            detail: DetailPage::Summary,
            gap_line: 0,
            promotion: PromotionUi::disabled(),
        }
    }

    /// Items the current page scrolls over: edges, or gaps on the
    /// gaps page.
    pub(crate) fn items_total(&self, presentation: &Presentation) -> usize {
        match self.detail {
            DetailPage::Gaps => presentation.gaps.len(),
            DetailPage::Summary | DetailPage::Evidence => presentation.edges.len(),
        }
    }

    /// Cycle summary → evidence → gaps → summary (the Tab key).
    /// Callers clamp the scroll to the new page's total. The
    /// within-record offset resets: it belongs to one gaps-page
    /// record, never to a page switch.
    pub(crate) fn next_detail(&mut self) {
        self.detail = match self.detail {
            DetailPage::Summary => DetailPage::Evidence,
            DetailPage::Evidence => DetailPage::Gaps,
            DetailPage::Gaps => DetailPage::Summary,
        };
        self.gap_line = 0;
    }

    pub(crate) fn scroll_down(&mut self, total_items: usize) {
        self.scroll = self
            .scroll
            .saturating_add(1)
            .min(total_items.saturating_sub(1));
    }

    pub(crate) fn scroll_up(&mut self) {
        self.scroll = self.scroll.saturating_sub(1);
    }

    pub(crate) fn clamp(&mut self, total_items: usize) {
        self.scroll = self.scroll.min(total_items.saturating_sub(1));
    }

    /// Clamp the scroll to the CURRENT page's item total (F6c): the
    /// gaps page scrolls over gaps, not edges. Every production
    /// clamp (key-driven page switches, redraws) funnels through
    /// here so a redraw can never drag a gaps-page scroll back to
    /// the edge count and strand later gaps.
    pub(crate) fn clamp_to_presentation(&mut self, presentation: &Presentation) {
        self.clamp(self.items_total(presentation));
    }

    /// Gaps-page Down (F6d): step one wrapped body line deeper into
    /// the scrolled-to record while it has lines below the offset,
    /// else advance to the next record. Line steps can never skip
    /// a line (the renderer shows a multi-line slice per frame),
    /// so repeated Down exposes every line of every record. The
    /// body length comes from the SAME block construction the
    /// renderer uses, at the live viewport width, so paging and
    /// rendering can never disagree about record boundaries.
    pub(crate) fn scroll_gaps_down(&mut self, presentation: &Presentation, width: usize) {
        let total = presentation.gaps.len();
        if total == 0 {
            self.scroll = 0;
            self.gap_line = 0;
            return;
        }
        // A rescan may have shrunk the ledger under the scroll.
        self.scroll = self.scroll.min(total - 1);
        let body_lines =
            gap_block_lines(&presentation.gaps[self.scroll], self.scroll, total, width)
                .len()
                .saturating_sub(1);
        if self.gap_line + 1 < body_lines {
            self.gap_line += 1;
        } else if self.scroll + 1 < total {
            self.scroll += 1;
            self.gap_line = 0;
        }
        // Else the last line of the last record: stay (bottom).
    }

    /// Gaps-page Up (F6d): step one wrapped body line back toward
    /// the record head, else to the previous record. Width-free:
    /// stepping back can never overshoot line zero.
    pub(crate) fn scroll_gaps_up(&mut self) {
        if self.gap_line > 0 {
            self.gap_line -= 1;
        } else {
            self.scroll_up();
        }
    }
}

impl Default for DashboardState {
    fn default() -> Self {
        Self::new()
    }
}

/// The exact caller/provider pair at a scroll index in this
/// presentation, if any.
pub(crate) fn pair_at_scroll(presentation: &Presentation, scroll: usize) -> Option<PromotionPair> {
    presentation
        .edges
        .get(scroll)
        .map(|edge| PromotionPair::new(edge.caller.0, edge.module.0))
}

/// Where the exact pair sits in this presentation, if at all.
/// Identity comparison, never row-index equality: reorder-safe by
/// construction, and a missing pair reports `None` instead of whatever
/// row now sits at the old index.
pub(crate) fn index_of_pair(presentation: &Presentation, pair: PromotionPair) -> Option<usize> {
    presentation
        .edges
        .iter()
        .position(|edge| edge.caller.0 == pair.caller() && edge.module.0 == pair.provider())
}
