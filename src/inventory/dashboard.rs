//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! U1 dashboard: bounded views over unbounded captures, plus DR37 promotion keys.
//!
//! The renderer consumes IMMUTABLE [`Presentation`] snapshots through
//! a BOUNDED [`DisplayHandoff`] and never holds capture/coordinator
//! locks while writing the terminal. Redraws coalesce around 3 Hz
//! (the plan's 2–4 Hz band); dropping obsolete display frames is
//! acceptable, losing capture facts is not. Narrowing the VIEW
//! (scroll position) never narrows the totals shown.
//!
//! Scrolling and detail paging are always available — no filtering
//! (U2). A dashboard run enables the DR37 promotion control: `d`
//! requests Detailed capture for the selected caller/provider pair
//! and `x` cancels; both keys are ignored on the gaps page, and the
//! status line reports each request's honest outcome.
//! ANSI stays on the
//! terminal stream; JSON paths
//! never see an escape byte. The log tail holds SANITIZED observer
//! diagnostics with explicit truncation accounting (bytes/lines
//! dropped shown, never silent). Small terminals degrade to a stated
//! minimal layout (never crash, never corrupt); Unicode/control
//! input renders safely via control-escaping plus display-cell
//! truncation.
//!
//! Hand-rolled ANSI handles scrolling and resize; unicode-width measures
//! display cells without adding a terminal widget framework.

use crate::attach::selected_detailed::baseline::PromotionBaselineBatch;
use crate::discovery::caller_registry::{CallerId, ModuleId};
use crate::inventory_present::Presentation;
use crate::inventory_promotion::{
    CaptureId, Promoter, PromotionCancel, PromotionNote, PromotionPair, PromotionRequest,
    PromotionRequestError, PromotionState, PromotionStatusUpdate, PromotionUi, PromotionView,
    ViewRevision,
};
use crate::render::escape_controls;
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[path = "dashboard/text_cells.rs"]
mod text_cells;
pub(crate) use text_cells::*;
#[path = "dashboard/log_tail.rs"]
mod log_tail;
pub(crate) use log_tail::*;
#[path = "dashboard/view_state.rs"]
mod view_state;
pub(crate) use view_state::*;
#[path = "dashboard/frame_layout.rs"]
mod frame_layout;
pub(crate) use frame_layout::*;
#[path = "dashboard/frame_blocks.rs"]
mod frame_blocks;
pub(crate) use frame_blocks::*;
#[path = "dashboard/frame_evidence.rs"]
mod frame_evidence;
pub(crate) use frame_evidence::*;
#[path = "dashboard/terminal_io.rs"]
mod terminal_io;
pub(crate) use terminal_io::*;
#[path = "dashboard/stop_and_stderr.rs"]
mod stop_and_stderr;
pub(crate) use stop_and_stderr::*;
#[path = "dashboard/display_accounts.rs"]
mod display_accounts;
pub(crate) use display_accounts::*;
#[path = "dashboard/display.rs"]
mod display;
#[path = "dashboard/notices.rs"]
mod notices;
pub(crate) use notices::*;

/// Coalesced redraw cadence: ~3 Hz inside the plan's 2–4 Hz band.
pub(crate) const REDRAW_INTERVAL: Duration = Duration::from_millis(333);
/// Capture rescan cadence inside the dashboard loop.
pub(crate) const RESCAN_INTERVAL: Duration = Duration::from_secs(1);
/// Bounded handoff capacity in frames: latest-wins, size 1. A stalled
/// terminal sheds display frames here; capture never backpressures.
pub(crate) const HANDOFF_CAPACITY: usize = 1;
/// Full dashboard needs this width (exact state labels are wide) and
/// height; anything smaller degrades to the minimal summary layout.
pub(crate) const MIN_FULL_WIDTH: usize = 80;
pub(crate) const MIN_FULL_HEIGHT: usize = 14;
/// Bounded observer-log tail: at most this many lines / bytes.
pub(crate) const LOG_TAIL_MAX_LINES: usize = 100;
pub(crate) const LOG_TAIL_MAX_BYTES: usize = 8192;
/// One log line is capped here (overlong lines truncate with `...` and
/// the dropped bytes are accounted).
pub(crate) const LOG_LINE_MAX_CHARS: usize = 1024;
/// In-cell truncation marker.
pub(crate) const TRUNCATION_MARK: &str = "...";
/// Distinct failed baseline callers remembered per candidate frame.
/// Past this many, the stalest caller drops (a liveness valve, not
/// unbounded growth): at most one acquisition per service tick can
/// re-arm it.
const BASELINE_MISSED_CALLERS_MAX: usize = 32;

/// The interactive dashboard's display side (C5.3), driven by the
/// inventory loop's service ticks: it never owns the loop. Each tick
/// reads keys without waiting and, at the ~3 Hz cadence (or after a
/// key), renders the newest presentation and hands it to the
/// [`TerminalWriter`], which sheds what the terminal does not take
/// within its budget. A stalled terminal therefore never delays a tick:
/// the capture keeps its cadence and the frames are counted as shed.
pub(crate) struct Display {
    writer: TerminalWriter,
    keys: Option<RawModeGuard>,
    stderr: Option<StderrCapture>,
    /// The closing lines, on the real stderr (opened before the capture).
    notices: Notices,
    /// The log lines' mirror ([`StderrRoute::Mirror`]).
    mirror: Option<Notices>,
    /// What the restore replays ([`StderrRoute::Capture`]).
    replay: VecDeque<String>,
    stderr_account: StderrAccount,
    handoff: DisplayHandoff,
    tail: LogTail,
    state: DashboardState,
    /// DR37 promotion control: disabled until the runtime enables it
    /// per run; while disabled it tracks nothing and renders nothing.
    promoter: Promoter,
    /// Next view revision to assign at frame install (serials from 1,
    /// checked: [`ViewRevision::EXHAUSTED`] is never issued and closes
    /// promotion authority once reached).
    next_view_revision: u64,
    /// Revision assigned to the candidate `last_frame` (0 while no
    /// frame was installed). A candidate is offered/coalesced, not yet
    /// viewed: only a wholly-written frame commits below.
    last_view_revision: ViewRevision,
    last_frame: Option<DisplayFrame>,
    /// Last wholly-written interactive frame: the immutable promotion
    /// authority. Committed only when the terminal took the frame
    /// whole; any shed/cut clears it until a full repaint. Requests
    /// bind this triple, never the candidate above.
    viewed_presentation: Option<Arc<Presentation>>,
    viewed_revision: ViewRevision,
    viewed_pair: Option<PromotionPair>,
    /// The latest acquired pre-view batch, STAGED: named for a
    /// candidate frame, never yet displayed authority. Only a draw
    /// commits it (with that draw's revision); `d` never pairs it
    /// directly, so a batch acquired after a draw cannot retrofit
    /// the already-displayed revision. The pair records which
    /// demand the batch was acquired for.
    pending_baseline: Option<(Arc<PromotionBaselineBatch>, PromotionPair)>,
    /// The staged batch a draw committed with its revision: the only
    /// batch `d` may pair, and only for that same viewed revision.
    /// A shed/cut keeps it (the repaint restores it); a new revision
    /// clears it.
    committed_baseline: Option<(ViewRevision, Arc<PromotionBaselineBatch>, PromotionPair)>,
    /// The candidate frame plus the callers whose acquisition
    /// attempt already failed on it: demand for them stays quiet
    /// until a new frame arrives, bounding retries to one attempt
    /// per frame/caller (the acquisition unit — a provider switch
    /// within the same caller does not re-arm). Bounded to
    /// [`BASELINE_MISSED_CALLERS_MAX`] callers, stalest dropped
    /// first. Keyed by frame identity (an offered frame has no
    /// revision yet), never by revision.
    baseline_missed: Option<(Arc<Presentation>, VecDeque<u32>)>,
    /// View serials exhausted: no unique revision left, promotion
    /// refuses even on full writes.
    view_exhausted: bool,
    last_viewport: Viewport,
    next_redraw: std::time::Instant,
    quit: std::rc::Rc<std::cell::Cell<bool>>,
    failure: Option<std::io::Error>,
    restored: bool,
    ticks: u64,
    last_tick: Option<std::time::Instant>,
    /// A pass was offered since the last tick.
    pass_since_tick: bool,
    longest_gap: Duration,
    longest_pass_gap: Duration,
    /// Frames shed already announced in the log tail.
    shed_announced: u64,
}

#[cfg(test)]
#[path = "dashboard_tests.rs"]
mod tests;
