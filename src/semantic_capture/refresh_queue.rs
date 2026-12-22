//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

pub(super) struct ScanJob {
    pub(super) image: ImageIdentity,
    pub(super) endpoint: Endpoint,
    pub(super) slot: u32,
    pub(super) pin: Arc<PidPin>,
    pub(super) deadline: Instant,
    pub(super) birth_cut: Option<(
        JournalBirthCut,
        crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    )>,
}

/// Post-snapshot creation headroom, in interests: a collection pass
/// funds this many take-refresh interests created after its
/// reservation snapshot, each at worst-case per-receipt cost (see the
/// reservation formula). Creation past the headroom is refused with a
/// typed counted gap and retried by the next raced take — fail closed,
/// never an under-covered burst. Sized for bursty churn, not for the
/// queue cap: the queue cap still bounds total outstanding, and the
/// headroom bounds per-pass creation, so worst-case memory scales with
/// the measured queue plus this constant.
pub(crate) const REFRESH_POST_SNAPSHOT_HEADROOM: usize = 64;

/// One take-requested partition refresh: re-observe this image and
/// file so the router follows current truth. The tick resolves the
/// endpoint fresh from the attachment slot and drops stale
/// interests silently; the sweep's binding checks and the accept
/// path re-validate everything a take cannot prove.
#[derive(Clone, Copy)]
pub(super) struct RefreshInterest {
    pub(super) image: ImageIdentity,
    pub(super) attachment_slot: u32,
    pub(super) pid: u32,
}

/// The take-refresh interest queue with its per-pass creation budget,
/// always used under one mutex: an interest may be created only by
/// taking a unit (a fresh key below the headroom), so the count of
/// creatable interests per pass is bounded by construction and the
/// reservation funds exactly that bound. Re-requests of queued keys
/// and requeues take no unit (nothing new is created); shed and
/// minted interests consume no budget action (the budget counts
/// creations per pass and resets at the next reservation, so it
/// cannot leak).
pub(super) struct RefreshInterestQueue {
    pub(super) queued: BTreeMap<(u64, u64, u32), RefreshInterest>,
    pub(super) post_snapshot_creates: usize,
}

/// Every swap-take shed/refusal side counter: pending disclosure that
/// exactly one report must carry. LOOP RULE: a new pending-disclosure
/// counter goes HERE, and [`SemanticCapture::drain_pending_shed`]
/// destructures this struct exhaustively (no `..`), so a new field
/// breaks compilation in the drain until it is drained; the coverage
/// twin poses one unit per field through the same exhaustive
/// destructure, so it breaks too. Diagnostic cumulative counters
/// (additive reads, never drained — e.g. `refresh_ingress_refused`,
/// read by [`SemanticCapture::take_refresh_counts`]) stay OUTSIDE this
/// struct by design; moving one in would wrongly consume it.
pub(super) struct PendingShedSides {
    /// Refresh requests refused at ingress, pending disclosure as a
    /// typed shed gap: flushed into the next tick, cadence or stop
    /// report (swap-take, so exactly one report carries each refusal).
    pub(super) ingress_shed: AtomicU32,
}

/// Leaf units one cadence credit pays for in a memory or map stride
/// (runtime contract INV-2): a credit is one native call or at most
/// this many entries.
pub(super) const REFRESH_STRIDE: usize = crate::discovery::engine::GRAPH_STRIDE;

/// Most credits one cadence router observation may take: its join's
/// whole bounded work is paid up front, and a join costing more than
/// this is left to the tick's joined sweep (counted as deferred), so
/// every join the cadence keeps fits one ordinary pass.
pub(super) const REFRESH_ACCEPT_CREDITS: usize = 8 * REFRESH_STRIDE;

/// Position of a stepped cadence health read. The live read is a
/// continuity audit of several native reads (the ftrace switch, each
/// hook program's statistics, the sticky and fault cells); the cadence
/// runs it one read per credit, so the service window is checked
/// before every read. Program IDs and the miss growth seen so far ride
/// the walk until its last read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HealthWalk {
    pub(crate) step: u32,
    pub(crate) ids: [u32; 4],
    pub(crate) grew: bool,
    pub(crate) sticky: u64,
}

/// One stepped health read's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HealthStep {
    /// More reads remain; resume from the walk.
    More,
    /// The complete read: the fault and sticky cells.
    Read { fault: u64, sticky: u64 },
    /// A hook missed since the last tick audit: the tick's audit
    /// raises the era; the cadence applies nothing.
    Moved,
    /// A read or check failed (coverage latched as by the audit).
    Failed,
}

/// Position of a strided static-side walk over the Session's link
/// registry for one receipt slot: the next link, the next member slot
/// inside it, and the sides found so far. Meaningful only under the
/// attachment revision it was taken under.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SidesWalk {
    pub(crate) link: usize,
    pub(crate) offset: usize,
    pub(crate) entry: bool,
    pub(crate) ret: bool,
}

/// One static-side walk stride's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SidesStep {
    /// Both the entry and the return side cover the slot.
    Found,
    /// The registry ended without both sides.
    Missing,
    /// The stride ran out of units; resume from the walk.
    More,
}

/// A value with a revision that moves on every mutable borrow. The
/// cadence cursor keeps a scan it already paid for across a service
/// yield only while the router it was taken against is untouched:
/// any `&mut` use by a tick, a take or another entry moves the
/// revision, and the cursor withholds the stale result instead of
/// committing it. Shared reads leave the revision alone.
pub(super) struct Revised<T> {
    pub(super) value: T,
    pub(super) revision: u64,
}

impl<T> Revised<T> {
    pub(super) fn new(value: T) -> Self {
        Self { value, revision: 0 }
    }
    pub(super) fn revision(this: &Self) -> u64 {
        this.revision
    }
}

impl<T> std::ops::Deref for Revised<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> std::ops::DerefMut for Revised<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.revision = self.revision.wrapping_add(1);
        &mut self.value
    }
}

/// Take-refresh cadence telemetry (diagnostic only, counts only):
/// keys re-scanned, cursor yields that kept work for a later pass,
/// interests consumed without a scan or refused at ingress (a stale
/// key, a full or contended queue), work deferred to the next tick (a
/// moved health read, or a join too large for a cadence pass), and
/// paid-for progress a foreign change discarded (re-earned later).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TakeRefreshCounts {
    pub(crate) scans: u64,
    pub(crate) yields: u64,
    pub(crate) dropped: u64,
    pub(crate) deferred: u64,
    pub(crate) restarts: u64,
    /// Scans and checks of a process that ran past their time slice.
    pub(crate) late_reads: u64,
}

/// One take-refresh interest the cadence cursor holds between passes,
/// with the stage it resumes at. Owned by the cursor (not queued), so
/// a yield keeps it; a release requeues it.
pub(super) struct HeldRefresh {
    pub(super) key: (u64, u64, u32),
    pub(super) interest: RefreshInterest,
    pub(super) endpoint: Endpoint,
    pub(super) pin: Arc<PidPin>,
    /// The retained attachment proved current (descriptor readback and
    /// both static sides). An unproven attachment still re-observes
    /// for the router; it only withholds the receipt, as on the tick.
    pub(super) attached: bool,
    pub(super) stage: RefreshStage,
}

/// Resumable cadence stages after the pick (a memory lookup). Every
/// stage is one credit unit, debited before its native read, except
/// `Accept`, whose router join pays its whole bounded work up front.
/// Pre-scan progress carries the attachment revision it was proven
/// under; a scan result carries the router revision it was taken
/// against as well.
pub(super) enum RefreshStage {
    /// Stepped health read, accepted only as the unchanged steady state.
    PreAudit { walk: HealthWalk },
    /// DESCRIPTORS readback, one stride per credit.
    Readback { next: u32, session: u64 },
    /// Static-side walk, one stride per credit.
    Sides { walk: SidesWalk, session: u64 },
    /// Pidfd custody check.
    Custody { session: u64 },
    /// The bracket's first storage_null sample, before the scan.
    Bracket { session: u64 },
    /// One scan window, clamped to the service deadline.
    Scan {
        session: u64,
        storage_before: Option<u64>,
    },
    /// Stepped post-scan health read over the obtained result.
    PostAudit {
        scanned: Box<ScannedRefresh>,
        walk: HealthWalk,
    },
    /// The Q1(b) bracket's second storage_null sample, after the scan
    /// that supplied the epochs: it must equal the first.
    Storage(Box<ScannedRefresh>),
    /// Retained target and its file-identity check.
    Target(Box<ScannedRefresh>),
    /// Router observation and receipt.
    Accept(Box<ScannedRefresh>),
}

/// A cadence scan already paid for, with the authority it was taken
/// under.
pub(super) struct ScannedRefresh {
    pub(super) job: ScanJob,
    pub(super) fence: u64,
    pub(super) result: Result<ImageScanProof, ImageQueryRefusal>,
    pub(super) watched: Option<RetainedInventoryTarget>,
    /// The scan's storage_null counter: the pre-scan sample until the
    /// post-scan sample confirms it (the bracket).
    pub(super) storage: Option<u64>,
    pub(super) session: u64,
    pub(super) router: u64,
}

/// What one cadence stage left the cursor with.
pub(super) enum RefreshFlow {
    /// The stage completed; the next one runs if credit remains.
    Continue,
    /// The interest finished (accepted, refused, consumed or
    /// released): the cursor is idle again.
    Done,
    /// An up-front step needs more credit than remains: keep it.
    Yield,
}

/// How [`SemanticCapture::accept_scan_with`] treats the attachment and
/// the binding: the tick reads the retained attachment itself and may
/// rebind; the cadence passes a target it already checked and only
/// refreshes an existing current binding.
pub(super) enum AcceptMode {
    Tick,
    Refresh {
        watched: Option<Box<RetainedInventoryTarget>>,
    },
}

/// Outcome of one tick joined-sweep key scan. The cadence runs its
/// own staged equivalent (`refresh_stage`: custody, scan, post-scan
/// audit, storage sample, accept); a guard change here must be made
/// there deliberately too.
pub(super) enum JoinedScanOutcome {
    /// The key scanned (attempted): counted, accepted or
    /// refused into the report.
    Scanned,
    /// The key failed its guards: nothing scanned, nothing counted.
    Skipped,
    /// The capture exhausted on an impossible clock overflow:
    /// the caller breaks its sweep.
    Break,
}

impl ScanJob {
    pub(super) fn key(&self) -> (u64, u64, u32) {
        (
            self.image.task_cookie,
            self.image.exec_id,
            self.endpoint.file_slot,
        )
    }
}

/// Whether a fault move between two audits came only from hook-miss
/// raises: the raises counted (each won its own compare-and-swap) moved
/// the fault by exactly their number. Any other fault in the same window
/// (a BPF record overflow, a coverage raise) makes it an ordinary era.
pub(super) fn moved_only_by_miss_raises(
    raises_before: u64,
    raises: u64,
    fault_before: u64,
    fault: u64,
) -> bool {
    let won = raises.saturating_sub(raises_before);
    won != 0 && fault.checked_sub(fault_before) == Some(won)
}
