//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H9 operation/key delivery: the single S1 feed, joint replay and
//! key-use aggregation.
//!
//! One capture-owned feed per instance/era reduces each authorized
//! call exactly once. [`FeedMode`] is selected at registration before
//! the first semantic mutation: [`FeedMode::Joint`] stages H3-admitted
//! S1 payloads and replays them through the one [`EdgeSemantics`]
//! reducer as sealed H8 calls settle; [`FeedMode::S1Only`] reduces
//! directly and never stages. An incarnation selected S1Only at
//! registration never becomes Joint; one that left Joint through
//! fallback or loss resumes at its next clean point
//! ([`is_clean_point`]). An already-reduced call is never replayed.
//!
//! The original seal retains call-qualified settlement steps and frozen
//! effect spans. Effect emission and the exact admission head advance
//! independently under one bounded budget; only an actual End permits S1
//! replay. Actual bounded loss permits history disposal. The ordinary
//! Session Joint lane remains gated on assembled runtime acceptance.

use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
use crate::key_operation_projection::KEY_OP_ROW_CAPACITY;
use crate::semantics_edge::{
    EdgeSemantics, EffectOrigin, KeyReceipt, KeyRole, NoSink, OperationEffect, OperationId,
    OperationOutcome, OperationSink, SemanticCall,
};
#[cfg(test)]
use crate::semantics_objects::ObjectEffects;
#[cfg(test)]
use crate::semantics_objects::journal::H3EvidenceSource;
use crate::semantics_objects::journal::{
    BootstrapReceipt, H3DispositionEvidence, JournalGap, SealFailure, SealSuccess, SealedCall,
};
use crate::semantics_objects::{ObjectEffect, ObjectId, ObjectSemantics, SessionIncarnation};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;

/// At most 1,024 unsettled staged payloads per feed: one bound, two
/// enforcers — this per-feed ceiling mirrors the shared H8 ticket
/// space, and every staged byte charges to the shared [`StagingLedger`]
/// (no unaccounted duplicate pool, H9 §89). The N+1 admission
/// backpressures instead of staging.
pub(crate) const JOINT_STAGING_CAPACITY: usize =
    crate::semantics_objects::journal::MAX_UNSETTLED_STAGED;

/// Per-instance/era feed selection, chosen at registration before
/// the first semantic mutation (H9). A feed that leaves Joint
/// (fallback or loss) stays S1Only until its next clean point —
/// an operation init, login, or session open — where a feed that
/// still holds its birth receipt re-enters Joint for the new
/// segment. Already-reduced calls are never replayed either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FeedMode {
    /// Reduce directly; never stage, never replay. Selected at
    /// registration it is permanent; reached by fallback or loss
    /// with a retained receipt it lasts until the next clean point.
    S1Only,
    /// Stage H3-admitted payloads; replay each through the one
    /// reducer as its sealed call settles.
    Joint,
}

/// Which ending opened a feed's current degraded window: the
/// reason direct reductions count under until the next clean
/// point resumes Joint (see [`JointStaging::note_direct_reduction`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DegradedWindow {
    /// A proof-only or ordered fallback ended the segment.
    Fallback,
    /// Real loss ended the segment.
    Loss,
    /// The no-progress watchdog tripped: the lane is held for exit
    /// and no seal will settle anything again (never resumes).
    Watchdog,
}

/// Whether the frozen endpoint table proves `function` irrelevant
/// to key proof: info and session-state reads that are not key
/// operations and never count as not attributed.
fn proved_irrelevant(function: &str) -> bool {
    crate::kinds::function_id(function).and_then(crate::semantics_objects::journal::endpoint_class)
        == Some(crate::semantics_objects::journal::EndpointClass::ProvedIrrelevant)
}

/// Whether `function` starts a clean segment boundary at which a
/// degraded feed may resume attribution: an operation init (the
/// frozen descriptor's INITIALIZE transition), a login, or a
/// session open. Reads only the function name's frozen descriptor.
pub(crate) fn is_clean_point(function: &str) -> bool {
    use p11scope_ebpf_common::{lifecycle, transition};
    crate::kinds::descriptor(function).is_some_and(|descriptor| {
        descriptor.transition == transition::INITIALIZE
            || descriptor.lifecycle == lifecycle::LOGIN
            || descriptor.lifecycle == lifecycle::OPEN_SESSION
    })
}

/// Why one call was not staged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagingRefusal {
    /// The feed is S1Only (or degraded there): fresh calls reduce
    /// directly, never stage.
    NotJoint,
    /// Staging holds [`JOINT_STAGING_CAPACITY`] unsettled payloads:
    /// backpressure — attest nothing further until seals drain it.
    Full,
    /// The position is at or below the consumed frontier (or the
    /// staged tail): replaying an already-reduced call is forbidden.
    ReplayRefused,
    /// H8's frozen endpoint table cannot model this call (async
    /// completions, encapsulate, info calls): it can never settle,
    /// and ingesting it would taint the image. The driver reduces
    /// it S1Only-direct — the async-completion carve-out. Such
    /// operations row unknown-key (no receipt can exist for them).
    Unsealable,
}

/// How one seal advanced the staging.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealApplyOutcome {
    /// The seal settled exactly the staged head (function-verified,
    /// terminally bounded); it replayed once through the reducer.
    ReplayedOne,
    /// Nothing replayed: the seal settled zero calls, the head's
    /// terminal is still open, the legacy algorithm input is multicall,
    /// or the feed already left Joint. Staging is intact.
    Held,
    /// The seal settled exactly the staged head, but H3's resource
    /// pool refused the S1 growth (N14): live S1 invalidated with
    /// terminals teed (opens close as Unknown), the head disposed as
    /// history, the claim consumed. The feed stays Joint: later seals
    /// may still replay once budget frees.
    ResourceRefused,
}

/// Progress within the SAME retained original result and service budget.
/// Counts describe this slice; the feed's frontier owns once-only consumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealBatchProgress {
    Complete { replayed: usize, disposed: usize },
    Yielded { replayed: usize, disposed: usize },
    Held,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FailureBatchProgress {
    Complete(FailureApplyOutcome),
    /// An already-S1Only history consumed the authenticated original spans
    /// and any required loss invalidation, without replay or mode reentry.
    NegativeDelivered(crate::semantics_objects::journal::joint_audit::NegativeDelivered),
    Yielded,
    Held,
}

/// How one seal failure advanced the staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureApplyOutcome {
    /// Transient refusal: staging kept, a later seal may proceed.
    /// The reducer and mode are untouched.
    Retried,
    /// Proof-only refusal with an explicit complete H3 stream: the
    /// retained calls replayed once in original order through
    /// ordinary S1, then the feed continued S1Only.
    FellBack { replayed: usize },
    /// Real loss (or H3's own loss barrier): live operation
    /// authority invalidated first, then each retained payload
    /// disposed once as history-only. The feed degraded to S1Only.
    Degraded { disposed: usize },
    /// Proof-only refusal without a complete H3 stream: journal
    /// silence (or pending work below the watermark) never triggers
    /// the fallback. Staging is intact.
    HeldForCompleteness,
    /// Legacy algorithm-only input for a feed that already left Joint.
    /// Production affecting negatives require typed actual delivery instead.
    #[cfg(test)]
    Ignored,
}

/// H9's disposition of one seal failure. Exhaustive on purpose: a new
/// [`JournalGap`] must decide here, never default silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealFailureDisposition {
    /// Real loss: fault, malformed/discarded records, H3 loss or H0
    /// exhaustion. Invalidate live authority, dispose history-only.
    HistoryLoss,
    /// Proof-only refusal: object authority ended, the H3 CALL stream
    /// itself unimplicated. Fall back iff H3 completeness is explicit.
    Fallback,
    /// Transient: H3 pending, bound not ready, or a caller-side
    /// frontier regression. Keep staging, retry on a later seal.
    Retry,
}

/// Whether a feed whose segment ended with this gap may resume
/// Joint at its next clean point. Record-level and proof-only
/// endings are segment-local: fresh seals can prove a later
/// segment. Endings that name the authority itself — a tainted or
/// ended domain/image, a mismatched or invalidated birth, a
/// stopped adapter, or a faulted journal — have no clean point on
/// this feed; only a new birth (a new feed) can attribute again.
pub(crate) fn segment_resumable_after(gap: JournalGap) -> bool {
    use JournalGap::*;
    !matches!(
        gap,
        DomainTainted
            | ImageTainted
            | DomainEnded
            | AdapterInvalidated
            | Stopped
            | BootstrapMismatch
            | FaultChanged
            | FaultUnreadable
            | FaultSaturated
    )
}

/// Map one seal gap to its H9 disposition.
pub(crate) fn disposition_of(gap: JournalGap) -> SealFailureDisposition {
    use JournalGap::*;
    use SealFailureDisposition::*;
    match gap {
        FaultChanged | FaultUnreadable | FaultSaturated | Malformed | CounterUnprovable
        | H3Loss | H3Exhausted | Discarded | PregrantNonAdmission | PregrantRawLoss => HistoryLoss,
        H3Pending | BoundNotReady | FrontierRegression => Retry,
        ModelRefused | BootstrapMismatch | ClosureStale | DomainTainted | ImageTainted
        | DomainEnded | AdapterInvalidated | Stopped | DrainMismatch | CutExhausted
        | ResourceUnavailable | ClaimUnmatched | IngestBreakLoss => Fallback,
    }
}

/// One staged H3-admitted call: its proved S1 payload, the
/// registry-supplied origin, and its H0 ordinal (replay order,
/// frontier and fallback-coverage checks).
struct StagedCall {
    facts: SemanticCall,
    origin: EffectOrigin,
    position: u64,
    resource_native: Option<crate::attach::capture::NativeDomainId>,
    resource_origin: Option<crate::semantics_objects::journal::StagedResourceOrigin>,
    /// Retained from the actual collected END, never reconstructed from S1
    /// shape. It lets the owner dispose the exact completed H8 row in O(log N).
    original_invocation: Option<(u64, u64)>,
}

impl StagedCall {
    /// Duplicate bytes charged to the shared ledger: the entry plus
    /// both function-name heaps (facts and origin carry separate
    /// copies). Capacities bound the heaps from above.
    fn charged_bytes(&self) -> u64 {
        size_of::<Self>() as u64
            + self.facts.function.capacity() as u64
            + self.origin.function.capacity() as u64
    }

    fn release(self, ledger: &mut crate::semantics_objects::journal::StagingLedger) {
        let (native, position, bytes) = (self.resource_native, self.position, self.charged_bytes());
        drop(self);
        match native {
            Some(native) => ledger.release_collected(native, position),
            None => ledger.release(position, bytes),
        }
    }
}

/// The Joint replay adapter (H9): the staging FIFO plus the consumed
/// frontier. The H8 adapter/model and the reducer stay owner-held;
/// each quantum borrows them.
pub(crate) struct JointStaging {
    mode: FeedMode,
    /// Immutable selection for this per-era feed; delivery never rebinds it.
    selected_receipt: Option<BootstrapReceipt>,
    staged: VecDeque<StagedCall>,
    /// Highest consumed H0 position (replayed or disposed): staging
    /// at or below it is a forbidden replay.
    frontier: u64,
    /// Observability only. C2 consumes admission identity through frontier,
    /// so replay needs no retained ticket set or FIFO allocation. Each real
    /// seal names its exact admitted invocation, every live head is strictly
    /// above frontier, and a redeemed/disposed admission stays at or below
    /// frontier. Namespace selection is checked before this comparison.
    redeemed: u64,
    reduced: u64,
    history_disposed: u64,
    /// Disposed-history count at the last clean resume: the
    /// `authority_lost` latch compares the current count against
    /// this baseline, so a clean resume clears it while the counter
    /// above keeps counting every disposal. Never reset.
    history_disposed_baseline: u64,
    /// Staged calls replayed S1-direct by a fallback (ordered or
    /// proof-only): they keep their S1 counts but no per-key row can
    /// be proved for them, so the projection counts them as not
    /// attributed (`proof_refused_fallback`).
    fallback_replayed: u64,
    /// Affecting calls the frozen endpoint table cannot seal
    /// (negative-only or unclassified), reduced S1-direct: counted
    /// as not attributed (`unmodelled_call_shape`).
    /// Proved-irrelevant calls are not key operations and never
    /// count here.
    unsealable_direct: u64,
    /// Direct reductions on a feed registered without a witnessed
    /// birth (attach after start, or the birth race): counted as
    /// not attributed (`started_before_attach`). The registry
    /// notes each one; the feed itself never sees the call.
    pre_attach_direct: u64,
    /// Direct reductions in the degraded window after a fallback
    /// ended a segment, before its next clean point: counted as
    /// not attributed under that segment's reason
    /// (`proof_refused_fallback`).
    degraded_fallback_direct: u64,
    /// Direct reductions in the degraded window after real loss
    /// ended a segment, before its next clean point: counted as
    /// not attributed under that segment's reason (`record_lost`).
    degraded_loss_direct: u64,
    /// The ending that opened the current degraded window, if a
    /// segment has ended and not yet resumed. Cleared on resume.
    degraded_window: Option<DegradedWindow>,
    /// Staged calls taken out at the no-progress watchdog trip,
    /// plus later direct key calls in the watchdog window: each
    /// counted once as not attributed (`watchdog_no_progress`).
    /// Taken out history-only — never reduced, never replayed.
    watchdog_unsealed: u64,
    /// True once the watchdog trip has been noted for this feed:
    /// the take-out above runs exactly once.
    watchdog_tripped: bool,
    correlation_refusals: u64,
    /// True while the current segment ended in real loss (not
    /// proof-only refusal): the projection reports `authority_lost`,
    /// never a silent empty success. Cleared on clean resume.
    degraded_loss: bool,
    /// True while the current segment ended in proof-only refusal
    /// replayed through ordinary S1: the projection reports
    /// `proof_refused_fallback`. Cleared on clean resume.
    fell_back: bool,
    /// Whether the segment that just ended permits a clean-point
    /// resume (see [`segment_resumable_after`]); ordered fallbacks
    /// always permit it. Cleared on resume.
    segment_resumable: bool,
    /// The running-maximum void fence recorded across endings (see
    /// [`Self::record_fence`]): every void's fence joins it, fenceless
    /// endings never lower it. A retained receipt cut below it never
    /// resumes Joint (see [`Self::resume_joint`]); cleared on resume.
    segment_fence: Option<u64>,
    /// The fence last disclosed as deferring a below-fence resume
    /// (I2): the per-feed reason fires once per recorded fence and a
    /// new void re-arms it. Cleared on resume.
    resume_deferral_disclosed: Option<u64>,
    /// Ledger releases pended by a ledger-less ordered fallback
    /// (C4): flushed on the next ledger contact. One fallback drains
    /// staging, and re-staging after a clean-point resume flushes
    /// first, so one segment's worth is ever pended: bounded by
    /// [`JOINT_STAGING_CAPACITY`].
    pending_releases: Vec<(Option<crate::attach::capture::NativeDomainId>, u64, u64)>,
    /// Test-only staged-queue read counter: every budgeted-disposal
    /// peek/pop of the staged queue. Incremented at the actual access
    /// so per-poll `reads <= spent` assertions observe real reads.
    #[cfg(test)]
    test_feed_reads: std::cell::Cell<usize>,
    /// True while the current Joint segment is a reseed arm
    /// ([`Self::try_reselect_joint`]): only reseeded segments take
    /// part in the stuck liveness backstop below. Set on reseed,
    /// cleared when the segment ends or degrades.
    reseeded_segment: bool,
    /// Consecutive stuck passes (within
    /// [`RESEED_STUCK_STREAK_GAP_NS`]) on the current reseeded
    /// segment; the streak degrades at
    /// [`RESEED_STUCK_DEGRADE_STREAK`]. Meaningful only while
    /// `reseeded_segment` holds.
    reseeded_stuck_streak: u8,
    /// The last stuck pass's clock (ns), for streak chaining.
    reseeded_last_stuck_ns: u64,
    /// Quanta left before this feed may reseed again after a stuck
    /// degrade; ticked once per quantum by
    /// [`Self::tick_reseed_cooldown`]. Zero means no cooldown.
    reseeded_cooldown: u32,
    /// A stuck-degrade barred fresh-proof reseeds until the next void
    /// opens a new era. Same-proof F6 retries are untouched (they
    /// cannot reseed: same proof on a destroyed segment refuses, on
    /// a voided one the void already cleared this); but a fresh
    /// incarnation must not pile a new segment onto audits that just
    /// proved stuck — seen live, such a reseed re-arms the stuck
    /// session and spends the lane's interruption budget. A void
    /// delivery clears it ([`Self::record_fence`]), and so does fresh
    /// proof of health: a served cooldown plus a clean session health
    /// window ([`Self::lift_settled_stuck_bar`]).
    fresh_reseed_barred: bool,
    /// H0 position of the staged head at the last
    /// [`Self::tick_backlog_stuck`]: a changed head is flowing
    /// progress and resets the streak below.
    backlog_head_position: Option<u64>,
    /// Consecutive Births phases the current staged head sat
    /// unconsumed; past [`BACKLOG_HEAD_STUCK_TTL_PASSES`] on a
    /// birth-blocked feed the registry expires it with a named
    /// gap. Drained staging and flowing heads reset it.
    backlog_head_stuck_passes: u32,
}

/// One charged staged-queue peek: `Yield` (no credit: retry with
/// fresh credit, nothing read), `Empty` (empty queue, unit consumed),
/// or the retained head facts (cloned: the head stays staged).
pub(crate) enum StagedPeek {
    Yield,
    Empty,
    Head {
        position: u64,
        native: Option<crate::attach::capture::NativeDomainId>,
        facts: SemanticCall,
        origin: EffectOrigin,
    },
}

/// One charged staged-queue pop: the head's facts, origin and
/// position (the release cursor was built from the peeked native
/// domain handle at selection).
pub(crate) struct PoppedHead {
    facts: SemanticCall,
    origin: EffectOrigin,
    position: u64,
}

/// Stuck passes at most this far apart (ns) chain into one streak;
/// a longer gap breaks it. Fifteen seconds is 2.5 audit no-progress
/// periods (the 6 s trip horizon): trip-paced stuck abandons chain
/// and degrade, while minute-scattered transients across healthy
/// work never accumulate. (Was one 2 s pass period; live, trip-paced
/// stuck broke every streak, staged forever, and died on the re-arm
/// bound. The duty bound below is unchanged: it counts streak
/// length, not gap width.)
pub(crate) const RESEED_STUCK_STREAK_GAP_NS: u64 = 15_000_000_000;

/// Consecutive stuck passes that degrade a reseeded segment back to
/// S1 (see [`JointStaging::note_reseeded_stuck_pass`]).
pub(crate) const RESEED_STUCK_DEGRADE_STREAK: u8 = 4;

/// Quanta a stuck-degraded feed waits before it may reseed again.
/// Worst-case re-arm duty per stuck episode is
/// `RESEED_STUCK_DEGRADE_STREAK / (RESEED_STUCK_DEGRADE_STREAK +
/// RESEED_COOLDOWN_PASSES)` = 4/24 of passes, about 9 re-arms per
/// 120 s — far under the lane-stop bound (32 per 120 s), so one
/// reseed can never wedge the lane by itself; the cooldown also
/// lets back-pressured pools drain before the retry re-arms.
pub(crate) const RESEED_COOLDOWN_PASSES: u32 = 20;

/// Clean passes a session must publish after its last stuck-session
/// abandon before any reseed may arm into it again (the registry's
/// health gate; first-time arms never wait). Three passes cover one
/// full 6 s wedge horizon at the documented ~2 s pass cadence, so a
/// reseed arms only after the session survives a whole no-progress
/// horizon without abandoning: the live kill armed ~2 s after its
/// abandon, inside this window. A refused reseed stays S1Only with
/// its health gap named and retries from the next fresh proof.
pub(crate) const RESEED_HEALTH_CLEAN_PASSES: u32 = 3;

/// Births phases one staged head may sit unconsumed while every
/// birth arm stands closed before the registry expires it with a
/// named gap (r9 shape B: a resumable fallback feed whose backlog
/// seals never drain holds upgrade, reseed and doomed-awaiting
/// closed forever, so fresh births refuse Capacity for the rest
/// of the run). Twenty passes match the stuck-degrade cooldown
/// scale (~40 s at the documented ~2 s cadence): healthy heads
/// seal within a pass or two and self-healing void episodes
/// recover inside a handful of passes, while a truly wedged
/// backlog holds the same head for hundreds of passes. Flowing
/// heads (or an open arm) never trip this: only a stuck head on
/// a birth-blocked feed expires, one head per pass, each counted.
pub(crate) const BACKLOG_HEAD_STUCK_TTL_PASSES: u32 = 20;

impl std::fmt::Debug for JointStaging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JointStaging")
            .field("mode", &self.mode)
            .field("staged", &self.staged.len())
            .field("redeemed", &self.redeemed)
            .field("reduced", &self.reduced)
            .field("history_disposed", &self.history_disposed)
            .field("correlation_refusals", &self.correlation_refusals)
            .field("degraded_loss", &self.degraded_loss)
            .field("fell_back", &self.fell_back)
            .field("pending_releases", &self.pending_releases.len())
            .finish_non_exhaustive()
    }
}

/// Why a reseed receipt cannot start a new Joint segment (see
/// [`JointStaging::try_reselect_joint`]): the caller names the actual
/// blocker instead of dropping the birth silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReselectRefusal {
    /// No ended segment to reseed (no receipt, not degraded, still
    /// staging, or watchdog-tripped).
    NoSegment,
    /// Another feed's receipt (wrong key, never this feed).
    ForeignReceipt,
    /// The ended segment's proof is destroyed (a fallback the base
    /// marks non-resumable: tainted, ended, stopped, invalidated,
    /// mismatched): the same proof could never audit again, so
    /// arming it would stage into a stuck session. Only a
    /// superseding fresh incarnation (new proof) may reseed.
    SegmentUnresumable,
    /// No cut progress over the old receipt.
    NoProgress,
    /// Below the recorded void fence (would certify voided history).
    BelowFence,
    /// A fresh proof must not reseed onto audits that stuck-degraded
    /// without an intervening void: it would re-arm the stuck
    /// session. S1 rides it out; the next void lifts the bar.
    StuckBarred,
}

impl JointStaging {
    /// Select S1Only at registration: no receipt, no staging, no
    /// bootstrap-wait queue. Permanent once the instance has returned
    /// a call; an untouched feed may still select Joint once
    /// ([`Self::upgrade_to_joint`]).
    pub(crate) fn select_s1_only() -> Self {
        Self {
            mode: FeedMode::S1Only,
            selected_receipt: None,
            staged: VecDeque::new(),
            frontier: 0,
            redeemed: 0,
            reduced: 0,
            history_disposed: 0,
            history_disposed_baseline: 0,
            fallback_replayed: 0,
            unsealable_direct: 0,
            pre_attach_direct: 0,
            degraded_fallback_direct: 0,
            degraded_loss_direct: 0,
            degraded_window: None,
            watchdog_unsealed: 0,
            watchdog_tripped: false,
            correlation_refusals: 0,
            degraded_loss: false,
            fell_back: false,
            segment_resumable: false,
            segment_fence: None,
            resume_deferral_disclosed: None,
            pending_releases: Vec::new(),
            #[cfg(test)]
            test_feed_reads: std::cell::Cell::new(0),
            reseeded_segment: false,
            reseeded_stuck_streak: 0,
            reseeded_last_stuck_ns: 0,
            reseeded_cooldown: 0,
            fresh_reseed_barred: false,
            backlog_head_position: None,
            backlog_head_stuck_passes: 0,
        }
    }

    /// Select Joint at registration: only with the current H8
    /// birth/closure receipt already present. Without it, S1Only
    /// immediately — never a bootstrap-wait queue. A pristine
    /// never-Joint feed may still upgrade once on a retry birth's
    /// valid receipt ([`Self::upgrade_to_joint`]); refused, fallen
    /// back, degraded and tripped feeds never do. The receipt
    /// evidences selection only; every seal still verifies birth
    /// independently.
    pub(crate) fn select_joint(receipt: Option<&BootstrapReceipt>) -> Self {
        let mut staging = Self::select_s1_only();
        if let Some(receipt) = receipt {
            staging.mode = FeedMode::Joint;
            staging.selected_receipt = Some(*receipt);
        }
        staging
    }

    /// Test-only Joint feed without a selection receipt: the disposal
    /// twins' feed shape for registry-seam tests outside this module
    /// (disposal drains staged heads without consulting receipts).
    #[cfg(test)]
    pub(crate) fn select_joint_for_test() -> Self {
        let mut staging = Self::select_s1_only();
        staging.mode = FeedMode::Joint;
        staging
    }

    /// The original selection remains retained even after a feed degrades.
    /// A later broad loss may still invalidate this incarnation's history.
    pub(crate) fn selected_receipt(&self) -> Option<&BootstrapReceipt> {
        self.selected_receipt.as_ref()
    }

    pub(crate) fn accepts_seal(&self, seal: &SealSuccess) -> bool {
        self.selected_receipt.as_ref().map(BootstrapReceipt::domain) == Some(seal.prefix.domain())
    }

    pub(crate) fn accepts_failure(&self, failure: &SealFailure) -> bool {
        self.selected_receipt
            .as_ref()
            .is_some_and(|receipt| failure.affects_domain(receipt.domain()))
    }

    pub(crate) fn mode(&self) -> FeedMode {
        self.mode
    }

    /// Consumed-H0-position frontier for replay tests.
    #[cfg(test)]
    pub(crate) fn frontier_for_test(&self) -> u64 {
        self.frontier
    }

    /// Stuck-bar flag for bar tests.
    #[cfg(test)]
    pub(crate) fn fresh_reseed_barred_for_test(&self) -> bool {
        self.fresh_reseed_barred
    }

    /// Recorded void fence for fence tests.
    #[cfg(test)]
    pub(crate) fn segment_fence_for_test(&self) -> Option<u64> {
        self.segment_fence
    }

    /// Record a void fence for re-arm tests (running maximum, like
    /// frame delivery does for a later void on a degraded feed).
    #[cfg(test)]
    pub(crate) fn record_fence_for_test(&mut self, fence: Option<u64>) {
        self.record_fence(fence);
    }

    /// Pose a feed mode for tests. Production flows never stage onto
    /// an S1Only feed ("S1Only never owns a staged suffix"), so the
    /// reseed twin poses Joint to stage a remainder, then poses
    /// S1Only back to pin the drained-staging arm alone.
    #[cfg(test)]
    pub(crate) fn pose_mode_for_test(&mut self, mode: FeedMode) {
        self.mode = mode;
    }

    /// Re-enter Joint at a clean point after a fallback or loss
    /// ended the previous segment. Only a feed that was selected
    /// Joint at registration (retained receipt), actually left it,
    /// and holds no staged remainder may resume — and never onto a
    /// receipt cut below the recorded segment fence (see
    /// [`Self::receipt_below_recorded_fence`]). A clean resume clears
    /// the loss/fallback latches and baselines disposed history:
    /// current tracking is healthy again, so the reason clears, while
    /// the retained counters keep counting the closed segment beside
    /// it. Returns whether the mode changed.
    pub(crate) fn resume_joint(&mut self) -> bool {
        if self.mode == FeedMode::S1Only
            && !self.watchdog_tripped
            && self.selected_receipt.is_some()
            && self.segment_resumable
            && self.staged.is_empty()
            && !self.receipt_below_recorded_fence()
        {
            self.mode = FeedMode::Joint;
            self.segment_resumable = false;
            self.segment_fence = None;
            self.resume_deferral_disclosed = None;
            self.degraded_window = None;
            self.degraded_loss = false;
            self.fell_back = false;
            self.history_disposed_baseline = self.history_disposed;
            true
        } else {
            false
        }
    }

    /// Whether the retained receipt cuts below the recorded segment
    /// fence: such a receipt can never seal again (the seal and
    /// attestation checks refuse it), so resuming onto it would only
    /// end the next segment as `BootstrapMismatch`. Only a fresh
    /// receipt at or above the fence (re-selection) resumes.
    fn receipt_below_recorded_fence(&self) -> bool {
        self.selected_receipt.as_ref().is_some_and(|receipt| {
            self.segment_fence
                .is_some_and(|fence| receipt.birth_cut() < fence)
        })
    }

    /// Take the below-fence deferral for disclosure (I2): true once per
    /// recorded fence while the retained receipt cuts below it, so the
    /// Task-1→3 interim (a voided but resumable feed that can only wait
    /// for re-selection) names one counted per-feed reason instead of
    /// refusing silently. Only a resumable segment defers — a
    /// never-resumable ending already names its own seal gap, and
    /// calling its refusal "deferred" would promise a re-selection
    /// that cannot land before Task 3. A new void re-arms it; a clean
    /// resume clears it.
    pub(crate) fn take_below_fence_deferral(&mut self) -> bool {
        if self.segment_resumable
            && self.receipt_below_recorded_fence()
            && self.resume_deferral_disclosed != self.segment_fence
        {
            self.resume_deferral_disclosed = self.segment_fence;
            true
        } else {
            false
        }
    }

    /// Whether a later birth may still select Joint for this feed: it
    /// was registered S1Only only because its sighting pass carried no
    /// birth, and nothing has touched it since (no selection, segment,
    /// fallback, loss or trip history, nothing staged, nothing
    /// reduced, no pre-birth direct call). The registry also requires
    /// that the instance never returned a call.
    pub(crate) fn upgrade_eligible(&self) -> bool {
        self.upgrade_block().is_none()
    }

    /// Why a late Joint selection is refused (`None`: eligible), as a
    /// gap reason: calls the feed already carried, or its own
    /// fallback, loss or trip history.
    pub(crate) fn upgrade_block(&self) -> Option<&'static str> {
        if self.mode != FeedMode::S1Only || self.selected_receipt.is_some() {
            Some("joint_birth_feed_selected")
        } else if !self.staged.is_empty() || self.reduced != 0 || self.pre_attach_direct != 0 {
            Some("joint_birth_after_calls")
        } else if self.fell_back || self.degraded_loss || self.watchdog_tripped {
            Some("joint_birth_feed_degraded")
        } else {
            None
        }
    }

    /// Select Joint late for an untouched S1Only feed, exactly as
    /// [`Self::select_joint`] would have at registration: the replay
    /// frontier is left alone (it counts H0 positions; a birth cut
    /// counts journal consumption and is verified by every seal).
    /// There is no pre-birth call to fence: the feed never saw one.
    /// One-shot: the retained receipt makes a second upgrade refuse.
    /// Returns whether the mode changed.
    pub(crate) fn upgrade_to_joint(
        &mut self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> bool {
        if !self.upgrade_eligible() {
            return false;
        }
        self.mode = FeedMode::Joint;
        self.selected_receipt = Some(*receipt);
        true
    }

    /// Whether this degraded feed may reseed onto a fresh receipt: it
    /// ended a Joint segment (fallback or loss, fenced or not), still
    /// holds its old receipt, drained its staging, never tripped the
    /// watchdog, and serves no stuck-degrade cooldown. The fresh
    /// receipt itself (same incarnation, cut above the old cut and
    /// at/above the recorded fence) is checked at
    /// [`Self::reselect_joint`]; this gate needs no receipt.
    pub(crate) fn reseed_eligible(&self) -> bool {
        self.mode == FeedMode::S1Only
            && self.selected_receipt.is_some()
            && self.degraded_window.is_some()
            && self.staged.is_empty()
            && !self.watchdog_tripped
            && self.reseeded_cooldown == 0
    }

    /// Whether this fallback-doomed feed awaits a mint although its
    /// staging never drained: S1Only with its ended receipt, a
    /// non-resumable fallback window, no watchdog trip, no cooldown,
    /// no stuck bar — [`Self::reseed_eligible`] minus drained
    /// staging. Seals never cover a receiptless feed, so its staging
    /// cannot drain by sealing; without this arm the reseed queue,
    /// the doom probe and the reserve bypass all strand it once the
    /// fence backlog refills, and offers stop with no recovery (the
    /// joint wedge). Barred feeds wait for their void/health lift,
    /// not offers, so they never qualify here. The reseed that
    /// follows disposes the staged backlog first, counted under the
    /// segment's reason (see [`Self::dispose_doomed_staged_for_reseed`]).
    pub(crate) fn reseed_doomed_awaiting(&self) -> bool {
        self.mode == FeedMode::S1Only
            && self.selected_receipt.is_some()
            && matches!(self.degraded_window, Some(DegradedWindow::Fallback))
            && !self.segment_resumable
            && !self.staged.is_empty()
            && !self.watchdog_tripped
            && self.reseeded_cooldown == 0
            && !self.fresh_reseed_barred
    }

    /// Dispose every staged call of a doomed-awaiting feed as S1-direct
    /// under its segment's reason, ahead of the reseed about to
    /// install: the fallback-doomed segment will never seal them (no
    /// receipt, no coverage), and the reseed must not inherit them.
    /// Mirrors the watchdog trip's disposal (pop all, release each
    /// ledger charge, advance the frontier, count each once) but
    /// counts under the segment's degraded reason (fallback-direct)
    /// instead of the watchdog, and latches nothing: the feed
    /// reseeds immediately after. Returns the disposed count.
    pub(crate) fn dispose_doomed_staged_for_reseed(&mut self) -> u64 {
        let mut disposed = 0u64;
        while let Some(head) = self.staged.pop_front() {
            let bytes = head.charged_bytes();
            let (position, native) = (head.position, head.resource_native);
            let function = head.facts.function.clone();
            drop(head);
            self.release_or_pend(None, position, bytes, native);
            self.frontier = self.frontier.max(position);
            self.note_direct_reduction(&function);
            disposed = disposed.saturating_add(1);
        }
        disposed
    }

    /// Note one stuck pass on a reseeded segment (the commit lane
    /// re-armed with this feed's staged calls unsettled): streaks
    /// within [`RESEED_STUCK_STREAK_GAP_NS`] chain, longer gaps
    /// restart at one. At [`RESEED_STUCK_DEGRADE_STREAK`] the
    /// segment degrades to S1 (loss, non-resumable: its proof made
    /// no progress) with a [`RESEED_COOLDOWN_PASSES`]-quantum
    /// cooldown, and the caller names the degrade. Pristine feeds
    /// never take part. Returns whether this note degraded.
    pub(crate) fn note_reseeded_stuck_pass(&mut self, now_ns: u64) -> bool {
        if !self.reseeded_segment {
            return false;
        }
        if self.reseeded_stuck_streak > 0 && now_ns == self.reseeded_last_stuck_ns {
            return false;
        }
        if now_ns.saturating_sub(self.reseeded_last_stuck_ns) <= RESEED_STUCK_STREAK_GAP_NS {
            self.reseeded_stuck_streak = self.reseeded_stuck_streak.saturating_add(1);
        } else {
            self.reseeded_stuck_streak = 1;
        }
        self.reseeded_last_stuck_ns = now_ns;
        if self.reseeded_stuck_streak < RESEED_STUCK_DEGRADE_STREAK {
            return false;
        }
        self.close_segment(true, false, None);
        self.reseeded_cooldown = RESEED_COOLDOWN_PASSES;
        self.fresh_reseed_barred = true;
        true
    }

    /// Tick one quantum off the stuck-degrade cooldown, if any.
    pub(crate) fn tick_reseed_cooldown(&mut self) {
        self.reseeded_cooldown = self.reseeded_cooldown.saturating_sub(1);
    }

    /// Tick one Births phase of backlog-head stuck time: drained
    /// staging and a changed head reset the streak (flowing heads
    /// are progress), while the same head still staged marches
    /// toward [`BACKLOG_HEAD_STUCK_TTL_PASSES`], past which the
    /// registry expires it with a named gap — but only while
    /// every birth arm stands closed (see
    /// [`crate::discovery::caller_registry::CallerRegistry::tick_reseed_cooldowns`]).
    pub(crate) fn tick_backlog_stuck(&mut self) {
        match self.staged.front().map(|head| head.position) {
            None => {
                self.backlog_head_position = None;
                self.backlog_head_stuck_passes = 0;
            }
            Some(position) if Some(position) != self.backlog_head_position => {
                self.backlog_head_position = Some(position);
                self.backlog_head_stuck_passes = 0;
            }
            _ => {
                self.backlog_head_stuck_passes = self.backlog_head_stuck_passes.saturating_add(1);
            }
        }
    }

    /// Consecutive Births phases the current staged head sat
    /// unconsumed (see [`Self::tick_backlog_stuck`]).
    pub(crate) fn backlog_head_stuck(&self) -> u32 {
        self.backlog_head_stuck_passes
    }

    /// Expire one stale backlog head past its TTL: pop it
    /// history-only (never reduced, never replayed — mirrors the
    /// watchdog trip's disposal), advance the frontier past it,
    /// and count it as disposed history. Returns the head's
    /// position and stuck age for the named gap row, or `None`
    /// when the head is still within its TTL (or staging
    /// drained). The next head inherits a fresh TTL: the tick's
    /// change detection resets the streak on the new position.
    pub(crate) fn take_expired_backlog_head(&mut self) -> Option<(u64, u32)> {
        if self.backlog_head_stuck_passes <= BACKLOG_HEAD_STUCK_TTL_PASSES {
            return None;
        }
        let head = self.staged.pop_front()?;
        let (position, bytes, native) = (head.position, head.charged_bytes(), head.resource_native);
        drop(head);
        self.release_or_pend(None, position, bytes, native);
        self.frontier = self.frontier.max(position);
        self.history_disposed = self.history_disposed.saturating_add(1);
        Some((position, self.backlog_head_stuck_passes))
    }

    /// Lift the stuck bar on fresh proof of health, without waiting for
    /// a void (owner rule: recover from fresh proof and continue): once
    /// the stuck-degrade cooldown is served and the session has
    /// published a full health window since its last stuck-session
    /// abandon, the audits that proved stuck have since proved
    /// auditable again, so a fresh incarnation may reseed. Live, a feed
    /// stuck-degraded after a busy-host void stayed barred for the rest
    /// of the run (no later void reached the S1Only feed) and refused
    /// every later fresh birth as stuck-barred. The duty bound is unchanged: each stuck
    /// episode still costs at most [`RESEED_STUCK_DEGRADE_STREAK`]
    /// passes plus a [`RESEED_COOLDOWN_PASSES`]-quantum cooldown, and the
    /// health gate keeps every reseed out of an unhealthy window.
    /// Returns whether this call lifted the bar.
    pub(crate) fn lift_settled_stuck_bar(&mut self, session_healthy: bool) -> bool {
        if self.fresh_reseed_barred && self.reseeded_cooldown == 0 && session_healthy {
            self.fresh_reseed_barred = false;
            true
        } else {
            false
        }
    }

    /// Whether a Births-phase tick could change this feed: a live
    /// cooldown to serve, a stuck bar to lift (kept queued even
    /// while the session is unhealthy, so the flip healthy lifts
    /// it with no re-queue hook), staged heads to track, or
    /// backlog-track residue to clear. When false the whole
    /// per-feed tick body (both tick fns, the bar lift and the
    /// backlog-head backstop) is a proven no-op: the cooldown
    /// saturates at zero, the lift's gate is closed, the
    /// backlog tracker rewrites its cleared state, and the
    /// backstop's stuck age reads zero. The registry's tick
    /// drain consults this instead of scanning: kindling
    /// transitions queue the feed, each pass drains at most
    /// 64 queued feeds, and a tick that proves boring drops the
    /// feed until the next kindling.
    /// (`reseeded_stuck_streak` is transition-maintained — no
    /// tick fn reads or writes it — so it is not a leg here.)
    pub(crate) fn needs_tick(&self) -> bool {
        self.reseeded_cooldown > 0
            || self.fresh_reseed_barred
            || !self.staged.is_empty()
            || self.backlog_head_stuck_passes > 0
            || self.backlog_head_position.is_some()
    }

    /// Reseed a voided feed onto a fresh birth receipt at or above its
    /// recorded fence (Task 3 re-selection): the old below-fence receipt
    /// never resumes, but a fresh receipt for the same incarnation with
    /// a strictly newer cut starts a new Joint segment. A fresh
    /// incarnation's domain reseeds too when its proof supersedes the
    /// old proof (same binding, strictly newer incarnation): the
    /// adapter minted it only because the old incarnation is dead and
    /// void-fenced, and its birth was attested at/above the fence. A
    /// sibling instance's receipt never reseeds (another router or
    /// caller names another feed). Only a feed that ended a segment
    /// (fallback or loss), drained its staging, and never tripped may
    /// reseed — and never onto a foreign receipt (wrong-key), a cut
    /// at/below the old cut (no progress), or a cut below the recorded
    /// fence (would certify voided history). A proof-destroyed segment
    /// (fallback plus non-resumable) never reseeds onto the same proof:
    /// its seals would fall back forever, so the armed segment could
    /// never audit and would stage into a stuck session until the lane
    /// stops; loss endings (even fault-epoch loss, whose fresh receipt
    /// carries the new epoch) and transient ordered fallbacks still
    /// reseed, as does any superseding fresh incarnation. A clean
    /// reseed clears the loss/fallback latches and baselines disposed
    /// history like [`Self::resume_joint`]: the closed segment stays
    /// counted, new disposal latches again. Returns whether the mode
    /// changed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reselect_joint(
        &mut self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> bool {
        self.try_reselect_joint(receipt).is_ok()
    }

    /// [`Self::reselect_joint`] with the refusal cause for gap naming.
    /// Whether the drain would refuse a reseed onto this feed as
    /// segment-unresumable for a birth carrying this proof: a
    /// fallback-closed proof-destroyed segment with the same domain
    /// lineage. The birth association consults this before native
    /// consume so drain-doomed births refuse early instead of
    /// installing grants and retaining witnesses no staging can ever
    /// consume. Mirrors [`Self::try_reselect_joint`]'s segment gate
    /// exactly (same inputs, same verdict): superseding
    /// incarnations, foreign lineages, loss-closed or resumable
    /// segments, feeds without a selected receipt, and feeds that
    /// are not reseedable yet all proceed to the drain's own
    /// decision — except a doomed-awaiting feed (staged backlog that
    /// seals never cover): it probes doomed so the birth refuses
    /// early and named instead of installing a grant no staging can
    /// ever consume. Read-only: the drain still decides.
    pub(crate) fn reselect_segment_doomed(
        &self,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        let Some(old) = self.selected_receipt.as_ref() else {
            return false;
        };
        if !self.reseed_eligible() && !self.reseed_doomed_awaiting() {
            return false;
        }
        if !matches!(self.degraded_window, Some(DegradedWindow::Fallback)) || self.segment_resumable
        {
            return false;
        }
        let same_domain = new_proof.object_domain() == old.domain();
        let superseding = !same_domain && new_proof.reseed_supersedes(&old.proof());
        same_domain && !superseding
    }

    /// Whether the reseed arm would refuse a birth carrying this proof
    /// as stuck-barred: a superseding fresh incarnation onto a feed
    /// whose audits stuck-degraded without an intervening void. The
    /// birth association consults this before native consume so
    /// barred reseeds refuse early instead of installing grants and
    /// retaining witnesses no staging can ever consume (live: 4,066
    /// installed-then-barred reseeds filled the witness table and
    /// stopped the lane on provider storage). Mirrors
    /// [`Self::try_reselect_joint`]'s bar gate and its prefix
    /// (eligibility, lineage, segment doom): same-proof retries,
    /// unbarred feeds, foreign lineages and segment-doomed births
    /// all proceed to the arm's own decision. The arm's cut checks
    /// (NoProgress, BelowFence) are deliberately omitted: the birth
    /// cut is not available pre-consume, and the bar blocks the arm
    /// however stale the cut is — in that double-blocked corner the
    /// probe names the bar where the arm would name the cut, and
    /// both blockers are real. Read-only: the arm still decides.
    pub(crate) fn reseed_stuck_barred(
        &self,
        new_proof: &crate::semantics_objects::journal::JournalDomainProof,
    ) -> bool {
        let Some(old) = self.selected_receipt.as_ref() else {
            return false;
        };
        if !self.reseed_eligible() {
            return false;
        }
        let same_domain = new_proof.object_domain() == old.domain();
        let superseding = !same_domain && new_proof.reseed_supersedes(&old.proof());
        if !same_domain && !superseding {
            return false;
        }
        if !superseding
            && matches!(self.degraded_window, Some(DegradedWindow::Fallback))
            && !self.segment_resumable
        {
            return false;
        }
        superseding && self.fresh_reseed_barred
    }

    /// Test-only fenced void-ending pose: the end state a fenced
    /// void delivery leaves (S1Only with the retained receipt, a
    /// recorded fence, no trip, no cooldown), via the production
    /// close. The reseed queue and Joint count move at the registry
    /// pose beside this one.
    #[cfg(test)]
    pub(crate) fn pose_void_ended_for_test(&mut self, fence: u64) {
        self.close_segment(true, false, Some(fence));
    }

    /// Tests-only fallback segment pose: the association's
    /// drain-doom integration test dooms a feed directly (driving a
    /// real seal-failure doom needs machine choreography). Replicates
    /// a fallback close: S1Only with the ended receipt kept.
    pub(crate) fn pose_fallback_segment_for_test(
        &mut self,
        resumable: bool,
        receipt: crate::semantics_objects::journal::BootstrapReceipt,
    ) {
        self.mode = FeedMode::S1Only;
        self.selected_receipt = Some(receipt);
        self.degraded_window = Some(DegradedWindow::Fallback);
        self.segment_resumable = resumable;
        self.reseeded_segment = false;
        self.reseeded_stuck_streak = 0;
    }

    /// Tests-only stuck-bar pose: the association's stuck-bar pressure
    /// cell bars a feed directly (driving four stuck passes needs a
    /// reseeded segment the two-quantum fixture never builds). Mirrors
    /// the stuck-degrade outcome: fresh reseeds barred until a void or
    /// a served cooldown in a healthy session lifts it.
    #[cfg(test)]
    pub(crate) fn pose_stuck_bar_for_test(&mut self) {
        self.fresh_reseed_barred = true;
    }

    /// Tests-only staged-head pose: push one head seals never
    /// consume, for the stuck-backlog backstop twins (driving a
    /// real seal stall needs machine choreography). No ledger
    /// charge (the pose never stages through the ledger);
    /// disposal pends the release like a ledger-less fallback.
    #[cfg(test)]
    pub(crate) fn push_staged_head_for_test(
        &mut self,
        facts: crate::semantics_edge::SemanticCall,
        origin: crate::semantics_edge::EffectOrigin,
        position: u64,
    ) {
        self.staged.push_back(StagedCall {
            facts,
            origin,
            position,
            resource_native: None,
            resource_origin: None,
            original_invocation: None,
        });
    }

    /// Why [`Self::try_reselect_joint`] would refuse this receipt
    /// (`None`: it would reseed), without changing the feed. The staging
    /// predicate asks it so an original staged in the reseed's own pass
    /// is never disposed as an S1-only subject of the key the reseed is
    /// about to seal. A doomed-awaiting feed answers past its staged
    /// backlog: the reseed disposes it first (counted under the
    /// segment's reason), so staging alone never blocks the decision.
    pub(crate) fn reselect_refusal(
        &self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> Option<ReselectRefusal> {
        let Some(old) = self.selected_receipt.as_ref() else {
            return Some(ReselectRefusal::NoSegment);
        };
        let same_domain = receipt.domain() == old.domain();
        let superseding = !same_domain && receipt.proof().reseed_supersedes(&old.proof());
        // The stuck bar names itself before any staging gate: a barred
        // feed waits for its void/health lift, and staging (present or
        // not) is not the blocker.
        if superseding && self.fresh_reseed_barred {
            return Some(ReselectRefusal::StuckBarred);
        }
        if !self.reseed_eligible() && !self.reseed_doomed_awaiting() {
            return Some(ReselectRefusal::NoSegment);
        }
        if !same_domain && !superseding {
            return Some(ReselectRefusal::ForeignReceipt);
        }
        if !superseding
            && matches!(self.degraded_window, Some(DegradedWindow::Fallback))
            && !self.segment_resumable
        {
            return Some(ReselectRefusal::SegmentUnresumable);
        }
        if receipt.birth_cut() <= old.birth_cut() {
            return Some(ReselectRefusal::NoProgress);
        }
        if self
            .segment_fence
            .is_some_and(|fence| receipt.birth_cut() < fence)
        {
            return Some(ReselectRefusal::BelowFence);
        }
        None
    }

    pub(crate) fn try_reselect_joint(
        &mut self,
        receipt: &crate::semantics_objects::journal::BootstrapReceipt,
    ) -> Result<(), ReselectRefusal> {
        if let Some(refusal) = self.reselect_refusal(receipt) {
            return Err(refusal);
        }
        // A doomed-awaiting reseed inherits no backlog: dispose the
        // staged calls the dead segment never sealed first, counted
        // under the segment's reason, so the fresh segment starts
        // clean and no call is lost silently.
        if self.reseed_doomed_awaiting() {
            self.dispose_doomed_staged_for_reseed();
        }
        self.mode = FeedMode::Joint;
        self.selected_receipt = Some(*receipt);
        self.segment_resumable = false;
        self.segment_fence = None;
        self.resume_deferral_disclosed = None;
        self.degraded_window = None;
        self.degraded_loss = false;
        self.fell_back = false;
        self.history_disposed_baseline = self.history_disposed;
        self.reseeded_segment = true;
        self.reseeded_stuck_streak = 0;
        Ok(())
    }

    /// Calls replayed through the one reducer (seal or fallback).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reduced(&self) -> u64 {
        self.reduced
    }

    /// Retained payloads disposed once as history-only.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn history_disposed(&self) -> u64 {
        self.history_disposed
    }

    /// Disposed payloads since the last clean resume: the
    /// `authority_lost` latch input. A clean resume baselines the
    /// closed segment away; new disposal latches again.
    pub(crate) fn history_disposed_since_resume(&self) -> u64 {
        self.history_disposed
            .saturating_sub(self.history_disposed_baseline)
    }

    /// Staged calls a fallback replayed S1-direct without proof.
    pub(crate) fn fallback_replayed(&self) -> u64 {
        self.fallback_replayed
    }

    /// Affecting unsealable calls reduced S1-direct.
    pub(crate) fn unsealable_direct(&self) -> u64 {
        self.unsealable_direct
    }

    /// Direct reductions counted against an unwitnessed birth.
    pub(crate) fn pre_attach_direct(&self) -> u64 {
        self.pre_attach_direct
    }

    /// Direct reductions in the degraded window after a fallback.
    pub(crate) fn degraded_fallback_direct(&self) -> u64 {
        self.degraded_fallback_direct
    }

    /// Direct reductions in the degraded window after real loss.
    pub(crate) fn degraded_loss_direct(&self) -> u64 {
        self.degraded_loss_direct
    }

    /// Staged calls counted under the watchdog reason at the trip.
    pub(crate) fn watchdog_unsealed(&self) -> u64 {
        self.watchdog_unsealed
    }

    /// Note the no-progress watchdog trip for this feed, exactly
    /// once: take every staged call out (history-only, like loss
    /// disposal: never reduced, never replayed, releases pended to
    /// the next ledger contact) and count each once as
    /// `watchdog_no_progress`. The segment closes for good: no later
    /// seal, loss or replay can count those calls again, nothing new
    /// stages, and later direct key calls count under the watchdog
    /// reason too. Returns whether this call left Joint mode.
    pub(crate) fn note_watchdog_trip(&mut self) -> bool {
        if self.watchdog_tripped {
            return false;
        }
        self.watchdog_tripped = true;
        while let Some(head) = self.staged.pop_front() {
            let bytes = head.charged_bytes();
            let (position, native) = (head.position, head.resource_native);
            drop(head);
            self.release_or_pend(None, position, bytes, native);
            self.frontier = self.frontier.max(position);
            self.watchdog_unsealed = self.watchdog_unsealed.saturating_add(1);
        }
        let was_joint = self.mode == FeedMode::Joint;
        if was_joint || self.selected_receipt.is_some() {
            self.mode = FeedMode::S1Only;
            self.segment_resumable = false;
            self.degraded_window = Some(DegradedWindow::Watchdog);
        }
        self.reseeded_segment = false;
        self.reseeded_stuck_streak = 0;
        was_joint
    }

    /// Whether the no-progress watchdog tripped on this feed.
    pub(crate) fn watchdog_tripped(&self) -> bool {
        self.watchdog_tripped
    }

    /// Dispose every staged call without delivery (running-rearm
    /// recovery): the abandoned quantum's staged calls can never
    /// reduce — the void fenced their history and dropped staged
    /// custody — so the recovery verifies against exactly its own
    /// history. Releases each head's ledger charge, advances the
    /// frontier and counts each once as disposed history
    /// (`record_lost`), exactly like loss disposal: staged Joint
    /// calls are unreduced by construction, so dropping them
    /// uncounted would lose calls. Never reduces or replays. The
    /// segment stays open: the recovery's own seals stage, then
    /// replay as unknown-key rows when the fenced void delivers
    /// (fallback, never Joint-certified).
    pub(crate) fn drop_abandoned_staged(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        self.dispose_pure_below_barrier(None, Some(ledger));
    }

    /// Record a void fence as a running maximum: a later void raises
    /// the bound, while a fenceless ending (local fallback, proof-only
    /// refusal) never lowers or clears it. Only a clean resume clears.
    /// A void also opens a new era for fresh-proof reseeds: it lifts
    /// the stuck bar (the audits get a clean slate to prove on).
    fn record_fence(&mut self, fence: Option<u64>) {
        if let Some(next) = fence {
            self.segment_fence = Some(self.segment_fence.map_or(next, |kept| kept.max(next)));
            self.fresh_reseed_barred = false;
        }
    }

    /// End the current Joint segment: degrade to S1Only and open
    /// the degraded window in which direct reductions count under
    /// this ending's reason until the next clean point resumes. The
    /// ending failure's void fence (if any) joins the running maximum:
    /// a below-fence receipt never resumes onto it.
    fn close_segment(&mut self, loss: bool, resumable: bool, fence: Option<u64>) {
        self.mode = FeedMode::S1Only;
        self.segment_resumable = resumable;
        self.reseeded_segment = false;
        self.reseeded_stuck_streak = 0;
        self.record_fence(fence);
        if loss {
            self.degraded_loss = true;
            self.degraded_window = Some(DegradedWindow::Loss);
        } else {
            self.fell_back = true;
            self.degraded_window = Some(DegradedWindow::Fallback);
        }
    }

    /// Count one S1-direct reduction on this feed, under the one
    /// reason that kept it from attribution. Proved-irrelevant
    /// calls are not key operations and never count. Without a
    /// selected birth receipt the call started before attach; on
    /// a receipt-holding feed whose last segment ended and has
    /// not yet resumed, it counts under that segment's reason.
    pub(crate) fn note_direct_reduction(&mut self, function: &str) {
        if proved_irrelevant(function) {
            return;
        }
        if self.selected_receipt.is_none() {
            self.pre_attach_direct = self.pre_attach_direct.saturating_add(1);
            return;
        }
        match self.degraded_window {
            Some(DegradedWindow::Fallback) => {
                self.degraded_fallback_direct = self.degraded_fallback_direct.saturating_add(1);
            }
            Some(DegradedWindow::Loss) => {
                self.degraded_loss_direct = self.degraded_loss_direct.saturating_add(1);
            }
            Some(DegradedWindow::Watchdog) => {
                self.watchdog_unsealed = self.watchdog_unsealed.saturating_add(1);
            }
            None => {}
        }
    }

    /// Seal quanta refused for correlation (multi-call seals H9 does
    /// not batch, exact-match failure, repeated seals, or
    /// settled-but-never-staged).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn correlation_refusals(&self) -> u64 {
        self.correlation_refusals
    }

    /// Currently staged (unsettled) payloads.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn staged_len(&self) -> usize {
        self.staged.len()
    }

    /// Ledger releases pended for the next ledger contact.
    #[cfg(test)]
    pub(crate) fn pending_releases_for_test(&self) -> usize {
        self.pending_releases.len()
    }

    /// Test-only bump of the staged-queue read counter: one per
    /// budgeted-disposal peek/pop, at the actual access.
    #[cfg(test)]
    fn bump_feed_read_for_test(&self) {
        self.test_feed_reads.set(self.test_feed_reads.get() + 1);
    }

    /// Test-only read of the staged-queue read counter.
    #[cfg(test)]
    pub(crate) fn test_feed_reads_for_test(&self) -> usize {
        self.test_feed_reads.get()
    }

    /// Test-only reset of the staged-queue read counter.
    #[cfg(test)]
    pub(crate) fn reset_test_feed_reads_for_test(&self) {
        self.test_feed_reads.set(0);
    }

    /// Charge-then-peek the staged head for budgeted disposal: grants
    /// one unit before reading. `Yield` returns WITHOUT reading when
    /// the credit is exhausted (caller yields); `Empty` reports an
    /// empty queue (the lookup still consumed its unit); `Head`
    /// retains the head's facts for classification (cloned: the head
    /// stays staged until its work commits).
    pub(crate) fn peek_head_charged(
        &self,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> StagedPeek {
        if !gate.try_charge() {
            return StagedPeek::Yield;
        }
        #[cfg(test)]
        self.bump_feed_read_for_test();
        match self.staged.front() {
            None => StagedPeek::Empty,
            Some(head) => StagedPeek::Head {
                position: head.position,
                native: head.resource_native,
                facts: head.facts.clone(),
                origin: head.origin.clone(),
            },
        }
    }

    /// Charge-then-pop the staged head for budgeted disposal: grants
    /// one unit before reading. Returns `None` WITHOUT popping when
    /// the credit is exhausted (caller yields with the head retained).
    pub(crate) fn pop_head_charged(
        &mut self,
        expected: u64,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> Option<PoppedHead> {
        if !gate.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.bump_feed_read_for_test();
        let head = self.staged.pop_front().expect("pending head retained");
        assert_eq!(
            head.position, expected,
            "the disposal holds its head across credits"
        );
        Some(PoppedHead {
            facts: head.facts,
            origin: head.origin,
            position: head.position,
        })
    }

    /// Read the original retained membership, without copying its payload or
    /// changing replay state. Admission positions strictly increase on stage.
    pub(crate) fn staged_resource(
        &self,
        position: u64,
    ) -> Option<&crate::semantics_objects::journal::StagedResourceOrigin> {
        let mut lower = 0;
        let mut upper = self.staged.len();
        while lower < upper {
            let middle = lower + (upper - lower) / 2;
            let head = &self.staged[middle];
            match head.position.cmp(&position) {
                std::cmp::Ordering::Less => lower = middle + 1,
                std::cmp::Ordering::Greater => upper = middle,
                std::cmp::Ordering::Equal => return head.resource_origin.as_ref(),
            }
        }
        None
    }

    pub(crate) fn staged_head_original(&self) -> Option<(u64, Option<(u64, u64)>)> {
        self.staged
            .front()
            .map(|head| (head.position, head.original_invocation))
    }

    /// Test-only charged bytes of the staged head, if any: lets a
    /// shared-pool twin prove the freed H9 room alone fits the
    /// association, so only lease retention can refuse the mint.
    #[cfg(test)]
    pub(crate) fn staged_head_charged_bytes_for_test(&self) -> Option<u64> {
        self.staged.front().map(|head| head.charged_bytes())
    }

    /// Count one attributed stop-loss disposal outside the shared
    /// tail (N1: paired with the cursor's `disposed`++).
    pub(crate) fn bump_history_disposed(&mut self) {
        self.history_disposed = self.history_disposed.saturating_add(1);
    }

    /// Tests-only native-less head: clear the staged head invocation.
    #[cfg(test)]
    pub(crate) fn clear_staged_head_invocation_for_test(&mut self) -> bool {
        let Some(head) = self.staged.front_mut() else {
            return false;
        };
        head.original_invocation = None;
        true
    }

    /// Borrow the existing FIFO by index during one continuation preflight;
    /// no copied queue or scalar admission can create this native identity.
    pub(crate) fn staged_original_at(&self, index: usize) -> Option<(u64, (u64, u64))> {
        let original = self.staged.get(index)?;
        Some((original.position, original.original_invocation?))
    }

    /// Whether real loss ended this feed's object authority.
    pub(crate) fn degraded_loss(&self) -> bool {
        self.degraded_loss
    }

    /// Whether proof-only refusal fell back to S1Only.
    pub(crate) fn fell_back(&self) -> bool {
        self.fell_back
    }

    /// Stage one H3-admitted payload in admission order. Positions
    /// must strictly exceed both the consumed frontier and the staged
    /// tail: H0 tokens are unique per admission, so anything else is
    /// a forbidden replay or a caller-ordering bug. Only H8-modelable
    /// calls stage: anything the frozen endpoint table leaves
    /// negative-only or irrelevant (async completions, encapsulate,
    /// info calls) can never settle — ingesting one would taint the
    /// image — so the driver reduces those S1Only-direct instead. The
    /// payload's ticket and duplicate bytes charge to the shared H8
    /// ledger before the entry lands (refused staging never holds a
    /// ticket); replay, fallback and loss disposal release.
    #[cfg_attr(not(test), allow(dead_code))] // Staged Joint path: exercised by the key-operation tests; production still reduces S1Only.
    pub(crate) fn stage(
        &mut self,
        facts: SemanticCall,
        origin: EffectOrigin,
        position: u64,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> Result<(), StagingRefusal> {
        self.stage_inner(facts, origin, position, None, None, ledger)
    }

    #[allow(clippy::too_many_arguments)] // Opaque resource provenance accompanies the existing admitted payload.
    pub(crate) fn stage_collected(
        &mut self,
        facts: SemanticCall,
        origin: EffectOrigin,
        position: u64,
        native: crate::attach::capture::NativeDomainId,
        resource: Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin>,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> Result<(), StagingRefusal> {
        self.stage_inner(facts, origin, position, Some(native), resource, ledger)
    }

    #[allow(clippy::too_many_arguments)] // Marked legacy fixtures and the collected path share all replay checks.
    fn stage_inner(
        &mut self,
        facts: SemanticCall,
        origin: EffectOrigin,
        position: u64,
        native: Option<crate::attach::capture::NativeDomainId>,
        resource: Option<crate::semantics_objects::journal::joint_driver::JointResourceOrigin>,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> Result<(), StagingRefusal> {
        // Ledger contact flushes pended releases first (C4).
        self.flush_pending_releases(ledger);
        if self.mode != FeedMode::Joint {
            return Err(StagingRefusal::NotJoint);
        }
        let class = crate::kinds::function_id(&facts.function)
            .and_then(crate::semantics_objects::journal::endpoint_class);
        let sealable =
            class == Some(crate::semantics_objects::journal::EndpointClass::ModeledAffecting);
        if !sealable {
            // Affecting shapes we cannot seal count as not
            // attributed; proved-irrelevant calls are not key
            // operations and count nothing.
            if class != Some(crate::semantics_objects::journal::EndpointClass::ProvedIrrelevant) {
                self.unsealable_direct = self.unsealable_direct.saturating_add(1);
            }
            return Err(StagingRefusal::Unsealable);
        }
        if position <= self.frontier
            || self
                .staged
                .back()
                .is_some_and(|tail| position <= tail.position)
        {
            return Err(StagingRefusal::ReplayRefused);
        }
        if self.staged.len() >= JOINT_STAGING_CAPACITY {
            return Err(StagingRefusal::Full);
        }
        let mut staged = StagedCall {
            facts,
            origin,
            position,
            resource_native: native,
            resource_origin: None,
            original_invocation: resource.as_ref().map(|origin| origin.invocation()),
        };
        let charged = match native {
            Some(native) => ledger
                .charge_collected(native, position, staged.charged_bytes(), resource.as_ref())
                .map(Some),
            None => ledger
                .charge(position, staged.charged_bytes())
                .map(|_| None),
        };
        staged.resource_origin = charged.map_err(|refusal| {
            use crate::semantics_objects::journal::LedgerRefusal::*;
            match refusal {
                Full => StagingRefusal::Full,
                ReplayRefused => StagingRefusal::ReplayRefused,
            }
        })?;
        self.staged.push_back(staged);
        Ok(())
    }

    /// Replay one exact-matched staged head through the edge with
    /// the reducer teed. `internal` seal evidence is recomputed from
    /// this head's effect span on every call (never threaded through
    /// from the caller), so the single and batch tee sites cannot
    /// route the same span differently. Returns `(replayed,
    /// refused)`: on H3 resource refusal (N14) the live S1 is
    /// invalidated with terminals teed (opens close as Unknown, like
    /// S1Only exhaustion) and the head counts as disposed history
    /// (its claim was already consumed above).
    #[allow(clippy::too_many_arguments)] // One replay needs the exact head, span, reducer, sink and ledgers.
    pub(crate) fn replay_staged_head<S: OperationSink>(
        &mut self,
        reducer: &mut EdgeSemantics,
        facts: &SemanticCall,
        origin: &EffectOrigin,
        source: Option<&crate::semantics_objects::journal::StagedResourceOrigin>,
        receipts: &[KeyReceipt],
        effects: &[ObjectEffect],
        call: &SealedCall,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (bool, u64) {
        let completion = KeyUseReducer::completion_evidence_for_effects(effects, call);
        let internal = KeyUseReducer::is_same_thread_nested(effects, call);
        let mut tee = KeyUseTee {
            outer: sink,
            keyuse,
            instance,
            shared: Some(ledger),
            fallback,
            source,
        };
        match reducer.observe_joint_with_resources(
            facts,
            origin,
            receipts,
            &completion,
            internal,
            &mut tee,
        ) {
            Ok(refused) => {
                self.reduced = self.reduced.saturating_add(1);
                (true, refused)
            }
            Err(_) => {
                reducer.invalidate_with_effects(&mut tee);
                self.history_disposed = self.history_disposed.saturating_add(1);
                (false, 0)
            }
        }
    }

    /// Apply one seal: replay the staged head iff the seal settled
    /// exactly its call — one settled call, exact-matched against
    /// the head (catalog function, session, mechanism shape),
    /// terminally bounded (END cut or abandonment bound) — and
    /// consume that claim once: a repeated seal never replays, even
    /// against a same-shaped head. Anything else holds staging
    /// intact. The replay runs through
    /// [`EdgeSemantics::observe_joint`] with this quantum's
    /// positional receipts (assembled from the seal's ticket-
    /// qualified references plus at-transition metadata snapshots);
    /// its effects feed both the caller's sink and the key-use
    /// reducer from the same single pass. Returns the outcome plus
    /// this quantum's per-edge bound refusals (the owner folds them
    /// into `semantic_refused`, like the direct feed). Resource
    /// refusal disposes the head as history (see
    /// [`SealApplyOutcome::ResourceRefused`]).
    #[allow(clippy::too_many_arguments)] // Staging borrows the exact pipeline facts plus the shared ledger.
    #[cfg(test)]
    pub(crate) fn apply_seal<S: OperationSink>(
        &mut self,
        seal: &SealSuccess,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (SealApplyOutcome, u64) {
        // A foreign receipt has no authority even over pending releases.
        if !self.accepts_seal(seal) {
            return (SealApplyOutcome::Held, 0);
        }
        // Ledger contact flushes pended releases first (C4).
        self.flush_pending_releases(ledger);
        // Matching old-domain contact may release already-owned charges,
        // but a degraded feed never consumes semantic evidence again.
        if self.mode != FeedMode::Joint {
            return (SealApplyOutcome::Held, 0);
        }
        // Qualified invalidations apply even when the quantum cannot
        // replay (N3): holding S1 replay must never hold
        // already-applied object invalidations. Runs before every
        // Held return below (idempotent: re-applied retirements find
        // their joins already lost and count nothing twice).
        keyuse.apply_invalidations(&seal.effects, model);
        let settled = seal.prefix.settled();
        if settled.is_empty() {
            return (SealApplyOutcome::Held, 0);
        }
        if settled.len() != 1 {
            // Multi-call seals need batched correlation H9 does not
            // run (carry): refuse loudly, keep staging.
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        }
        if settled[0].key.admission() <= self.frontier {
            // Spent and disposed admissions can never match a live head:
            // stage() requires position > frontier and exact correlation
            // below requires seal admission == head position. Partial seals
            // do not advance frontier, so their eventual terminal can retry.
            // At MAX, no successor can stage; there is no wrap/reset path.
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        }
        let Some(head) = self.staged.front() else {
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        };
        // Exact binding: the settled call must BE the staged head
        // (function, session, mechanism shape) — never merely the
        // same function. The fingerprint rides the seal itself: the
        // model already settled (and pruned) this call, so no
        // model-side lookup can bind it afterwards. Mismatches hold
        // without consuming: a delayed seal can still redeem against
        // its own head later.
        let exact = crate::kinds::function_id(&head.facts.function).is_some_and(|function| {
            settled[0].matches_head(
                function,
                head.facts.session,
                head.facts.capture,
                head.position,
            )
        });
        if !exact {
            self.correlation_refusals = self.correlation_refusals.saturating_add(1);
            return (SealApplyOutcome::Held, 0);
        }
        if settled[0].end_cut.is_none() && !settled[0].abandoned {
            return (SealApplyOutcome::Held, 0);
        }
        self.redeemed = self.redeemed.saturating_add(1);
        let head = self.staged.pop_front().expect("head verified above");
        self.frontier = self.frontier.max(head.position);
        let receipts = keyuse.receipts_for_call(seal, &settled[0], model, head.position);
        // Legacy heads on a reserver-less ledger carry no resource
        // custody: release the staged charge before replay so the
        // replayed open can mint its association at a byte limit
        // (same N15 capacity order as fallback replay). Collected
        // heads hold custody through replay: the assoc mint joins
        // the live staged reservation. Legacy heads on a
        // resource-backed ledger keep the same order — their staged
        // charge holds a real lease — but mint separately: source
        // `None` takes no credit and joins nothing.
        let legacy = head.resource_origin.is_none();
        let early_release = legacy && !ledger.has_reserver();
        if early_release {
            ledger.release(head.position, head.charged_bytes());
        }
        // The seal's retirements already applied above (H9 §66),
        // before this replay: a terminal the replay emits can never
        // complete a binding this seal just unproved.
        let (replayed_head, refused_head) = self.replay_staged_head(
            reducer,
            &head.facts,
            &head.origin,
            head.resource_origin.as_ref(),
            &receipts,
            &seal.effects.effects,
            &settled[0],
            keyuse,
            instance,
            sink,
            ledger,
            assoc_fallback,
        );
        // H3 resource refusal (N14) keeps the feed Joint for later
        // seals; the shared replay already invalidated live S1 and
        // disposed the head as history.
        let outcome = if replayed_head {
            (SealApplyOutcome::ReplayedOne, refused_head)
        } else {
            (SealApplyOutcome::ResourceRefused, 0)
        };
        if early_release {
            drop(head);
        } else {
            head.release(ledger);
        }
        outcome
    }

    /// The real frame supplies original step/index custody. Effect order and
    /// FIFO admission order are independent: apply each span once, then redeem
    /// only the exact head's actual End or explicit bounded history loss.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_seal_batch<S: OperationSink>(
        &mut self,
        batch: &mut crate::semantics_objects::journal::SealBatchDelivery<'_>,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        remaining: &mut usize,
    ) -> (SealBatchProgress, u64) {
        use crate::semantics_objects::journal::SealReplayPhase;
        if !self.accepts_seal(batch.seal()) || self.mode != FeedMode::Joint {
            return (SealBatchProgress::Held, 0);
        }
        self.flush_pending_releases(ledger);
        let (mut replayed, mut disposed, mut refused) = (0, 0, 0u64);
        loop {
            if self.staged.is_empty() && batch.effects_complete() {
                return (SealBatchProgress::Complete { replayed, disposed }, refused);
            }
            if *remaining == 0 {
                return (SealBatchProgress::Yielded { replayed, disposed }, refused);
            }
            let terminal = self
                .staged
                .front()
                .and_then(|head| batch.ready_terminal(head.position));
            if let Some(step) = terminal {
                let seal = batch.seal();
                let Some(call) = seal.prefix.call_for_step(step) else {
                    return (SealBatchProgress::Held, refused);
                };
                let head = self
                    .staged
                    .front()
                    .expect("ready terminal has a retained head");
                let exact =
                    crate::kinds::function_id(&head.facts.function).is_some_and(|function| {
                        call.matches_head(
                            function,
                            head.facts.session,
                            head.facts.capture,
                            head.position,
                        )
                    });
                let end = step.phase() == SealReplayPhase::End
                    && !call.abandoned
                    && call.end_cut.is_some()
                    && step.cut() == call.end_cut;
                let loss = step.phase() == SealReplayPhase::BoundedLoss
                    && call.abandoned
                    && call.end_cut.is_none()
                    && step.cut().is_some();
                // A per-call disposal: the provider return S1 observed
                // reduces through the live reducer as usual, with only
                // the receipts its own span carries (its named loss gap
                // grants none), so S1 order and session state stay
                // whole while the call's object detail stays lost.
                let call_loss = step.phase() == SealReplayPhase::CallLoss
                    && call.abandoned
                    && call.end_cut.is_none()
                    && step.cut().is_some();
                if !exact || (!end && !loss && !call_loss) {
                    self.correlation_refusals = self.correlation_refusals.saturating_add(1);
                    return (SealBatchProgress::Held, refused);
                }
                // The immutable original span/subject is checked before any
                // frontier, head, counter, reducer or resource mutation.
                let Some(effects) = seal.effects_for_step(step) else {
                    return (SealBatchProgress::Held, refused);
                };
                *remaining -= 1;
                let head = self.staged.pop_front().expect("exact original checked");
                self.frontier = head.position;
                if loss {
                    // An earlier-emitted B loss can wait behind A's actual
                    // End. Its late exact-head S1 invalidation is distinct
                    // from its already-applied object-retirement span.
                    self.dispose_as_loss(
                        reducer,
                        keyuse,
                        instance,
                        sink,
                        Some(&mut *ledger),
                        assoc_fallback.as_deref_mut(),
                    );
                    self.history_disposed = self.history_disposed.saturating_add(1);
                    head.release(ledger);
                    disposed += 1;
                    continue;
                }
                self.redeemed = self.redeemed.saturating_add(1);
                let receipts = keyuse.receipts_for_effects(effects, call, head.position);
                let early_release = head.resource_origin.is_none() && !ledger.has_reserver();
                if early_release {
                    ledger.release(head.position, head.charged_bytes());
                }
                let (outcome, count) = self.replay_staged_head(
                    reducer,
                    &head.facts,
                    &head.origin,
                    head.resource_origin.as_ref(),
                    &receipts,
                    effects,
                    call,
                    keyuse,
                    instance,
                    sink,
                    ledger,
                    assoc_fallback.as_deref_mut(),
                );
                refused = refused.saturating_add(count);
                if early_release {
                    drop(head);
                } else {
                    head.release(ledger);
                }
                if outcome {
                    replayed += 1;
                } else {
                    disposed += 1;
                }
                continue;
            }
            // An unrelated loss subject cannot hide a later End needed by
            // the admission head. Work through the SAME original spans once.
            let Some(effect) = batch.advance_effect() else {
                return (SealBatchProgress::Held, refused);
            };
            *remaining -= 1;
            if let Some(effect) = effect {
                keyuse.apply_invalidation(effect, model);
            }
        }
    }

    /// Classify the complete original negative union before any frontier,
    /// role or mode mutation. The frame's one cursor applies both effect
    /// spans once and yields after at most one exact staged-head disposition.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_failure_batch<S: OperationSink>(
        &mut self,
        batch: &mut crate::semantics_objects::journal::joint_audit::FailureBatchDelivery<'_>,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        remaining: &mut usize,
    ) -> (FailureBatchProgress, u64) {
        // D1: take the stop-loss dispose flag on entry, so a slice
        // that never pops (Held, Yielded) cannot leak it into a
        // later head; the wrapper re-arms it every slice.
        let stop_loss_dispose = batch.take_stop_loss_dispose();
        let audited = batch.audited();
        if self.selected_receipt.as_ref().map(BootstrapReceipt::domain) != Some(audited.domain())
            || !audited.matches_ledger(ledger)
            || !self.accepts_failure(audited.failure())
            || (self.mode == FeedMode::S1Only && !self.staged.is_empty())
        {
            return (FailureBatchProgress::Held, 0);
        }
        // A parked consumer's retry-mapped failure delivers as a
        // forced fallback (degrade with counted loss) instead of
        // retrying, so the frame cursor advances past it.
        let disposition = batch
            .forced_disposition()
            .unwrap_or_else(|| audited.disposition());
        let gap = audited.failure().gap;
        let fence = audited.fence();
        let covered = matches!(audited.h3(), H3DispositionEvidence::Clean {
            staged_max, pending_floor: None,
        } if self.covered_by(*staged_max));
        self.flush_pending_releases(ledger);
        while !batch.effects_complete() {
            if *remaining == 0 {
                return (FailureBatchProgress::Yielded, 0);
            }
            let Some(effect) = batch.advance_effect() else {
                return (FailureBatchProgress::Held, 0);
            };
            *remaining -= 1;
            if let Some(effect) = effect {
                keyuse.apply_invalidation(effect, model);
            }
        }
        let loss = disposition == SealFailureDisposition::HistoryLoss;
        if self.mode == FeedMode::Joint && disposition == SealFailureDisposition::Retry {
            return (
                FailureBatchProgress::Complete(FailureApplyOutcome::Retried),
                0,
            );
        }
        // A fenced failure is a void: the lost interval is explicit,
        // so the feed closes on its fence instead of holding for a
        // completeness the void already denied. Only an unfenced
        // fallback waits.
        if self.mode == FeedMode::Joint
            && disposition == SealFailureDisposition::Fallback
            && !covered
            && fence.is_none()
        {
            return (
                FailureBatchProgress::Complete(FailureApplyOutcome::HeldForCompleteness),
                0,
            );
        }
        if loss && batch.needs_loss_invalidation() {
            if *remaining == 0 {
                return (FailureBatchProgress::Yielded, 0);
            }
            *remaining -= 1;
            self.dispose_as_loss(
                reducer,
                keyuse,
                instance,
                sink,
                Some(&mut *ledger),
                assoc_fallback.as_deref_mut(),
            );
            batch.loss_started();
        }
        if self.mode == FeedMode::S1Only {
            // Mode only gates positive replay. A retained selected receipt
            // still binds later original negatives to this exact history.
            // S1Only never owns a staged suffix; refuse before completing if
            // that invariant is broken rather than discarding any head.
            if loss {
                self.degraded_loss = true;
                self.degraded_window = Some(DegradedWindow::Loss);
            }
            // A void that lands on an already-degraded feed still records
            // its fence (running maximum): a below-fence receipt never
            // resumes onto any voided interval, however the feed first
            // degraded.
            self.record_fence(fence);
            return (
                batch.negative_delivered().map_or(
                    FailureBatchProgress::Held,
                    FailureBatchProgress::NegativeDelivered,
                ),
                0,
            );
        }
        if self.staged.is_empty() {
            self.close_segment(loss, segment_resumable_after(gap), fence);
            return (
                FailureBatchProgress::Complete(if loss {
                    FailureApplyOutcome::Degraded { disposed: 0 }
                } else {
                    FailureApplyOutcome::FellBack { replayed: 0 }
                }),
                0,
            );
        }
        if *remaining == 0 {
            return (FailureBatchProgress::Yielded, 0);
        }
        *remaining -= 1;
        let head = self.staged.pop_front().expect("retained original head");
        self.frontier = head.position;
        let mut refused = 0;
        // D1: a capture-ended take disposes its stop-loss head
        // instead of replaying it: the head's END will never
        // arrive, so replay would invent the return. Counted by
        // the same disposed total the stop-loss gap names.
        if loss || batch.resource_failed() || stop_loss_dispose {
            self.history_disposed = self.history_disposed.saturating_add(1);
            batch.note_head_disposed();
            head.release(ledger);
        } else {
            let early_release = head.resource_origin.is_none() && !ledger.has_reserver();
            if early_release {
                ledger.release(head.position, head.charged_bytes());
            }
            {
                let mut tee = KeyUseTee {
                    outer: sink,
                    keyuse,
                    instance,
                    shared: Some(&mut *ledger),
                    fallback: assoc_fallback,
                    source: head.resource_origin.as_ref(),
                };
                match reducer.observe_joint_with_resources(
                    &head.facts,
                    &head.origin,
                    &[],
                    &crate::keymeta::CompletionEvidence::NONE,
                    // Seal-less fallback replay: no gap evidence,
                    // so internal stays unproven (conservative).
                    false,
                    &mut tee,
                ) {
                    Ok(count) => {
                        refused = count;
                        self.reduced = self.reduced.saturating_add(1);
                        self.fallback_replayed = self.fallback_replayed.saturating_add(1);
                        batch.note_head_replayed();
                    }
                    Err(_) => {
                        reducer.invalidate_with_effects(&mut tee);
                        self.history_disposed = self.history_disposed.saturating_add(1);
                        batch.note_head_disposed();
                        batch.note_resource_failure();
                    }
                }
            }
            if early_release {
                drop(head);
            } else {
                head.release(ledger);
            }
        }
        if self.staged.is_empty() {
            self.close_segment(loss, segment_resumable_after(gap), fence);
            // The completion carries the delivery's totals across all
            // its slices (each slice disposed exactly one head above),
            // not just this slice's head.
            (
                FailureBatchProgress::Complete(if loss {
                    FailureApplyOutcome::Degraded {
                        disposed: batch.delivered_disposed(),
                    }
                } else {
                    FailureApplyOutcome::FellBack {
                        replayed: batch.delivered_replayed(),
                    }
                }),
                refused,
            )
        } else {
            (FailureBatchProgress::Yielded, refused)
        }
    }

    /// Lower-level algorithm controls only. It creates no AuditedFailure and
    /// is absent from production; real-frame tests cover canonical custody.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_algorithm_failure_for_test<S: OperationSink>(
        &mut self,
        failure: &SealFailure,
        finalizer: &mut impl H3EvidenceSource,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (FailureApplyOutcome, u64) {
        let h3 = if self.mode == FeedMode::Joint
            && self.accepts_failure(failure)
            && disposition_of(failure.gap) == SealFailureDisposition::Fallback
        {
            finalizer.take_h3_disposition()
        } else {
            H3DispositionEvidence::genesis()
        };
        self.apply_failure_inner(
            failure,
            &h3,
            model,
            ledger,
            reducer,
            keyuse,
            instance,
            sink,
            assoc_fallback,
        )
    }

    /// Apply one seal failure: real loss invalidates live operation
    /// authority before history-only disposal, preserving observed
    /// S1 completions as unknown-key rows beside the counted loss;
    /// proof-only refusal with an explicit complete H3 stream
    /// replays retained calls once in order through ordinary S1;
    /// anything transient or completeness-unproven holds staging
    /// intact. The H3 receipt is borrowed from the same original
    /// completed audit; this path never takes the finalizer again.
    /// Invalidation terminals and fallback effects feed the key-use
    /// reducer too (open rows close as Unknown on loss; fallback
    /// rows are unknown-key S1Only — object facts are never
    /// invented in fallback). Returns the outcome plus fallback
    /// per-edge bound refusals for `semantic_refused`.
    #[allow(clippy::too_many_arguments)] // Staging borrows the exact pipeline facts plus the model for retirement.
    #[cfg(test)]
    fn apply_failure_inner<S: OperationSink>(
        &mut self,
        failure: &SealFailure,
        h3: &H3DispositionEvidence,
        model: &ObjectSemantics,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (FailureApplyOutcome, u64) {
        // A foreign receipt has no authority even over pending releases.
        if !self.accepts_failure(failure) {
            return (FailureApplyOutcome::Ignored, 0);
        }
        // Ledger contact flushes pended releases first (C4).
        self.flush_pending_releases(ledger);
        // Matching old-domain contact may release already-owned charges,
        // but a degraded feed never consumes semantic evidence again.
        if self.mode != FeedMode::Joint {
            return (FailureApplyOutcome::Ignored, 0);
        }
        // Contention-failed takes retry with staging intact, like
        // the production batch path through the audited disposition.
        match failure.delivery_disposition() {
            SealFailureDisposition::Retry => {
                // Transient waits keep staging, but never swallow
                // the refusal's own invalidations (N3).
                keyuse.apply_invalidations(&failure.effects, model);
                (FailureApplyOutcome::Retried, 0)
            }
            SealFailureDisposition::HistoryLoss => {
                // The failure's own invalidations close affected key
                // associations BEFORE loss disposal emits their
                // Unknown terminals (H9 §66).
                keyuse.apply_invalidations(&failure.effects, model);
                self.dispose_as_loss(
                    reducer,
                    keyuse,
                    instance,
                    sink,
                    Some(&mut *ledger),
                    assoc_fallback.as_deref_mut(),
                );
                // Bulk loss disposal preserves observed S1
                // completions as unknown-key rows beside the counted
                // `record_lost`; custody still releases to the ledger
                // and association mints ride the fallback (the ledger
                // cannot back both roles at once).
                let disposed = self.preserve_and_dispose_below_barrier(
                    None,
                    Some(ledger),
                    instance,
                    keyuse,
                    None,
                    assoc_fallback.as_deref_mut(),
                );
                self.close_segment(true, segment_resumable_after(failure.gap), failure.fence);
                (FailureApplyOutcome::Degraded { disposed }, 0)
            }
            SealFailureDisposition::Fallback => {
                match h3 {
                    H3DispositionEvidence::Clean {
                        staged_max,
                        pending_floor: None,
                    } if self.covered_by(*staged_max) => {
                        // Fallback replays staged S1 without object
                        // proof: the failure's invalidations close
                        // affected associations FIRST, so replayed
                        // terminals cannot complete unproved bindings.
                        keyuse.apply_invalidations(&failure.effects, model);
                        let (replayed, refused) = self.replay_staged(
                            reducer,
                            keyuse,
                            instance,
                            sink,
                            Some(&mut *ledger),
                            assoc_fallback.as_deref_mut(),
                        );
                        self.close_segment(
                            false,
                            segment_resumable_after(failure.gap),
                            failure.fence,
                        );
                        (FailureApplyOutcome::FellBack { replayed }, refused)
                    }
                    H3DispositionEvidence::StagedLoss { .. } | H3DispositionEvidence::Exhausted => {
                        // H3's own stream is lossy, so object proof
                        // for the staged calls is gone with it:
                        // real-loss treatment (invalidate, then
                        // dispose), with their observed S1
                        // completions preserved as unknown-key rows
                        // beside the counted `record_lost`.
                        keyuse.apply_invalidations(&failure.effects, model);
                        self.dispose_as_loss(
                            reducer,
                            keyuse,
                            instance,
                            sink,
                            Some(&mut *ledger),
                            assoc_fallback.as_deref_mut(),
                        );
                        let disposed = self.preserve_and_dispose_below_barrier(
                            None,
                            Some(ledger),
                            instance,
                            keyuse,
                            None,
                            assoc_fallback,
                        );
                        self.close_segment(
                            true,
                            segment_resumable_after(failure.gap),
                            failure.fence,
                        );
                        (FailureApplyOutcome::Degraded { disposed }, 0)
                    }
                    _ => {
                        // Completeness holds keep staging, but never
                        // swallow the refusal's own invalidations
                        // (N3).
                        keyuse.apply_invalidations(&failure.effects, model);
                        (FailureApplyOutcome::HeldForCompleteness, 0)
                    }
                }
            }
        }
    }

    /// Whether an H3 Clean receipt covers every staged position: the
    /// explicit completeness the fallback requires.
    fn covered_by(&self, staged_max: u64) -> bool {
        self.staged
            .back()
            .is_none_or(|call| call.position <= staged_max)
    }

    /// Flush ledger-less fallback releases on ledger contact (C4).
    pub(crate) fn flush_pending_releases(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        for (native, ticket, bytes) in self.pending_releases.drain(..) {
            match native {
                Some(native) => ledger.release_collected(native, ticket),
                None => ledger.release(ticket, bytes),
            }
        }
    }

    /// Test-only: whether releases still pend (the flush-queue
    /// differential asserts none survive a flush).
    #[cfg(test)]
    pub(crate) fn has_pending_releases_for_test(&self) -> bool {
        !self.pending_releases.is_empty()
    }

    /// Dispose staged payloads at or below `barrier` as history-only
    /// (C5): counted, frontier-advanced, never reduced, never
    /// re-staged. Payloads above the barrier stay queued for their
    /// seals. `None` (a barrier-less exhaustion void) disposes
    /// everything: nothing above an unknown void is provable.
    /// Releases go to the ledger when present, else pend for the
    /// next ledger contact. Returns the disposed count. Test-only:
    /// production C5 preserves observed completions through
    /// [`Self::preserve_and_dispose_below_barrier`]; this pure form
    /// is the tests' barrier/frontier/custody handle.
    #[cfg(test)]
    pub(crate) fn dispose_below_barrier(
        &mut self,
        barrier: Option<u64>,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        self.dispose_pure_below_barrier(barrier, ledger)
    }

    /// Discard every staged head as watchdog stuck-session loss
    /// (scoped running-rearm recovery only): the stuck session's
    /// staged calls can never reduce, so the recovery drops the whole
    /// queue without reducing, preserving or replaying any head. Each
    /// popped head releases custody exactly (no ledger leak, no
    /// under-charge), advances the frontier and counts as disposed
    /// history (`record_lost`); the live reducer, S1 counts and
    /// already-minted associations are untouched. Memory-only and
    /// bounded by the staging caps — the same nature as the ledger's
    /// own role-release walk — so no work-credit accounting applies.
    /// Feed mode is untouched: the fenced void the re-arm breaks for
    /// still ends the segment on its own delivery. Returns the
    /// discarded depth.
    pub(crate) fn discard_staged_as_stuck_loss(
        &mut self,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        self.dispose_pure_below_barrier(None, ledger)
    }

    /// The pure disposal core shared by the test-only handle above
    /// and the ledger-less preservation fallback below: pop heads at
    /// or below `barrier`, release custody, advance the frontier and
    /// count disposed history. Never reduces.
    fn dispose_pure_below_barrier(
        &mut self,
        barrier: Option<u64>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        let mut disposed = 0;
        while let Some(front) = self.staged.front() {
            if !barrier.is_none_or(|at| front.position <= at) {
                break;
            }
            let head = self.staged.pop_front().expect("front verified above");
            let bytes = head.charged_bytes();
            let (position, native) = (head.position, head.resource_native);
            drop(head);
            self.release_or_pend(ledger.as_deref_mut(), position, bytes, native);
            self.frontier = self.frontier.max(position);
            self.history_disposed = self.history_disposed.saturating_add(1);
            disposed += 1;
        }
        disposed
    }

    /// Dispose staged payloads at or below `barrier` like
    /// [`Self::dispose_below_barrier`], but preserve their observed
    /// S1 completions first: each popped head reduces through a
    /// throwaway S1 — never the live reducer, so live machines,
    /// counts and pairing are untouched — with effects into a
    /// throwaway key-use reducer, which then invalidates (truncated
    /// opens close as Unknown, never fabricated completions) and
    /// merges its unknown summaries and evidence into `keyuse`.
    /// Every popped head still advances the frontier, releases
    /// custody and counts as disposed history (`record_lost`); late
    /// seals hold as before. Payloads above the barrier stay queued.
    /// Without any association ledger (direct unit-test delivery
    /// only; production always carries the scene fallback) there is
    /// nothing to mint preserved associations from, so disposal
    /// stays pure counts-only. Returns the disposed count.
    pub(crate) fn preserve_and_dispose_below_barrier(
        &mut self,
        barrier: Option<u64>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        instance: RegistryInstanceId,
        keyuse: &mut KeyUseReducer,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        if shared.is_none() && fallback.is_none() {
            return self.dispose_pure_below_barrier(barrier, ledger);
        }
        let mut throwaway = EdgeSemantics::default();
        let mut preserved = KeyUseReducer::new();
        let mut outer = NoSink;
        let mut disposed = 0;
        {
            let mut tee = KeyUseTee::new(&mut outer, &mut preserved, instance, shared, fallback);
            while let Some(front) = self.staged.front() {
                if !barrier.is_none_or(|at| front.position <= at) {
                    break;
                }
                let head = self.staged.pop_front().expect("front verified above");
                // Conservative unbound, like the budgeted disposal arm:
                // no seal evidence, so `internal=false` always and inner
                // calls disposed here read `unbound`.
                throwaway.observe_with_effects(&head.facts, &head.origin, &mut tee);
                let bytes = head.charged_bytes();
                let (position, native) = (head.position, head.resource_native);
                drop(head);
                self.release_or_pend(ledger.as_deref_mut(), position, bytes, native);
                self.frontier = self.frontier.max(position);
                self.history_disposed = self.history_disposed.saturating_add(1);
                disposed += 1;
            }
            throwaway.invalidate_with_effects(&mut tee);
        }
        keyuse.absorb_preserved(preserved);
        disposed
    }

    /// Release one popped head's ticket and bytes to the ledger when
    /// present, else pend it for the next ledger contact (C4).
    fn release_or_pend(
        &mut self,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        position: u64,
        bytes: u64,
        native: Option<crate::attach::capture::NativeDomainId>,
    ) {
        match ledger {
            Some(ledger) => match native {
                Some(native) => ledger.release_collected(native, position),
                None => ledger.release(position, bytes),
            },
            None => self.pending_releases.push((native, position, bytes)),
        }
    }

    /// Ordered capacity fallback (C4): replay every retained payload
    /// once in original H3 order through ordinary S1 (no receipts —
    /// fallback rows are unknown-key, never invented object facts),
    /// then continue S1Only. The driver calls this when staging
    /// cannot hold the order (Full, missing ledger, unsealable with
    /// queued calls): reducing a later fact direct would overtake
    /// queued calls. Releases to the ledger when present, else pends
    /// them for the next ledger contact. Sets `fell_back` (S1
    /// preserved without object proof, like proof-only fallback).
    /// Returns the replay count plus per-edge bound refusals.
    pub(crate) fn ordered_fallback<S: OperationSink>(
        &mut self,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (usize, u64) {
        // Staging order is arrival order (positions strictly ascend),
        // so replaying it is complete by construction — no H3 receipt
        // needed, unlike proof-only fallback across a seal gap.
        let (replayed, refused) =
            self.replay_staged(reducer, keyuse, instance, sink, ledger, assoc_fallback);
        // Ordered fallbacks are local capacity/shape endings: the
        // next clean point may resume Joint for a fresh segment.
        self.close_segment(false, true, None);
        (replayed, refused)
    }

    /// Invalidate live operation authority (terminals first), before
    /// any disposal accounting. Terminals feed the key-use reducer
    /// too, so open rows close as Unknown instead of leaking.
    fn dispose_as_loss<S: OperationSink>(
        &self,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let mut tee = KeyUseTee {
            outer: sink,
            keyuse,
            instance,
            shared,
            fallback,
            source: None,
        };
        reducer.invalidate_with_effects(&mut tee);
    }

    /// Replay every retained payload once in original H3 order
    /// through ordinary S1 (S1Only: no receipts — fallback rows are
    /// unknown-key, never invented object facts), reserving H3
    /// resources per replay (N14). Effects feed the key-use reducer
    /// too. Releases to the ledger when present, else pends for the
    /// next ledger contact (C4). On mid-fallback resource refusal,
    /// live S1 invalidates with terminals teed (no leaked opens),
    /// the failed head disposes as history, and every remaining
    /// payload disposes with its observed S1 completion preserved as
    /// an unknown-key row beside the counted `record_lost` (throwaway
    /// S1 — live stays invalidated, exactly like the seal-loss arms).
    /// Returns the replay count plus per-edge bound refusals.
    fn replay_staged<S: OperationSink>(
        &mut self,
        reducer: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        instance: RegistryInstanceId,
        sink: &mut S,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        mut assoc_fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> (usize, u64) {
        let mut replayed = 0;
        let mut refused = 0u64;
        while let Some(head) = self.staged.pop_front() {
            let bytes = head.charged_bytes();
            let position = head.position;
            let native = head.resource_native;
            self.frontier = self.frontier.max(position);
            // Legacy heads on a reserver-less ledger carry no
            // resource custody: release the staged charge before
            // replay so the replayed open can mint its association
            // at a byte limit (N15 capacity fallback). Collected
            // heads hold custody through replay: the assoc mint
            // joins the live staged reservation. Legacy heads on a
            // resource-backed ledger keep the same order — their
            // staged charge holds a real lease — but mint
            // separately: source `None` takes no credit and joins
            // nothing. A ledger-less fallback still queues the
            // legacy release early (the unavailable ledger may
            // still hold the lease; nothing is refunded here).
            let legacy = head.resource_origin.is_none();
            let early_release = legacy && !ledger.as_ref().is_some_and(|held| held.has_reserver());
            if early_release {
                self.release_or_pend(ledger.as_deref_mut(), position, bytes, native);
            }
            let failed = {
                let mut tee = KeyUseTee {
                    outer: &mut *sink,
                    keyuse: &mut *keyuse,
                    instance,
                    shared: ledger.as_deref_mut(),
                    fallback: assoc_fallback.as_deref_mut(),
                    source: head.resource_origin.as_ref(),
                };
                match reducer.observe_joint_with_resources(
                    &head.facts,
                    &head.origin,
                    &[],
                    &crate::keymeta::CompletionEvidence::NONE,
                    // Seal-less fallback replay: no gap evidence,
                    // so internal stays unproven (conservative).
                    false,
                    &mut tee,
                ) {
                    Ok(head_refused) => {
                        refused = refused.saturating_add(head_refused);
                        self.reduced = self.reduced.saturating_add(1);
                        self.fallback_replayed = self.fallback_replayed.saturating_add(1);
                        replayed += 1;
                        false
                    }
                    Err(_) => {
                        reducer.invalidate_with_effects(&mut tee);
                        self.history_disposed = self.history_disposed.saturating_add(1);
                        true
                    }
                }
            };
            drop(head);
            if !early_release {
                self.release_or_pend(ledger.as_deref_mut(), position, bytes, native);
            }
            if failed {
                // Live S1 is already invalidated above, so the
                // throwaway preservation applies unchanged: the
                // remainder rows unknown-key beside its counted
                // loss. Without any association ledger (direct
                // unit-test delivery only) this stays pure
                // counts-only, like the seal-loss arms.
                self.preserve_and_dispose_below_barrier(
                    None,
                    ledger,
                    instance,
                    &mut *keyuse,
                    None,
                    assoc_fallback,
                );
                break;
            }
        }
        (replayed, refused)
    }
}

// ---------------------------------------------------------------------------
// Key-use rows: positional receipts joined to operation transitions
// ---------------------------------------------------------------------------

/// Categories whose S1 activity never binds a key (H9 §62/S3): the
/// reducer drops their receipts at observe time (counted, never
/// silent) and their terminals aggregate as `not_applicable` —
/// existing S1 units, no fabricated missing-key starts.
const NOT_APPLICABLE_CATEGORIES: [&str; 4] =
    ["generate_key", "generate_key_pair", "digest", "direct"];

/// Categories whose receipt-less terminals aggregate as
/// `role_unavailable` (H9 §82): KEM calls without a bound qualified
/// receipt prove no role. Bound qualified KEM receipts resolve
/// independently to their usable metadata outcome; only the
/// receipt-less or unproved terminal maps here. S1 mechanism
/// activity is untouched either way.
const ROLE_UNAVAILABLE_CATEGORIES: [&str; 2] = ["encapsulate", "decapsulate"];

/// Whether an operation category binds key receipts. Generation,
/// ordinary digest and reference-only directs never bind. KEM binds
/// its qualified receipts; receipt-less terminals still partition
/// `role_unavailable` via [`unbound_reason_for`].
pub(crate) fn binds_keys(category: &str) -> bool {
    !NOT_APPLICABLE_CATEGORIES.contains(&category)
}

/// The frozen unknown-key reason for a receipt-less terminal of one
/// category (H9 §82): KEM reports role unavailable, generation and
/// ordinary digest stay not-applicable, everything else is unbound.
pub(crate) fn unbound_reason_for(category: &str) -> &'static str {
    if ROLE_UNAVAILABLE_CATEGORIES.contains(&category) {
        "role_unavailable"
    } else if NOT_APPLICABLE_CATEGORIES.contains(&category) {
        "not_applicable"
    } else {
        "unbound"
    }
}

/// The frozen unknown-key reason for a same-thread nested
/// re-entrant call's terminal (controller ruling v080-nss-ec-double
/// R2, 2026-11-21; renamed neutral in R3): the call started and
/// ended on one thread strictly inside another open call on the same
/// session (the known instance is the NSS softoken EC-keygen pairwise
/// self-test; a same-thread nested call from an application signal
/// handler or a provider callback nests too, so the issuer is never
/// proven), so the inner key join is withheld under this reason.
/// A named unknown row — never a dropped terminal.
pub(crate) const SAME_THREAD_NESTED_REASON: &str = "same_thread_nested";

/// The frozen unknown-key reason for a receipt-less terminal:
/// same-thread nested re-entry names itself whatever the category
/// (the re-entry explains the missing receipt, subsuming the
/// category default); everything else keeps [`unbound_reason_for`].
pub(crate) fn unknown_reason_for(category: &str, internal: bool) -> &'static str {
    if internal {
        SAME_THREAD_NESTED_REASON
    } else {
        unbound_reason_for(category)
    }
}

/// The frozen public unit for one category: message contexts count
/// contexts, never signatures; everything else counts operations.
pub(crate) fn unit_for(category: &str) -> &'static str {
    match category {
        "message_encrypt" | "message_decrypt" | "message_sign" | "message_verify" => {
            "message_contexts"
        }
        _ => "operations",
    }
}

/// The frozen role label for one key role (H9 §82): shared by
/// aggregate reservation and the projection's rows, so admission
/// and publication cannot disagree on buckets.
pub(crate) fn role_label(role: KeyRole) -> &'static str {
    match role {
        KeyRole::OperationKey => "key",
        KeyRole::WrappingKey => "wrapping_key",
        KeyRole::WrappedKey => "wrapped_object",
        KeyRole::BaseKey => "base_key",
        KeyRole::UnwrappingKey => "unwrapping_key",
        KeyRole::EncapsulationKey => "encapsulation_key",
        KeyRole::DecapsulationKey => "decapsulation_key",
        KeyRole::Other => "other",
    }
}

/// The frozen metadata-at-use label for one established key label:
/// shared by aggregate reservation and the projection's rows, so
/// admission and publication cannot disagree on buckets.
pub(crate) fn metadata_label(label: crate::semantics_objects::KeyLabel) -> &'static str {
    use crate::semantics_objects::KeyLabel;
    use crate::semantics_objects::PqcCode;
    use p11scope_ebpf_common::object_policy::SafeCurve;
    match label {
        KeyLabel::Rsa { modulus_bits } => match modulus_bits {
            1024 => "rsa_1024",
            2048 => "rsa_2048",
            3072 => "rsa_3072",
            4096 => "rsa_4096",
            _ => "rsa_other",
        },
        KeyLabel::Aes { value_len } => match value_len {
            16 => "aes_128",
            24 => "aes_192",
            32 => "aes_256",
            _ => "aes_other",
        },
        KeyLabel::Ec { curve } => match curve {
            SafeCurve::Secp256r1 => "ec_p256",
            SafeCurve::Secp384r1 => "ec_p384",
            SafeCurve::Secp521r1 => "ec_p521",
            // R2 new-site: Montgomery/Edwards curve names.
            SafeCurve::X25519 => "x25519",
            SafeCurve::X448 => "x448",
            SafeCurve::Ed25519 => "ed25519",
            SafeCurve::Ed448 => "ed448",
        },
        // R2 new-site: HKDF and generic-secret sizes in bits.
        KeyLabel::Hkdf { value_len } => match value_len {
            12 => "hkdf_96",
            16 => "hkdf_128",
            24 => "hkdf_192",
            32 => "hkdf_256",
            48 => "hkdf_384",
            _ => "hkdf_other",
        },
        KeyLabel::GenericSecret { value_len } => match value_len {
            12 => "generic_96",
            16 => "generic_128",
            24 => "generic_192",
            32 => "generic_256",
            48 => "generic_384",
            _ => "generic_other",
        },
        // F16 (7.05 PQC): the closed eighteen-value vocabulary,
        // exhaustive by construction (see `PqcCode`).
        KeyLabel::Pqc(code) => match code {
            PqcCode::MlDsa44 => "ml_dsa_44",
            PqcCode::MlDsa65 => "ml_dsa_65",
            PqcCode::MlDsa87 => "ml_dsa_87",
            PqcCode::MlKem512 => "ml_kem_512",
            PqcCode::MlKem768 => "ml_kem_768",
            PqcCode::MlKem1024 => "ml_kem_1024",
            PqcCode::SlhDsaSha2128s => "slh_dsa_sha2_128s",
            PqcCode::SlhDsaShake128s => "slh_dsa_shake_128s",
            PqcCode::SlhDsaSha2128f => "slh_dsa_sha2_128f",
            PqcCode::SlhDsaShake128f => "slh_dsa_shake_128f",
            PqcCode::SlhDsaSha2192s => "slh_dsa_sha2_192s",
            PqcCode::SlhDsaShake192s => "slh_dsa_shake_192s",
            PqcCode::SlhDsaSha2192f => "slh_dsa_sha2_192f",
            PqcCode::SlhDsaShake192f => "slh_dsa_shake_192f",
            PqcCode::SlhDsaSha2256s => "slh_dsa_sha2_256s",
            PqcCode::SlhDsaShake256s => "slh_dsa_shake_256s",
            PqcCode::SlhDsaSha2256f => "slh_dsa_sha2_256f",
            PqcCode::SlhDsaShake256f => "slh_dsa_shake_256f",
        },
    }
}

/// The usable metadata-at-use label (H9 §72): resolved-only (own
/// established or pair-inherited size), valid attribution,
/// non-conflicting required fields. Decides
/// admission: usable receipts reserve proved aggregate buckets;
/// unusable ones count in fixed unknown summaries. Later-learned
/// metadata never rewrites a bucket's label: receipts carry the
/// join-time snapshot, and each label is its own bucket.
fn usable_label(receipt: &KeyReceipt) -> Option<&'static str> {
    use crate::semantics_objects::KeyLabel;
    use p11scope_ebpf_common::object_policy::SafeAttributeKind;
    if !receipt.attribution_valid {
        return None;
    }
    let label = receipt.label?;
    let required = match label {
        KeyLabel::Aes { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ValueLen))
        }
        KeyLabel::Rsa { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ModulusBits))
        }
        KeyLabel::Ec { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::EcParams))
        }
        // R2 new-site: HKDF and generic-secret labels need their
        // class, key type and value length all non-conflicting.
        KeyLabel::Hkdf { .. } | KeyLabel::GenericSecret { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ValueLen))
        }
        // F16 (7.05 PQC): a usable PQC label needs its class, key
        // type and parameter set all non-conflicting.
        KeyLabel::Pqc(..) => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ParameterSet))
        }
    };
    if receipt.metadata.conflicted & required != 0 {
        return None;
    }
    Some(metadata_label(label))
}

/// The metadata label a receipt rows under: its usable established
/// label, or — for any proved object (first-observed under DEMO-4
/// late attach, or created in the observed window but never given an
/// established type/size, such as a key whose creation template
/// omitted the type or whose attributes were never read back) with
/// valid attribution, no established label and no metadata conflict
/// — the honest `unknown` label. The per-key row is kept with the
/// object id and its exact counts; no type or size is guessed
/// (incomplete requested triples still never label; complete ones
/// establish on successful creation per the v3 R2 amendment). Calls
/// happened on a proved key, so its row shows. Later learned
/// metadata never rewrites this snapshot: a later use after an
/// established attribute read buckets under its own label.
fn row_label(receipt: &KeyReceipt) -> Option<&'static str> {
    if let Some(label) = usable_label(receipt) {
        return Some(label);
    }
    if receipt.attribution_valid && receipt.label.is_none() && receipt.metadata.conflicted == 0 {
        return Some(crate::key_operation_projection::METADATA_UNKNOWN);
    }
    None
}

/// The unknown reason for an unusable label: any conflict at use
/// reports conflicting, otherwise unknown.
fn metadata_reason(receipt: &KeyReceipt) -> &'static str {
    if receipt.metadata.conflicted != 0 {
        "metadata_conflicting"
    } else {
        "metadata_unknown"
    }
}

/// One retained proved-key aggregate bucket key: (instance, object,
/// category, role, metadata_at_use) (H9 §81). The 65,536 ceiling
/// counts these keys: operations sharing one update its counters
/// without new slots; roles and metadata-at-use labels are separate
/// buckets. Carries no raw handles (the object is the opaque exact
/// observation) and no metadata values (frozen labels only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AggKey {
    pub instance: RegistryInstanceId,
    pub object: u64,
    pub category: &'static str,
    pub role: &'static str,
    pub metadata: &'static str,
}

/// One retained proved-key aggregate's counters. The row equation
/// `started = completed + failed + cancelled + unknown + active +
/// key_join_lost` holds before counter saturation. Buckets are
/// never evicted: refused associations land in fixed counters, and
/// terminal increments move within the reserved bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AggCounters {
    pub started: u64,
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub unknown: u64,
    pub active: u64,
    pub key_join_lost: u64,
}

impl AggCounters {
    fn add(&mut self, outcome: OperationOutcome) {
        match outcome {
            OperationOutcome::Completed => self.completed = self.completed.saturating_add(1),
            OperationOutcome::Failed => self.failed = self.failed.saturating_add(1),
            OperationOutcome::Cancelled => self.cancelled = self.cancelled.saturating_add(1),
            OperationOutcome::Unknown => self.unknown = self.unknown.saturating_add(1),
        }
    }
}

/// One fixed unknown-key summary's counters (H9 §82): terminal
/// outcomes partitioned once per primary operation role, plus live
/// unknown-key activity. Fixed vocabulary — always admitted, never
/// a positive row, never a capacity refusal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UnknownCounters {
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub unknown: u64,
    pub active: u64,
    /// By-number mechanism detail (v9): (mechanism id, terminals)
    /// pairs, the first [`Self::mech_len`] valid, allocation-free
    /// (terminals never allocate). Past
    /// [`MAX_UNKNOWN_MECHANISMS_PER_BUCKET`] distinct ids, new ids
    /// refuse into [`KeyUseEvidence::unknown_mechanism_refused`]
    /// while the counters above stay exact.
    pub mechs: [(u64, u64); MAX_UNKNOWN_MECHANISMS_PER_BUCKET],
    pub mech_len: u8,
}

impl UnknownCounters {
    fn add(&mut self, outcome: OperationOutcome) {
        match outcome {
            OperationOutcome::Completed => self.completed = self.completed.saturating_add(1),
            OperationOutcome::Failed => self.failed = self.failed.saturating_add(1),
            OperationOutcome::Cancelled => self.cancelled = self.cancelled.saturating_add(1),
            OperationOutcome::Unknown => self.unknown = self.unknown.saturating_add(1),
        }
    }

    /// Keep one terminal's by-number attribution: bump a retained
    /// id, fill the next inline slot, or refuse (`false`) past the
    /// per-bucket cap. Allocation-free.
    fn keep_mechanism(&mut self, id: u64) -> bool {
        self.merge_mechanism(id, 1)
    }

    /// Merge one absorbed (id, terminals) pair: bump a retained id
    /// by the full count, fill the next inline slot with it, or
    /// refuse (`false`) past the per-bucket cap. Allocation-free.
    fn merge_mechanism(&mut self, id: u64, terminals: u64) -> bool {
        let len = usize::from(self.mech_len);
        if let Some(pair) = self.mechs[..len].iter_mut().find(|pair| pair.0 == id) {
            pair.1 = pair.1.saturating_add(terminals);
            return true;
        }
        if len >= MAX_UNKNOWN_MECHANISMS_PER_BUCKET {
            return false;
        }
        self.mechs[len] = (id, terminals);
        self.mech_len = len as u8 + 1;
        true
    }

    /// Whether any counter is nonzero: only live summaries publish.
    pub(crate) fn is_live(&self) -> bool {
        self.completed != 0
            || self.failed != 0
            || self.cancelled != 0
            || self.unknown != 0
            || self.active != 0
    }
}

/// The fixed unknown-summary category vocabulary: every S1 category
/// the reducer can observe (11 machine + 9 direct + the
/// `operation` / `direct` / `unknown` fallbacks). Mirrors the frozen
/// contract table; the schema contract test pins them equal.
pub(crate) const UNKNOWN_CATEGORIES: [&str; 23] = [
    "digest",
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "sign_recover",
    "verify_recover",
    "message_encrypt",
    "message_decrypt",
    "message_sign",
    "message_verify",
    "generate_key",
    "generate_key_pair",
    "wrap",
    "unwrap",
    "derive",
    "encapsulate",
    "decapsulate",
    "wrap_authenticated",
    "unwrap_authenticated",
    "operation",
    "direct",
    "unknown",
];

/// The fixed unknown-summary reason vocabulary (H9 §82 plus the
/// R2 same-thread nested re-entry reason). Mirrors the frozen
/// contract table; the schema contract test pins them equal.
pub(crate) const UNKNOWN_REASONS: [&str; 7] = [
    "unbound",
    "key_join_lost",
    "metadata_unknown",
    "metadata_conflicting",
    "role_unavailable",
    "not_applicable",
    SAME_THREAD_NESTED_REASON,
];

/// Fixed unknown summaries: every category × reason pair exists, so
/// terminal increments never allocate. Index `category * 7 + reason`
/// in the tables above.
pub(crate) const UNKNOWN_BUCKETS: usize = 23 * 7;
/// Distinct mechanism ids one unknown summary retains for v9
/// detail (inline, allocation-free: terminals never allocate).
/// Past the per-bucket cap, new ids refuse into
/// [`KeyUseEvidence::unknown_mechanism_refused`] while row counters
/// stay exact.
pub(crate) const MAX_UNKNOWN_MECHANISMS_PER_BUCKET: usize = 8;

/// The fixed-summary index for one (category, reason) pair. Total:
/// S1 categories and reducer reasons always land in-vocabulary (a
/// debug assertion guards that), and anything else folds into the
/// `unknown`/`unbound` summary rather than allocating or refusing.
fn unknown_index(category: &str, reason: &str) -> usize {
    let cat = UNKNOWN_CATEGORIES
        .iter()
        .position(|known| *known == category)
        .unwrap_or_else(|| {
            debug_assert!(false, "S1 categories stay within the frozen 23");
            UNKNOWN_CATEGORIES
                .iter()
                .position(|known| *known == "unknown")
                .expect("frozen fallback row")
        });
    let why = UNKNOWN_REASONS
        .iter()
        .position(|known| *known == reason)
        .unwrap_or_else(|| {
            debug_assert!(false, "unknown reasons stay within the frozen 7");
            UNKNOWN_REASONS
                .iter()
                .position(|known| *known == "unbound")
                .expect("frozen fallback reason")
        });
    cat * UNKNOWN_REASONS.len() + why
}

/// Explicit key-use evidence: association outcomes, never silent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KeyUseEvidence {
    /// Admitted receipt-less operations at terminal (S1Only starts,
    /// unassociated starts, async starts): definite S1, unknown key.
    pub unknown_key_rows: u64,
    /// Ends observed without their start (stream splice; unreachable
    /// from one reducer pass): fixed-counter outcomes, no fabricated
    /// starts.
    pub orphan_ends: u64,
    /// Receipts outside the classified role vocabulary.
    pub unclassified_roles: u64,
    /// True once any association was refused at full budget: the
    /// projection's semantic coverage is PARTIAL from then on.
    pub partial: bool,
    /// Associations refused at N+1 (started or direct-completed
    /// without a reserved aggregate slot): S1 preserved, key row
    /// omitted.
    pub rows_refused: u64,
    /// Terminals that landed without a reserved bucket (refused
    /// starts and refused directs): counted, allocation-free, never
    /// rows.
    pub refused_terminals: u64,
    /// Receipts dropped because their category never binds keys
    /// (generation, ordinary digest, reference-only directs, KEM).
    pub dropped_receipts: u64,
    /// Active associations ended by retirement before their S1
    /// terminal (`key_join_lost` applications).
    pub join_lost: u64,
    /// Exact duplicate starts refused without touching the retained
    /// custody (same instance and operation identity delivered
    /// twice): counted, never an overwrite.
    pub duplicate_starts: u64,
    /// Terminal lengths disagreeing with the operation's retained
    /// corroboration (keymeta §5.4): counted as the named
    /// `corroboration_mismatch` residual, never a conflict.
    pub corroboration_mismatches: u64,
    /// Wrapped-material parks refused past the park budget (the
    /// aggregate capacity): counted as the named
    /// `wrapped_park_refused` gap, never silent, never a row, never
    /// coverage loss.
    pub parked_refused: u64,
    /// Unknown-summary terminals whose mechanism detail was refused
    /// past [`MAX_UNKNOWN_MECHANISMS_PER_BUCKET`]: counted as the
    /// named `unknown_mechanism_rows_refused` gap, never silent,
    /// never a row, never coverage loss (row counters stay exact).
    pub unknown_mechanism_refused: u64,
}

/// One inferred key's lifecycle status (keymeta §10.2): unknown
/// (no evidence, or evidence outside every map), inferred, conflicting
/// (two distinct values, or an incompatible established fact), or
/// unsupported (evidence exists but the subset has no map). Families
/// never report unsupported: unlisted mechanisms are unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum InferredStatus {
    #[default]
    Unknown,
    Inferred,
    Conflicting,
    Unsupported,
}

/// One row's inferred family accumulation (keymeta §4.4): the first
/// value stays pinned with its supporting completions, a second
/// distinct specific family rides the conflict pair, and further
/// distinct values count without listing. The `secret` superclass
/// accumulates beside any family and never flips. `completions`
/// counts every completion carrying family evidence (specific,
/// secret-beside and further values alike); `value_completions`
/// counts the first value's own support for the `-v` pair display.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct FamilyState {
    pub status: InferredStatus,
    pub value: Option<crate::keymeta::KeyFamily>,
    pub completions: u64,
    pub value_completions: u64,
    pub conflict_value: Option<crate::keymeta::KeyFamily>,
    pub conflict_completions: u64,
    pub further: u64,
    pub reason: Option<&'static str>,
    /// Seen further-value bitmask (discriminant bits): repeats never
    /// double-count `further`.
    pub further_seen: u32,
}

/// One row's inferred size accumulation (keymeta §5.4): same
/// keep-first-two-count-extras rule as families. "Same size" means
/// same detail kind plus size params — the evidence tag does not
/// count, and the detail keeps the first tag. `unsupported` never
/// overwrites `inferred` and never flips.
/// RSA further values track exactly in a 1985-bit bitmap (64..=2048
/// modulus octets); wrapped-material further values track exactly in
/// an 8192-bit bitmap (0..=8191 material octets, the
/// [`crate::keymeta::WRAPPED_MATERIAL_MAX`] admission bound); the
/// remaining non-RSA kinds deduplicate in a capped set (their finite
/// total is 20 — 3 EC, 2 EdDSA, 3 DSA, 12 PQC — so the cap never
/// binds them).
pub(crate) const FURTHER_SEEN_CAP: usize = 64;
/// RSA admitted octet bounds (§5.2): 64..=2048 inclusive.
pub(crate) const RSA_FURTHER_MIN: u64 = 64;
pub(crate) const RSA_FURTHER_MAX: u64 = 2048;
/// Bitmap words covering the 1985 RSA octets (32×64).
pub(crate) const RSA_FURTHER_WORDS: usize = 32;
/// Bitmap words covering the 8192 wrapped-material octets (128×64).
pub(crate) const WRAPPED_FURTHER_WORDS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct SizeState {
    pub status: InferredStatus,
    pub detail: Option<(crate::keymeta::SizeDetail, crate::keymeta::EvidenceTag)>,
    pub completions: u64,
    pub conflict_detail: Option<(crate::keymeta::SizeDetail, crate::keymeta::EvidenceTag)>,
    pub further: u64,
    pub reason: Option<&'static str>,
    /// Remembered non-RSA, non-wrapped further size details for
    /// repeat suppression (capped at [`FURTHER_SEEN_CAP`]; tags never
    /// compared; the finite kinds total 20, so the cap never binds).
    pub further_seen: Vec<crate::keymeta::SizeDetail>,
    /// Exact RSA further-octet bitmap, bit `octets - 64`.
    pub rsa_further_seen: [u64; RSA_FURTHER_WORDS],
    /// Exact wrapped-material further-octet bitmap, bit
    /// `material_octets`, allocated on the first wrapped further
    /// value: rows without wrapped conflicts carry no bitmap.
    pub wrapped_further_seen: Option<Box<[u64; WRAPPED_FURTHER_WORDS]>>,
}

/// One completion's size input after flag/trailer resolution: the
/// flag is off, the flag was on but the sizes lane failed to start
/// (key rows continue without lengths), the completion carried no
/// trailer, the trailer was BPF-unavailable, or a length value
/// arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SizeInput {
    Off,
    SizesUnavailable,
    NoEvidence,
    Unavailable,
    Value(u64),
}

/// One proved row's inferred keys (keymeta §10.2): family (both
/// modes) and size (flag-on lengths only).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct RowInference {
    pub family: FamilyState,
    pub size: SizeState,
}

impl RowInference {
    /// Whether either key is non-blank (§10.1 v7 trigger): a valued,
    /// conflicting or unsupported state, or an unknown carrying
    /// completions. Zero-completion reasons (the off-mode hint,
    /// absent evidence) render JSON-identical to blank and never
    /// trigger on their own; `-v` still shows every named reason.
    pub(crate) fn is_v7_content(&self) -> bool {
        let family = self.family.status != InferredStatus::Unknown || self.family.completions > 0;
        let size = self.size.status != InferredStatus::Unknown || self.size.completions > 0;
        family || size
    }
}

/// One parked wrapped-material fact (keymeta §5.4 U1): evidence
/// about a key with no sealed row yet, keyed by its view. The
/// view's first sealed row carries it (forward-fill, never a
/// `metadata_at_use` rewrite); invalidation drops it with the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParkedSize {
    pub detail: crate::keymeta::SizeDetail,
    pub tag: crate::keymeta::EvidenceTag,
}

impl FamilyState {
    /// Accumulate one mechanism-less completion: no family evidence,
    /// so the row names its unknown with `no_mechanism` and counts
    /// no family completion (mirroring the size side's
    /// absent-evidence reasons). The absent reason is weak: it only
    /// fills a blank unknown, never overwrites counted evidence, and
    /// later counted mechanism evidence replaces it.
    pub(crate) fn accumulate_no_mechanism(&mut self) {
        use crate::keymeta::REASON_NO_MECHANISM;
        if self.status == InferredStatus::Unknown && self.reason.is_none() {
            self.reason = Some(REASON_NO_MECHANISM);
        }
    }

    /// Whether counted mechanism evidence may still name this
    /// unknown: blank, or carrying only the weak zero-evidence
    /// absent reason (the size side's weakest-unknown rule).
    fn accepts_evidence_reason(&self) -> bool {
        self.status == InferredStatus::Unknown
            && matches!(
                self.reason,
                None | Some(crate::keymeta::REASON_NO_MECHANISM)
            )
    }

    /// Accumulate one mechanism-present completion (§4.4): first
    /// value pins with support, a second distinct specific family
    /// rides the conflict pair, further distinct values count once
    /// each, and the `secret` superclass accumulates beside any
    /// family without ever flipping.
    pub(crate) fn accumulate_family(
        &mut self,
        established: Option<crate::keymeta::EstablishedKind>,
        mechanism: u64,
    ) {
        use crate::keymeta::KeyFamily;
        use crate::keymeta::{REASON_UNLISTED_MECHANISM, families_compatible, infer_family};
        // Every mechanism-present terminal is family evidence.
        self.completions = self.completions.saturating_add(1);
        let Some(family) = infer_family(mechanism) else {
            // Counted evidence replaces the weak absent reason, so both
            // arrival orders agree; the first counted reason still wins.
            if self.accepts_evidence_reason() {
                self.reason = Some(REASON_UNLISTED_MECHANISM);
            }
            return;
        };
        if family == KeyFamily::Secret {
            // Alone, secret is the value; beside a specific family
            // its count joins the block total without ever flipping.
            if self.value.is_none() && self.status == InferredStatus::Unknown {
                self.value = Some(KeyFamily::Secret);
                self.status = InferredStatus::Inferred;
                self.value_completions = 1;
                self.reason = None;
            }
            return;
        }
        // A specific family upgrades a secret-only value (secret
        // never conflicts, in either direction).
        if self.value == Some(KeyFamily::Secret) {
            self.value = Some(family);
            self.value_completions = 1;
            self.status = InferredStatus::Inferred;
            self.reason = None;
            if let Some(kind) = established
                && !families_compatible(family, mechanism, kind)
            {
                self.status = InferredStatus::Conflicting;
            }
            return;
        }
        match self.value {
            None => {
                // First specific value (blank or reasoned unknown):
                // pin with support, clear any prior unknown reason,
                // then check the frozen established fact (an
                // incompatible pair conflicts with the established
                // side omitted — the label stands on the row).
                self.value = Some(family);
                self.value_completions = 1;
                self.status = InferredStatus::Inferred;
                self.reason = None;
                if let Some(kind) = established
                    && !families_compatible(family, mechanism, kind)
                {
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some(current) if current == family => {
                self.value_completions = self.value_completions.saturating_add(1);
                // Every specific-family completion rechecks its own
                // mechanism qualifier (§4.5): a later ECMQV on a
                // Montgomery key conflicts even though the family name
                // repeats. Only flips to conflicting, never back.
                if let Some(kind) = established
                    && !families_compatible(family, mechanism, kind)
                {
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some(_) => match self.conflict_value {
                None => {
                    self.conflict_value = Some(family);
                    self.conflict_completions = 1;
                    self.status = InferredStatus::Conflicting;
                }
                Some(second) if second == family => {
                    self.conflict_completions = self.conflict_completions.saturating_add(1);
                }
                Some(_) => {
                    let bit = 1u32 << (family as u32);
                    if self.further_seen & bit == 0 {
                        self.further_seen |= bit;
                        self.further = self.further.saturating_add(1);
                    }
                }
            },
        }
    }
}

impl SizeState {
    /// Accumulate one completion's size input (§5.4): valued evidence
    /// upgrades unknowns, same sizes keep the first tag, distinct
    /// sizes conflict with extras counted once each, `unsupported`
    /// never overwrites `inferred`, and a later classified size
    /// replaces a detail-less `unsupported`.
    /// `established` is the combined size/curve label (exact params);
    /// `established_type` is the key type alone (§4.5 family gate when
    /// no combined label exists).
    pub(crate) fn accumulate_size(
        &mut self,
        established: Option<crate::keymeta::EstablishedKind>,
        established_type: Option<crate::keymeta::EstablishedKind>,
        mechanism: Option<u64>,
        tag: Option<crate::keymeta::EvidenceTag>,
        input: SizeInput,
    ) {
        use crate::keymeta::{
            REASON_KEY_SIZES_UNAVAILABLE, REASON_LENGTH_UNAVAILABLE, REASON_NO_LENGTH_EVIDENCE,
            REASON_SIZE_INFERENCE_OFF, SizeOutcome, classify_size,
        };
        // The weakest unknowns (no reason yet, or a mode/absence
        // reason) lose to everything; only they accept a new reason.
        let weakest = self.status == InferredStatus::Unknown
            && matches!(
                self.reason,
                None | Some(REASON_SIZE_INFERENCE_OFF)
                    | Some(REASON_KEY_SIZES_UNAVAILABLE)
                    | Some(REASON_NO_LENGTH_EVIDENCE)
            );
        match input {
            SizeInput::Off => {
                if weakest {
                    self.reason = Some(REASON_SIZE_INFERENCE_OFF);
                }
            }
            SizeInput::SizesUnavailable => {
                if weakest {
                    self.reason = Some(REASON_KEY_SIZES_UNAVAILABLE);
                }
            }
            SizeInput::NoEvidence => {
                if weakest {
                    self.reason = Some(REASON_NO_LENGTH_EVIDENCE);
                }
            }
            SizeInput::Unavailable => {
                self.completions = self.completions.saturating_add(1);
                if weakest {
                    self.reason = Some(REASON_LENGTH_UNAVAILABLE);
                }
            }
            SizeInput::Value(length) => {
                self.completions = self.completions.saturating_add(1);
                let Some(tag) = tag else {
                    // Unreachable: seals trailer only evidence
                    // endpoints, whose categories always map. Treat a
                    // tagless length as absent evidence, never guess.
                    debug_assert!(false, "a classified length always carries its evidence tag");
                    if weakest {
                        self.reason = Some(REASON_NO_LENGTH_EVIDENCE);
                    }
                    return;
                };
                match classify_size(mechanism, tag, length) {
                    SizeOutcome::Unknown { reason } => {
                        if weakest {
                            self.reason = Some(reason);
                        }
                    }
                    SizeOutcome::Unsupported { reason } => {
                        if weakest {
                            self.status = InferredStatus::Unsupported;
                            self.reason = Some(reason);
                        }
                    }
                    SizeOutcome::Inferred(detail) => {
                        self.accumulate_detail(
                            established,
                            established_type,
                            mechanism,
                            tag,
                            detail,
                        );
                    }
                }
            }
        }
    }

    /// Accumulate one classified size detail: first value pins (with
    /// the established-size check), same sizes keep the first tag, a
    /// second distinct size rides the conflict pair, and further
    /// distinct sizes count once each (exact: RSA and wrapped
    /// bitmaps, finite kinds in the capped set). Wrapped material is
    /// compatible with any typed detail in either order (it measures
    /// the encoded key, never the modulus or field): the typed
    /// detail stands. A terminal classified size replaces an
    /// `unsupported` that carries no detail; forward-filled parks
    /// still pin (gated at the fill site).
    fn accumulate_detail(
        &mut self,
        established: Option<crate::keymeta::EstablishedKind>,
        established_type: Option<crate::keymeta::EstablishedKind>,
        mechanism: Option<u64>,
        tag: crate::keymeta::EvidenceTag,
        detail: crate::keymeta::SizeDetail,
    ) {
        use crate::keymeta::SizeDetail;
        use crate::keymeta::{families_compatible, same_size, size_compatible, size_family};
        // `unsupported` with a detail pins; a detail-less
        // unsupported yields to terminal classified evidence.
        if self.status == InferredStatus::Unsupported && self.detail.is_some() {
            return;
        }
        let incoming_wrapped = matches!(detail, SizeDetail::WrappedMaterial { .. });
        match self.detail.as_ref() {
            None => {
                // A length-only EC class publishes its established
                // curve beside the standing label when the length
                // agrees with it; the curve is established, never
                // inferred from the length alone.
                let detail = crate::keymeta::with_established_curve(detail, established, mechanism);
                self.detail = Some((detail.clone(), tag));
                self.status = InferredStatus::Inferred;
                self.reason = None;
                if let (Some(kind), Some(mechanism)) = (established, mechanism)
                    && !size_compatible(&detail, mechanism, kind)
                {
                    self.status = InferredStatus::Conflicting;
                } else if established.is_none()
                    && let (Some(type_kind), Some(mechanism)) = (established_type, mechanism)
                    && let Some(family) = size_family(&detail)
                    && !families_compatible(family, mechanism, type_kind)
                {
                    // Type-only: no size params to contradict, but the
                    // implied family still gates (§4.5).
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some((current, _)) if same_size(current, &detail) => {
                // Same size: the first tag stands.
            }
            Some((SizeDetail::WrappedMaterial { .. }, _)) if !incoming_wrapped => {
                // Wrapped current, typed incoming: compatible (the
                // size_compatible rule); the typed detail becomes the
                // value with the first-value established checks. Only
                // flips to conflicting, never back.
                let conflicting = if let (Some(kind), Some(mechanism)) = (established, mechanism) {
                    !size_compatible(&detail, mechanism, kind)
                } else if established.is_none()
                    && let (Some(type_kind), Some(mechanism)) = (established_type, mechanism)
                    && let Some(family) = size_family(&detail)
                {
                    !families_compatible(family, mechanism, type_kind)
                } else {
                    false
                };
                self.detail = Some((detail, tag));
                self.reason = None;
                if conflicting {
                    self.status = InferredStatus::Conflicting;
                }
            }
            Some((current, _))
                if incoming_wrapped && !matches!(current, SizeDetail::WrappedMaterial { .. }) =>
            {
                // Typed current, wrapped incoming: compatible (the
                // same rule); the typed value stands, status untouched.
            }
            Some(_) => match self.conflict_detail.as_ref() {
                None => {
                    self.conflict_detail = Some((detail, tag));
                    self.status = InferredStatus::Conflicting;
                }
                Some((second, _)) if same_size(second, &detail) => {}
                Some(_) => {
                    // RSA further octets track exactly in the bitmap;
                    // wrapped-material further octets track exactly in
                    // their bitmap; the remaining non-RSA kinds are
                    // finite (20), so the capped set is exact for them.
                    if let crate::keymeta::SizeDetail::Rsa { modulus_bytes, .. } = &detail
                        && (RSA_FURTHER_MIN..=RSA_FURTHER_MAX).contains(modulus_bytes)
                    {
                        let bit = (modulus_bytes - RSA_FURTHER_MIN) as usize;
                        let (word, offset) = (bit / 64, bit % 64);
                        if self.rsa_further_seen[word] & (1u64 << offset) == 0 {
                            self.rsa_further_seen[word] |= 1u64 << offset;
                            self.further = self.further.saturating_add(1);
                        }
                    } else if let crate::keymeta::SizeDetail::WrappedMaterial {
                        material_octets,
                        ..
                    } = &detail
                        && *material_octets <= crate::keymeta::WRAPPED_MATERIAL_MAX
                    {
                        let bit = *material_octets as usize;
                        let (word, offset) = (bit / 64, bit % 64);
                        let seen = self
                            .wrapped_further_seen
                            .get_or_insert_with(|| Box::new([0; WRAPPED_FURTHER_WORDS]));
                        if seen[word] & (1u64 << offset) == 0 {
                            seen[word] |= 1u64 << offset;
                            self.further = self.further.saturating_add(1);
                        }
                    } else if !self
                        .further_seen
                        .iter()
                        .any(|seen| same_size(seen, &detail))
                    {
                        if self.further_seen.len() < FURTHER_SEEN_CAP {
                            self.further_seen.push(detail);
                        }
                        self.further = self.further.saturating_add(1);
                    }
                }
            },
        }
    }
}

/// One open association's bucket: a reserved proved aggregate key
/// or a fixed unknown-summary index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssocBucket {
    Proved(AggKey),
    Unknown(usize),
}

/// One open association: the bucket its terminal will close, the
/// exact key it references (for retirement matching), whether
/// retirement ended its join early, and whether it carries the
/// operation's terminal partition (the primary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenAssoc {
    bucket: AssocBucket,
    key: ObjectId,
    lost: bool,
    primary: bool,
    /// The receipt's frozen combined label (§3 size params),
    /// snapshotted at admission: a later query never re-opens the
    /// compatibility comparison.
    established: Option<crate::keymeta::EstablishedKind>,
    /// The §4.5 left side: the combined label when one exists,
    /// else the receipt's frozen established key type (type-only
    /// receipts). Snapshotted at admission: a later query never
    /// re-opens the comparison.
    established_type: Option<crate::keymeta::EstablishedKind>,
    /// The receipt's frozen established key-type code snapshot (the
    /// text split's evidence): `Some` exactly when the key type was
    /// established non-conflicting at use, including codes the §4.5
    /// kind table does not list. Snapshotted at admission.
    key_type: Option<u16>,
}

/// One receipt resolved to its bucket at admission, before any
/// reservation: the bucket plus whether this receipt is the
/// operation's primary (terminal partition carrier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedAssoc {
    bucket: AssocBucket,
    primary: bool,
}

impl ResolvedAssoc {
    /// Padding for the stack resolution batch: never read (the batch
    /// length guards every access).
    const NONE: Self = Self {
        bucket: AssocBucket::Unknown(usize::MAX),
        primary: false,
    };
}

/// One open (started, unterminated) key association: the buckets its
/// terminal will close. Opens are inherently bounded: one per live
/// machine — every open corresponds to a reducer machine, and every
/// machine end closes exactly its buckets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenKeyUse {
    pub instance: RegistryInstanceId,
    pub category: &'static str,
    pub mechanism: Option<u64>,
    pub started_ts_ns: u64,
    associations: Vec<OpenAssoc>,
    /// Whether any receipt bound (receipt-less opens close to the
    /// unknown-key summary with explicit evidence — never loss).
    bound: bool,
    /// Whether the starting call is same-thread nested re-entry
    /// (seal evidence, fixed at start): its receipt-less terminal
    /// routes to the `same_thread_nested` unknown row.
    internal: bool,
    /// The open's prospective-association ticket plus which ledger
    /// minted it (N1c): ends release to the minting ledger, or pend
    /// a shared release when the shared ledger is absent (C4-style).
    ticket: u64,
    ticket_shared: bool,
}

/// One open association refused at full budget: no slot reserved,
/// S1 still live. Bounded by live machines like [`OpenKeyUse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RefusedOpen {
    pub instance: RegistryInstanceId,
    pub category: &'static str,
    pub started_ts_ns: u64,
    /// The refused start's requested mechanism, so its terminal keeps
    /// its by-number attribution in the unknown summary.
    pub mechanism: Option<u64>,
    /// Whether the refused start is same-thread nested re-entry:
    /// its terminal keeps the `same_thread_nested` route.
    pub internal: bool,
}

/// The key-use reducer (H9): joins the operation-effect stream to
/// positional receipts into bounded aggregate buckets. Aggregate
/// slots are reserved before admission (`aggregates.len() <=
/// capacity` always): a start or direct needing a new bucket past
/// the bound refuses atomically, while operations sharing retained
/// buckets update their counters without new slots. Terminal
/// increments move within reserved buckets and allocate nothing.
/// Completed history is immutable and never evicted; refused
/// associations land in fixed counters.
///
/// Joins namespace the reducer-local [`OperationId`] by exact
/// instance (H9: the operation identity is the instance/era plus the
/// local ordinal): equal ordinals on sibling instances are disjoint
/// custody, never one entry.
pub(crate) struct KeyUseReducer {
    open: BTreeMap<(RegistryInstanceId, OperationId), OpenKeyUse>,
    refused: BTreeMap<(RegistryInstanceId, OperationId), RefusedOpen>,
    aggregates: BTreeMap<AggKey, AggCounters>,
    /// Fixed unknown summaries, boxed: the inline per-bucket detail
    /// would otherwise bloat every stack frame holding a reducer by
    /// value. One heap allocation at construction; terminal paths
    /// still allocate nothing.
    unknown: Box<[UnknownCounters; UNKNOWN_BUCKETS]>,
    /// Fixed unknown summaries ever live (N9): once a summary row
    /// emits, its zero-active replacement emits forever after, so the
    /// cumulative consumer never keeps stale activity. Fixed 161
    /// flags (23 categories × 7 reasons) — within the finite summary
    /// bound, never cleared.
    unknown_ever_live: [bool; UNKNOWN_BUCKETS],
    capacity: usize,
    evidence: KeyUseEvidence,
    /// Per-bucket inferred keys (keymeta §10.2): family (both modes)
    /// and size (flag-on lengths only). Entries exist only beside
    /// proved buckets, so the map never exceeds the aggregate bound.
    inferred: BTreeMap<AggKey, RowInference>,
    /// Proved buckets whose frozen join-time evidence established a
    /// key type (keymeta §4.5 left side): any contributing receipt
    /// carried a `key_type` snapshot, even without a combined label.
    /// Entries exist only beside proved buckets, so the set never
    /// exceeds the aggregate bound; frozen at admission, never
    /// rewritten by later queries. Feeds the text split between
    /// typeless and type-only `unknown` rows — never JSON, never
    /// inference.
    type_established: BTreeSet<AggKey>,
    /// Wrapped-material parks by viewed object id (keymeta §5.4
    /// U1): evidence about keys with no sealed row yet. Bounded by
    /// the aggregate capacity; invalidation drops the view's park.
    parked: BTreeMap<u64, ParkedSize>,
    /// Whether `--key-sizes` length evidence is admitted (keymeta
    /// §9): with the flag off the reducer drops any length trailer
    /// unclassified (`size_inference_off`), while families join in
    /// both modes. Defaults on: production off-mode carries no
    /// trailers at all (the length programs never load), so the
    /// gate is vacuous there and admitting is the safe default.
    key_sizes: bool,
    /// Whether the flag was on but the sizes lane failed to start
    /// (the journal retry seated without length programs): lengths
    /// drop unclassified with `key_sizes_unavailable`, never the
    /// needs-flag reason. Latched once at lane start; harnesses
    /// leave it false.
    key_sizes_unavailable: bool,
    /// Shared tickets closed while the shared ledger was absent
    /// (N1c): flushed at the next shared contact, C4-style. Bounded
    /// by the shared census — each pend holds a live shared ticket.
    pending_shared_releases: Vec<u64>,
    /// Test-only budgeted-absorb read counter: one per merged
    /// preserved-summary row plus one for the evidence fold, bumped
    /// alongside the gate debit so per-poll `reads <= spent`
    /// assertions observe real fold work.
    #[cfg(test)]
    test_absorb_reads: std::cell::Cell<usize>,
}

impl std::fmt::Debug for KeyUseReducer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyUseReducer")
            .field("open", &self.open.len())
            .field("refused", &self.refused.len())
            .field("aggregates", &self.aggregates.len())
            .field("evidence", &self.evidence)
            .finish_non_exhaustive()
    }
}

impl KeyUseReducer {
    pub(crate) fn new() -> Self {
        Self::with_capacity(KEY_OP_ROW_CAPACITY)
    }

    /// A reducer with an injected aggregate bound (N/N+1 twins): the
    /// production bound is [`KEY_OP_ROW_CAPACITY`].
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            open: BTreeMap::new(),
            refused: BTreeMap::new(),
            aggregates: BTreeMap::new(),
            unknown: Box::new([UnknownCounters::default(); UNKNOWN_BUCKETS]),
            unknown_ever_live: [false; UNKNOWN_BUCKETS],
            capacity,
            evidence: KeyUseEvidence::default(),
            pending_shared_releases: Vec::new(),
            inferred: BTreeMap::new(),
            type_established: BTreeSet::new(),
            parked: BTreeMap::new(),
            key_sizes: true,
            key_sizes_unavailable: false,
            #[cfg(test)]
            test_absorb_reads: std::cell::Cell::new(0),
        }
    }

    /// Test-only read of the budgeted-absorb read counter.
    #[cfg(test)]
    pub(crate) fn test_absorb_reads_for_test(&self) -> usize {
        self.test_absorb_reads.get()
    }

    /// Test-only reset of the budgeted-absorb read counter.
    #[cfg(test)]
    pub(crate) fn reset_test_absorb_reads_for_test(&self) {
        self.test_absorb_reads.set(0);
    }

    /// Test-only bump of the budgeted-absorb read counter: one per
    /// merged row plus one for the evidence fold, alongside the
    /// gate debit.
    #[cfg(test)]
    pub(crate) fn bump_absorb_read_for_test(&self) {
        self.test_absorb_reads.set(self.test_absorb_reads.get() + 1);
    }

    /// Admit (`true`) or drop (`false`, `size_inference_off`)
    /// `--key-sizes` length evidence. The run setup poses the flag
    /// through this; on-mode is the default. Even without trailers
    /// off-mode must read `size_inference_off`, never absent
    /// evidence, so the default never substitutes for the wiring.
    pub(crate) fn set_key_sizes(&mut self, key_sizes: bool) {
        self.key_sizes = key_sizes;
    }

    /// Latch the sizes-unavailable mode: the flag was on but the
    /// sizes lane failed to start, so lengths drop unclassified
    /// with `key_sizes_unavailable`, never the needs-flag reason.
    /// Stops admission like off-mode (no trailers can arrive).
    pub(crate) fn set_key_sizes_unavailable(&mut self) {
        self.key_sizes = false;
        self.key_sizes_unavailable = true;
    }

    /// Whether this reducer admits length evidence (wiring pin only).
    #[cfg(test)]
    pub(crate) fn key_sizes_enabled(&self) -> bool {
        self.key_sizes
    }

    /// Whether the sizes lane failed to start (wiring pin only).
    #[cfg(test)]
    pub(crate) fn key_sizes_unavailable(&self) -> bool {
        self.key_sizes_unavailable
    }

    /// The dropped-length size input: the unavailable reason when
    /// the sizes lane failed to start, else the needs-flag reason.
    fn off_input(&self) -> SizeInput {
        if self.key_sizes_unavailable {
            SizeInput::SizesUnavailable
        } else {
            SizeInput::Off
        }
    }

    /// Retained per-bucket inferred keys, for the projection.
    pub(crate) fn inferred_map(&self) -> &BTreeMap<AggKey, RowInference> {
        &self.inferred
    }

    /// Whether a proved bucket's frozen evidence established a key
    /// type at use, for the projection.
    pub(crate) fn type_established_at_use(&self, bucket: &AggKey) -> bool {
        self.type_established.contains(bucket)
    }

    /// Retained key-use evidence counters, for gap publication.
    pub(crate) fn key_use_evidence(&self) -> &KeyUseEvidence {
        &self.evidence
    }

    pub(crate) fn aggregates(&self) -> &BTreeMap<AggKey, AggCounters> {
        &self.aggregates
    }

    pub(crate) fn unknown_counters(&self) -> &[UnknownCounters; UNKNOWN_BUCKETS] {
        &self.unknown
    }

    /// Fixed unknown summaries ever live, by bucket index (N9): the
    /// projection emits these even at all zeros (zero-active
    /// replacements for rows the cumulative consumer already saw).
    pub(crate) fn unknown_ever_live(&self) -> &[bool; UNKNOWN_BUCKETS] {
        &self.unknown_ever_live
    }

    /// Mark one fixed unknown summary ever-live and add a terminal
    /// outcome (N9), keeping its by-number mechanism attribution
    /// (`None` keeps no entry). Detail past
    /// [`MAX_UNKNOWN_MECHANISMS_PER_BUCKET`] refuses into
    /// [`KeyUseEvidence::unknown_mechanism_refused`] while the row
    /// counters stay exact. Allocation-free.
    fn unknown_add(&mut self, index: usize, outcome: OperationOutcome, mechanism: Option<u64>) {
        self.unknown_ever_live[index] = true;
        self.unknown[index].add(outcome);
        let Some(id) = mechanism else {
            return;
        };
        if !self.unknown[index].keep_mechanism(id) {
            self.evidence.unknown_mechanism_refused =
                self.evidence.unknown_mechanism_refused.saturating_add(1);
        }
    }

    /// Mark one fixed unknown summary ever-live and count live
    /// activity (N9).
    fn unknown_activate(&mut self, index: usize) {
        self.unknown_ever_live[index] = true;
        self.unknown[index].active = self.unknown[index].active.saturating_add(1);
    }

    /// Merge one preserved unknown-summary row: fixed counters add
    /// (never refuse, never re-partition), ever-live ORs (N9), and
    /// by-number detail pairs add under the same per-bucket cap
    /// (overflow terminals join the refusal count). Shared by the
    /// synchronous absorb and the resumable budgeted absorb so the
    /// two cannot drift.
    fn absorb_bucket(&mut self, index: usize, add: &UnknownCounters, add_live: bool) {
        debug_assert_eq!(add.active, 0, "preservation closes every open");
        let slot = &mut self.unknown[index];
        slot.completed = slot.completed.saturating_add(add.completed);
        slot.failed = slot.failed.saturating_add(add.failed);
        slot.cancelled = slot.cancelled.saturating_add(add.cancelled);
        slot.unknown = slot.unknown.saturating_add(add.unknown);
        slot.active = slot.active.saturating_add(add.active);
        let len = usize::from(add.mech_len);
        for (id, terminals) in add.mechs[..len].iter() {
            if !slot.merge_mechanism(*id, *terminals) {
                self.evidence.unknown_mechanism_refused = self
                    .evidence
                    .unknown_mechanism_refused
                    .saturating_add(*terminals);
            }
        }
        self.unknown_ever_live[index] |= add_live;
    }

    /// Fold preserved evidence counts. Shared by the synchronous
    /// absorb and the resumable budgeted absorb so the two cannot
    /// drift.
    fn absorb_evidence_counts(&mut self, theirs: &KeyUseEvidence) {
        let mine = &mut self.evidence;
        mine.unknown_key_rows = mine
            .unknown_key_rows
            .saturating_add(theirs.unknown_key_rows);
        mine.orphan_ends = mine.orphan_ends.saturating_add(theirs.orphan_ends);
        mine.unclassified_roles = mine
            .unclassified_roles
            .saturating_add(theirs.unclassified_roles);
        mine.partial |= theirs.partial;
        mine.rows_refused = mine.rows_refused.saturating_add(theirs.rows_refused);
        mine.refused_terminals = mine
            .refused_terminals
            .saturating_add(theirs.refused_terminals);
        mine.dropped_receipts = mine
            .dropped_receipts
            .saturating_add(theirs.dropped_receipts);
        mine.join_lost = mine.join_lost.saturating_add(theirs.join_lost);
        mine.duplicate_starts = mine
            .duplicate_starts
            .saturating_add(theirs.duplicate_starts);
        mine.unknown_mechanism_refused = mine
            .unknown_mechanism_refused
            .saturating_add(theirs.unknown_mechanism_refused);
    }

    /// Merge a fully-closed preservation reducer's unknown summaries
    /// and evidence (bulk-disposal preservation): fixed unknown
    /// counters add (never refuse, never re-partition), ever-live
    /// ORs (N9), by-number detail pairs add under the same
    /// per-bucket cap (overflow terminals join the refusal count),
    /// evidence counts add. The preserved reducer holds no opens,
    /// refused opens, proved aggregates (receipt-less by
    /// construction) or pended releases — anything left would be a
    /// pairing leak across the loss boundary.
    pub(crate) fn absorb_preserved(&mut self, other: KeyUseReducer) {
        debug_assert!(other.open.is_empty() && other.refused.is_empty());
        debug_assert!(other.aggregates.is_empty());
        debug_assert!(other.pending_shared_releases.is_empty());
        for (index, add) in other.unknown.iter().enumerate() {
            self.absorb_bucket(index, add, other.unknown_ever_live[index]);
        }
        self.absorb_evidence_counts(&other.evidence);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn open(&self) -> &BTreeMap<(RegistryInstanceId, OperationId), OpenKeyUse> {
        &self.open
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refused_opens(
        &self,
    ) -> &BTreeMap<(RegistryInstanceId, OperationId), RefusedOpen> {
        &self.refused
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn evidence(&self) -> KeyUseEvidence {
        self.evidence
    }

    /// Return ended associations' shared charges at ledger contact,
    /// including publications which emit no operation effects.
    pub(crate) fn flush_pending_shared_releases(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) {
        for ticket in self.pending_shared_releases.drain(..) {
            ledger.release_keyassoc(ticket);
        }
    }

    /// Observe one operation effect from one instance: reserve
    /// aggregate buckets on start (refuse at N+1, never evict),
    /// close into the reserved buckets on end, complete atomically
    /// on direct. Terminals move within reserved buckets and fixed
    /// summaries and allocate nothing (unknown-mechanism detail is
    /// inline).
    #[cfg_attr(not(test), allow(dead_code))] // Staged aggregation path: exercised by the key-operation tests; no production feed wires it yet.
    pub(crate) fn observe_effect(
        &mut self,
        instance: RegistryInstanceId,
        effect: &OperationEffect,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        self.observe_effect_from_stage(instance, effect, shared, fallback, None);
    }

    fn observe_effect_from_stage(
        &mut self,
        instance: RegistryInstanceId,
        effect: &OperationEffect,
        mut shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        mut fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        source: Option<&crate::semantics_objects::journal::StagedResourceOrigin>,
    ) {
        // Ledger contact flushes pended shared releases first (N1c,
        // C4-style): tickets closed while the shared ledger was
        // absent return now instead of leaking.
        if let Some(ledger) = shared.as_deref_mut() {
            self.flush_pending_shared_releases(ledger);
        }
        match effect {
            OperationEffect::Started {
                id,
                category,
                mechanism,
                key_receipt,
                origin,
                internal,
            } => {
                let key = (instance, *id);
                if self.open.contains_key(&key) || self.refused.contains_key(&key) {
                    // Exact duplicate delivery: the retained custody
                    // stands untouched — a duplicate never overwrites,
                    // and totals never shrink, so no slot is freed.
                    self.evidence.duplicate_starts =
                        self.evidence.duplicate_starts.saturating_add(1);
                    return;
                }
                let receipts =
                    Self::bound_slice(category, key_receipt.as_slice(), &mut self.evidence);
                let (slots, len) = Self::resolve(instance, category, receipts);
                let resolved = &slots[..len];
                if !self.admits(resolved) {
                    self.refuse(key, instance, category, origin.ts_ns, *mechanism, *internal);
                    return;
                }
                // One shared reservation owner (N1c): the prospective
                // association mints its ticket before its buckets
                // land, so a refusal reserves nothing. The shared
                // ledger mints when present, else the scene's
                // fallback; a full census refuses exactly like a
                // full aggregate table.
                let ticket_shared = shared.is_some();
                let target = shared.as_deref_mut().or(fallback.as_deref_mut());
                let Some(ledger) = target else {
                    debug_assert!(false, "keyassoc mint needs a ledger");
                    self.refuse(key, instance, category, origin.ts_ns, *mechanism, *internal);
                    return;
                };
                let assoc_bytes = size_of::<OpenKeyUse>() as u64
                    + (resolved.len() * size_of::<OpenAssoc>()) as u64;
                let ticket = match ledger.mint_keyassoc_from_stage(
                    assoc_bytes,
                    if ticket_shared { source } else { None },
                ) {
                    Ok(ticket) => ticket,
                    Err(_) => {
                        self.refuse(key, instance, category, origin.ts_ns, *mechanism, *internal);
                        return;
                    }
                };
                self.open_buckets(resolved);
                let associations: Vec<OpenAssoc> = resolved
                    .iter()
                    .zip(receipts.iter())
                    .map(|(slot, receipt)| {
                        let established = receipt.label.map(crate::keymeta::established_kind);
                        // The combined label governs when present (the
                        // base behavior, including legacy CKK_EC plus
                        // curve shapes); the raw type only fills in
                        // when no label exists.
                        let established_type = established.or_else(|| {
                            receipt
                                .key_type
                                .and_then(crate::keymeta::established_type_kind)
                        });
                        OpenAssoc {
                            bucket: slot.bucket,
                            key: receipt.key,
                            lost: false,
                            primary: slot.primary,
                            established,
                            established_type,
                            key_type: receipt.key_type,
                        }
                    })
                    .collect();
                if receipts.is_empty() {
                    // A receipt-less open is live unknown-key S1:
                    // active now, outcome at close.
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_activate(slot);
                }
                // Touched proved buckets forward-fill their parks
                // and freeze any key-type evidence their receipt
                // carried.
                for assoc in associations.iter() {
                    if let AssocBucket::Proved(bucket) = assoc.bucket {
                        self.forward_fill(bucket, assoc.established);
                        if assoc.key_type.is_some() {
                            self.type_established.insert(bucket);
                        }
                    }
                }
                self.open.insert(
                    key,
                    OpenKeyUse {
                        instance,
                        category,
                        mechanism: *mechanism,
                        started_ts_ns: origin.ts_ns,
                        associations,
                        bound: !receipts.is_empty(),
                        internal: *internal,
                        ticket,
                        ticket_shared,
                    },
                );
            }
            OperationEffect::Ended {
                id,
                category: _,
                outcome,
                origin: _,
                length,
                corroboration,
            } => {
                let key = (instance, *id);
                if let Some(open) = self.open.remove(&key) {
                    let (ticket, ticket_shared) = (open.ticket, open.ticket_shared);
                    // Successful consumption attributes family and
                    // size to the closing buckets (failed/cancelled
                    // terminals prove nothing).
                    if *outcome == OperationOutcome::Completed {
                        self.attribute_completion(&open, *length, *corroboration);
                    } else {
                        // Unproved terminals leave no blank entries
                        // behind (older inference, if any, stands).
                        for assoc in &open.associations {
                            if let AssocBucket::Proved(bucket) = assoc.bucket
                                && self.inferred.get(&bucket) == Some(&RowInference::default())
                            {
                                self.inferred.remove(&bucket);
                            }
                        }
                    }
                    self.close_open(open, *outcome);
                    // The ticket returns to its minting ledger; a
                    // shared ticket closed without shared contact
                    // pends for the next one (flushed above), never
                    // leaks.
                    if ticket_shared {
                        match shared {
                            Some(ledger) => ledger.release_keyassoc(ticket),
                            None => self.pending_shared_releases.push(ticket),
                        }
                    } else if let Some(ledger) = fallback {
                        ledger.release_keyassoc(ticket);
                    } else {
                        debug_assert!(false, "fallback ticket needs its ledger");
                    }
                    return;
                }
                if let Some(refused) = self.refused.remove(&key) {
                    // A refused start's terminal: S1 owns the
                    // outcome; the key side preserves it in the
                    // fixed unknown summary — never a positive row.
                    let slot = unknown_index(
                        refused.category,
                        unknown_reason_for(refused.category, refused.internal),
                    );
                    self.unknown[slot].active = self.unknown[slot].active.saturating_sub(1);
                    self.unknown_add(slot, *outcome, refused.mechanism);
                    self.evidence.refused_terminals =
                        self.evidence.refused_terminals.saturating_add(1);
                    return;
                }
                // An end without a start: no fabricated start — the
                // outcome lands in the fixed unknown summary, which
                // needs no positive row and never refuses.
                self.evidence.orphan_ends = self.evidence.orphan_ends.saturating_add(1);
                self.unknown_add(unknown_index("unknown", "unbound"), *outcome, None);
            }
            OperationEffect::DirectCompleted {
                category,
                mechanism,
                key_receipts,
                length,
                fresh_view,
                internal,
                ..
            } => {
                let receipts =
                    Self::bound_slice(category, key_receipts.as_slice(), &mut self.evidence);
                let (slots, len) = Self::resolve(instance, category, receipts);
                let resolved = &slots[..len];
                if !self.admits(resolved) {
                    // A refused direct's terminal outcome (directs
                    // complete atomically) preserves into the fixed
                    // unknown summary — never a positive row.
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_add(slot, OperationOutcome::Completed, *mechanism);
                    self.evidence.rows_refused = self.evidence.rows_refused.saturating_add(1);
                    self.evidence.partial = true;
                    self.evidence.refused_terminals =
                        self.evidence.refused_terminals.saturating_add(1);
                    return;
                }
                if receipts.is_empty() {
                    self.evidence.unknown_key_rows =
                        self.evidence.unknown_key_rows.saturating_add(1);
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_add(slot, OperationOutcome::Completed, *mechanism);
                    return;
                }
                let mut saw_primary = false;
                for slot in resolved {
                    saw_primary = saw_primary || slot.primary;
                    match slot.bucket {
                        AssocBucket::Proved(bucket) => {
                            let counters = self.aggregates.entry(bucket).or_default();
                            counters.started = counters.started.saturating_add(1);
                            counters.add(OperationOutcome::Completed);
                        }
                        AssocBucket::Unknown(index) => {
                            // The terminal partitions once, by the
                            // primary role only.
                            if slot.primary {
                                self.unknown_add(index, OperationOutcome::Completed, *mechanism);
                            }
                        }
                    }
                }
                if !saw_primary {
                    // Secondary-only direct: the proved secondary
                    // associations stand above while the missing
                    // primary's terminal partitions unknown.
                    let slot = unknown_index(category, unknown_reason_for(category, *internal));
                    self.unknown_add(slot, OperationOutcome::Completed, *mechanism);
                }
                // Atomic completion attributes family and size per
                // proved association (role-split for wrap/unwrap),
                // parks wrapped material about rowless views, and
                // forward-fills parks onto touched buckets.
                self.attribute_direct(
                    category,
                    *mechanism,
                    receipts,
                    resolved,
                    *length,
                    *fresh_view,
                );
            }
        }
    }

    /// Observe one `Ended` effect during budgeted disposal, queuing
    /// its fallback association release for the shared leaf budget
    /// instead of walking the reservation index synchronously. Only
    /// fallback tickets occur here (disposal mints with `shared`
    /// `None`, so `ticket_shared` is always false); a shared ticket
    /// would pend for a shared contact the disposal never provides,
    /// failing the preserved-absorb empty assertion and catching the
    /// misuse. Preserves terminal reasons, effect order (caller
    /// drains the queue FIFO) and close semantics exactly like
    /// [`Self::observe_effect_from_stage`]'s `Ended` arm.
    fn observe_ended_queued_for_disposal(
        &mut self,
        instance: RegistryInstanceId,
        id: &OperationId,
        outcome: &OperationOutcome,
        length: &Option<crate::keymeta::LengthOutcome>,
        corroboration: &Option<u64>,
        assoc_queue: &mut VecDeque<u64>,
    ) {
        let key = (instance, *id);
        if let Some(open) = self.open.remove(&key) {
            let (ticket, ticket_shared) = (open.ticket, open.ticket_shared);
            if *outcome == OperationOutcome::Completed {
                self.attribute_completion(&open, *length, *corroboration);
            } else {
                for assoc in &open.associations {
                    if let AssocBucket::Proved(bucket) = assoc.bucket
                        && self.inferred.get(&bucket) == Some(&RowInference::default())
                    {
                        self.inferred.remove(&bucket);
                    }
                }
            }
            self.close_open(open, *outcome);
            if ticket_shared {
                debug_assert!(
                    false,
                    "disposal mints fallback-only; a shared ticket cannot queue"
                );
                self.pending_shared_releases.push(ticket);
            } else {
                assoc_queue.push_back(ticket);
            }
            return;
        }
        if let Some(refused) = self.refused.remove(&key) {
            let slot = unknown_index(
                refused.category,
                unknown_reason_for(refused.category, refused.internal),
            );
            self.unknown[slot].active = self.unknown[slot].active.saturating_sub(1);
            self.unknown_add(slot, *outcome, refused.mechanism);
            self.evidence.refused_terminals = self.evidence.refused_terminals.saturating_add(1);
            return;
        }
        self.evidence.orphan_ends = self.evidence.orphan_ends.saturating_add(1);
        self.unknown_add(unknown_index("unknown", "unbound"), *outcome, None);
    }

    /// Admit one captured `Started` effect for the budgeted drain,
    /// mirroring [`Self::observe_effect_from_stage`]'s Started arm
    /// through the mint point: exact duplicates and
    /// budget-exceeded resolutions refuse synchronously (no mint);
    /// an admittable open starts its budgeted mint cursor
    /// (pure-check refusals, including a missing ledger, refuse
    /// synchronously too). Returns the retained drain on the mint
    /// path, `None` when the effect already resolved. The mint
    /// always targets the fallback ledger (disposal mints
    /// fallback-only, like the synchronous disposal path).
    #[allow(clippy::too_many_arguments)] // Exact Started identity: instance/id/category/mechanism/receipt/time/nesting plus the mint ledger.
    fn drain_started_pre(
        &mut self,
        instance: RegistryInstanceId,
        id: OperationId,
        category: &'static str,
        mechanism: Option<u64>,
        key_receipt: Option<KeyReceipt>,
        started_ts_ns: u64,
        internal: bool,
        fallback: Option<&crate::semantics_objects::journal::StagingLedger>,
    ) -> Option<PendingStartDrain> {
        let key = (instance, id);
        if self.open.contains_key(&key) || self.refused.contains_key(&key) {
            // Exact duplicate delivery: the retained custody
            // stands untouched — a duplicate never overwrites,
            // and totals never shrink, so no slot is freed.
            self.evidence.duplicate_starts = self.evidence.duplicate_starts.saturating_add(1);
            return None;
        }
        let receipts = Self::bound_slice(category, key_receipt.as_slice(), &mut self.evidence);
        let (slots, len) = Self::resolve(instance, category, receipts);
        let resolved = &slots[..len];
        if !self.admits(resolved) {
            self.refuse(key, instance, category, started_ts_ns, mechanism, internal);
            return None;
        }
        let assoc_bytes =
            size_of::<OpenKeyUse>() as u64 + (resolved.len() * size_of::<OpenAssoc>()) as u64;
        let Some(ledger) = fallback else {
            debug_assert!(false, "keyassoc mint needs a ledger");
            self.refuse(key, instance, category, started_ts_ns, mechanism, internal);
            return None;
        };
        let mint = match ledger.start_keyassoc_mint(assoc_bytes) {
            Ok(mint) => mint,
            Err(_) => {
                self.refuse(key, instance, category, started_ts_ns, mechanism, internal);
                return None;
            }
        };
        Some(PendingStartDrain {
            key,
            instance,
            category,
            mechanism,
            started_ts_ns,
            internal,
            slots,
            slots_len: len,
            receipts: receipts.to_vec(),
            mint,
        })
    }

    /// Finish one drained `Started` effect after its mint commits,
    /// mirroring the synchronous Started arm's post-mint block exactly
    /// (fallback-only ticket).
    fn drain_started_post(&mut self, start: PendingStartDrain, ticket: u64) {
        let resolved = &start.slots[..start.slots_len];
        self.open_buckets(resolved);
        let associations: Vec<OpenAssoc> = resolved
            .iter()
            .zip(start.receipts.iter())
            .map(|(slot, receipt)| {
                let established = receipt.label.map(crate::keymeta::established_kind);
                // The combined label governs when present (the
                // base behavior, including legacy CKK_EC plus
                // curve shapes); the raw type only fills in
                // when no label exists.
                let established_type = established.or_else(|| {
                    receipt
                        .key_type
                        .and_then(crate::keymeta::established_type_kind)
                });
                OpenAssoc {
                    bucket: slot.bucket,
                    key: receipt.key,
                    lost: false,
                    primary: slot.primary,
                    established,
                    established_type,
                    key_type: receipt.key_type,
                }
            })
            .collect();
        if start.receipts.is_empty() {
            // A receipt-less open is live unknown-key S1:
            // active now, outcome at close.
            let slot = unknown_index(
                start.category,
                unknown_reason_for(start.category, start.internal),
            );
            self.unknown_activate(slot);
        }
        // Touched proved buckets forward-fill their parks
        // and freeze any key-type evidence their receipt
        // carried.
        for assoc in associations.iter() {
            if let AssocBucket::Proved(bucket) = assoc.bucket {
                self.forward_fill(bucket, assoc.established);
                if assoc.key_type.is_some() {
                    self.type_established.insert(bucket);
                }
            }
        }
        self.open.insert(
            start.key,
            OpenKeyUse {
                instance: start.instance,
                category: start.category,
                mechanism: start.mechanism,
                started_ts_ns: start.started_ts_ns,
                associations,
                bound: !start.receipts.is_empty(),
                internal: start.internal,
                ticket,
                ticket_shared: false,
            },
        );
    }

    /// Attribute one successful Init-based completion (§4.3/§9):
    /// the terminal length evidence (when admitted) and the
    /// Init-bound mechanism join the open's proved associations; a
    /// terminal disagreeing with the retained corroboration records
    /// the named residual, never a conflict.
    fn attribute_completion(
        &mut self,
        open: &OpenKeyUse,
        length: Option<crate::keymeta::LengthOutcome>,
        corroboration: Option<u64>,
    ) {
        use crate::keymeta::{LengthOutcome, evidence_tag_for_category};
        // Residuals attach to rows: unattributed completions partition
        // unknown (existing) and feed no mismatch counter, so the gap
        // never escapes a v7 section (mismatches imply admitted
        // lengths, which always leave non-blank rows behind). A lost
        // join feeds neither inference nor the mismatch denominator:
        // the terminal's key proof was invalidated (§§5.4, 9).
        let attributed = open
            .associations
            .iter()
            .any(|assoc| matches!(assoc.bucket, AssocBucket::Proved(_)) && !assoc.lost);
        // Off-mode counts nothing (§9 stale/replayed rule): without
        // admitted lengths a terminal pair is not evidence.
        if self.key_sizes
            && attributed
            && let (Some(LengthOutcome::Value(terminal)), Some(expected)) = (length, corroboration)
            && terminal != expected
        {
            self.evidence.corroboration_mismatches =
                self.evidence.corroboration_mismatches.saturating_add(1);
        }
        let tag = evidence_tag_for_category(open.category);
        let input = match (self.key_sizes, length) {
            (false, _) => self.off_input(),
            (true, None) => SizeInput::NoEvidence,
            (true, Some(LengthOutcome::Unavailable)) => SizeInput::Unavailable,
            (true, Some(LengthOutcome::Value(value))) => SizeInput::Value(value),
        };
        for assoc in &open.associations {
            if assoc.lost {
                continue;
            }
            let AssocBucket::Proved(bucket) = assoc.bucket else {
                continue;
            };
            if let Some(mechanism) = open.mechanism {
                self.inferred
                    .entry(bucket)
                    .or_default()
                    .family
                    .accumulate_family(assoc.established_type, mechanism);
            } else {
                self.inferred
                    .entry(bucket)
                    .or_default()
                    .family
                    .accumulate_no_mechanism();
            }
            self.inferred
                .entry(bucket)
                .or_default()
                .size
                .accumulate_size(
                    assoc.established,
                    assoc.established_type,
                    open.mechanism,
                    tag,
                    input,
                );
        }
    }

    /// Attribute one atomic direct completion (§4.3/§9) with the
    /// wrap/unwrap role split: the mechanism types the operation
    /// (wrapping/unwrapping/base/encapsulation) key only, while
    /// AES-KW lengths size the wrapped key (or park on the fresh
    /// unwrap view). Unclassifiable roles attribute nothing, never
    /// guess. Touched proved buckets forward-fill their parks.
    fn attribute_direct(
        &mut self,
        category: &str,
        mechanism: Option<u64>,
        receipts: &[KeyReceipt],
        resolved: &[ResolvedAssoc],
        length: Option<crate::keymeta::LengthOutcome>,
        fresh_view: Option<u64>,
    ) {
        use crate::keymeta::{
            EvidenceTag, LengthOutcome, REASON_OPERATION_KEY_ONLY, SizeOutcome, classify_size,
            evidence_tag_for_category, is_aes_kw_family,
        };
        let tag = evidence_tag_for_category(category);
        // Which key this call's length evidence is about (determinable
        // without the value: AES-KW-family wrap/unwrap lengths concern
        // the wrapped key or fresh view; every other classified shape
        // concerns the operation key).
        let wrapped_about = matches!(mechanism, Some(id) if is_aes_kw_family(id))
            && matches!(
                tag,
                Some(EvidenceTag::WrapOutput) | Some(EvidenceTag::UnwrapInput)
            );
        for (slot, receipt) in resolved.iter().zip(receipts.iter()) {
            let established = receipt.label.map(crate::keymeta::established_kind);
            // The combined label governs when present (the base
            // behavior, including legacy CKK_EC plus curve shapes);
            // the raw type only fills in when no label exists.
            let established_type = established.or_else(|| {
                receipt
                    .key_type
                    .and_then(crate::keymeta::established_type_kind)
            });
            match slot.bucket {
                AssocBucket::Proved(bucket) => {
                    self.forward_fill(bucket, established);
                    // Freeze any key-type evidence this receipt
                    // carried (the text split's evidence).
                    if receipt.key_type.is_some() {
                        self.type_established.insert(bucket);
                    }
                    // Family by role: the mechanism types the
                    // operation key; the wrapped key gains nothing
                    // from it; unclassifiable roles stay blank.
                    match receipt.role {
                        KeyRole::WrappedKey => {
                            if mechanism.is_some() {
                                let state = &mut self.inferred.entry(bucket).or_default().family;
                                // The wrap mechanism is family
                                // evidence (of its operation-key
                                // limit), so it counts.
                                state.completions = state.completions.saturating_add(1);
                                // The counted wrap replaces the weak absent
                                // reason, like the unlisted arm above.
                                if state.accepts_evidence_reason() {
                                    state.reason = Some(REASON_OPERATION_KEY_ONLY);
                                }
                            } else {
                                self.inferred
                                    .entry(bucket)
                                    .or_default()
                                    .family
                                    .accumulate_no_mechanism();
                            }
                        }
                        KeyRole::WrappingKey
                        | KeyRole::UnwrappingKey
                        | KeyRole::BaseKey
                        | KeyRole::EncapsulationKey
                        | KeyRole::DecapsulationKey => {
                            if let Some(mechanism) = mechanism {
                                self.inferred
                                    .entry(bucket)
                                    .or_default()
                                    .family
                                    .accumulate_family(established_type, mechanism);
                            } else {
                                self.inferred
                                    .entry(bucket)
                                    .or_default()
                                    .family
                                    .accumulate_no_mechanism();
                            }
                        }
                        KeyRole::OperationKey | KeyRole::Other => {}
                    }
                    // Size by role: wrapped material (or its padding
                    // ambiguity) is about the wrapped key; every
                    // other classified shape is about the operation
                    // key; anything else is absent evidence for this
                    // key. The accumulator re-resolves the selected
                    // input so transitions stay uniform.
                    let about_this_key = match receipt.role {
                        KeyRole::WrappedKey => wrapped_about,
                        KeyRole::WrappingKey | KeyRole::UnwrappingKey => {
                            tag.is_some() && !wrapped_about
                        }
                        KeyRole::BaseKey
                        | KeyRole::EncapsulationKey
                        | KeyRole::DecapsulationKey => tag.is_some(),
                        KeyRole::OperationKey | KeyRole::Other => false,
                    };
                    let input = if about_this_key {
                        self.size_input_for(length)
                    } else if !self.key_sizes {
                        self.off_input()
                    } else {
                        SizeInput::NoEvidence
                    };
                    self.inferred
                        .entry(bucket)
                        .or_default()
                        .size
                        .accumulate_size(established, established_type, mechanism, tag, input);
                }
                AssocBucket::Unknown(_) => {
                    // An unusable wrapped association still names its
                    // view: park admitted AES-KW material about it —
                    // the same admission decision as the direct path,
                    // so no route publishes a refused size.
                    if category == "wrap"
                        && receipt.role == KeyRole::WrappedKey
                        && mechanism == Some(crate::keymeta::AES_KW_ID)
                        && let Some(LengthOutcome::Value(value)) = length
                        && let SizeOutcome::Inferred(detail) =
                            classify_size(mechanism, EvidenceTag::WrapOutput, value)
                    {
                        self.park_wrapped(
                            receipt.key.as_u64(),
                            ParkedSize {
                                detail,
                                tag: EvidenceTag::WrapOutput,
                            },
                        );
                    }
                }
            }
        }
        // U1: admitted AES-KW unwrap material about the fresh view
        // parks on the view (exact-one seal proof, valued admitted
        // lengths only — refused lengths park nothing and consume no
        // slot).
        if category == "unwrap"
            && mechanism == Some(crate::keymeta::AES_KW_ID)
            && let Some(LengthOutcome::Value(value)) = length
            && let Some(view) = fresh_view
            && let SizeOutcome::Inferred(detail) =
                classify_size(mechanism, EvidenceTag::UnwrapInput, value)
        {
            self.park_wrapped(
                view,
                ParkedSize {
                    detail,
                    tag: EvidenceTag::UnwrapInput,
                },
            );
        }
    }

    /// Resolve one completion's size input from the flag and trailer.
    fn size_input_for(&self, length: Option<crate::keymeta::LengthOutcome>) -> SizeInput {
        use crate::keymeta::LengthOutcome;
        match (self.key_sizes, length) {
            (false, _) => self.off_input(),
            (true, None) => SizeInput::NoEvidence,
            (true, Some(LengthOutcome::Unavailable)) => SizeInput::Unavailable,
            (true, Some(LengthOutcome::Value(value))) => SizeInput::Value(value),
        }
    }

    /// Park wrapped-material evidence about a rowless view (§5.4 U1):
    /// first park wins, the map stays within the aggregate bound,
    /// and overflow counts instead of silently dropping. Off-mode
    /// drops parks on arrival (§9 stale/replayed rule — the flag
    /// never flips mid-run, so gating the store covers every park
    /// site); a refused park is inference-side, never row loss (no
    /// partial — the count publishes as the named gap).
    fn park_wrapped(&mut self, view: u64, parked: ParkedSize) {
        if !self.key_sizes {
            return;
        }
        if self.parked.contains_key(&view) {
            return;
        }
        if self.parked.len() >= self.capacity {
            self.evidence.parked_refused = self.evidence.parked_refused.saturating_add(1);
            return;
        }
        self.parked.insert(view, parked);
    }

    /// Forward-fill a parked fact onto a touched proved bucket: the
    /// view's first sealed row carries it through the ordinary size
    /// transitions (same rules, same conflicts — never a
    /// `metadata_at_use` rewrite).
    fn forward_fill(
        &mut self,
        bucket: AggKey,
        established: Option<crate::keymeta::EstablishedKind>,
    ) {
        let Some(parked) = self.parked.remove(&bucket.object) else {
            return;
        };
        let state = self.inferred.entry(bucket).or_default();
        // The parked completion carried admitted length evidence, so
        // it counts; the detail then competes through the shared
        // path (wrapped shapes imply no mechanism qualifier and no
        // family, so the type gate is vacuous) — except onto
        // `unsupported`, which pins against parks (only terminal
        // classified evidence replaces a detail-less unsupported).
        state.size.completions = state.size.completions.saturating_add(1);
        if state.size.status != InferredStatus::Unsupported {
            state
                .size
                .accumulate_detail(established, None, None, parked.tag, parked.detail);
        }
    }

    /// Whether every new proved bucket in one resolution fits the
    /// retained budget. Existing buckets update without new slots;
    /// unknown summaries are fixed and always admit.
    fn admits(&self, resolved: &[ResolvedAssoc]) -> bool {
        let mut fresh = 0usize;
        for (i, slot) in resolved.iter().enumerate() {
            let AssocBucket::Proved(bucket) = slot.bucket else {
                continue;
            };
            let seen = resolved[..i]
                .iter()
                .any(|earlier| earlier.bucket == AssocBucket::Proved(bucket));
            if !seen && !self.aggregates.contains_key(&bucket) {
                fresh = fresh.saturating_add(1);
            }
        }
        self.aggregates.len().saturating_add(fresh) <= self.capacity
    }

    /// Open one admitted start's buckets: proved buckets start and
    /// go active; unknown associations go active (their terminal
    /// partitions once, at close).
    fn open_buckets(&mut self, resolved: &[ResolvedAssoc]) {
        for slot in resolved {
            match slot.bucket {
                AssocBucket::Proved(bucket) => {
                    let counters = self.aggregates.entry(bucket).or_default();
                    counters.started = counters.started.saturating_add(1);
                    counters.active = counters.active.saturating_add(1);
                    // Reserve the inference entry with its bucket, so
                    // terminals mutate in place and allocate nothing.
                    self.inferred.entry(bucket).or_default();
                }
                AssocBucket::Unknown(index) => {
                    self.unknown_activate(index);
                }
            }
        }
    }

    /// Close one open's buckets at its terminal: live proved buckets
    /// take the outcome, retired ones close `key_join_lost`, and the
    /// terminal partitions once to the unknown summary unless a live
    /// proved primary already counted it. Allocation-free: reserved
    /// buckets and fixed summaries only.
    fn close_open(&mut self, open: OpenKeyUse, outcome: OperationOutcome) {
        if !open.bound {
            self.evidence.unknown_key_rows = self.evidence.unknown_key_rows.saturating_add(1);
            let slot = unknown_index(
                open.category,
                unknown_reason_for(open.category, open.internal),
            );
            self.unknown[slot].active = self.unknown[slot].active.saturating_sub(1);
            self.unknown_add(slot, outcome, open.mechanism);
            return;
        }
        let mut saw_primary = false;
        for assoc in open.associations {
            saw_primary = saw_primary || assoc.primary;
            match assoc.bucket {
                AssocBucket::Proved(bucket) => {
                    if assoc.lost {
                        // Closed at invalidation time (active to
                        // `key_join_lost`); the terminal only routes
                        // once below, never double-closes.
                    } else {
                        let counters = self
                            .aggregates
                            .get_mut(&bucket)
                            .expect("admission reserved every proved bucket");
                        counters.active = counters.active.saturating_sub(1);
                        counters.add(outcome);
                    }
                }
                AssocBucket::Unknown(index) => {
                    self.unknown[index].active = self.unknown[index].active.saturating_sub(1);
                    if assoc.primary && !assoc.lost {
                        self.unknown_add(index, outcome, open.mechanism);
                    }
                }
            }
            if assoc.primary && assoc.lost {
                // A retired primary's S1 terminal routes once to the
                // unknown-key summary; its proved bucket already
                // closed `key_join_lost` above.
                self.unknown_add(
                    unknown_index(open.category, "key_join_lost"),
                    outcome,
                    open.mechanism,
                );
            }
        }
        if !saw_primary {
            // A secondary-only operation has no primary: its proved
            // secondary associations stand above while the missing
            // primary's terminal partitions unknown (never a
            // promotion of the secondary).
            let slot = unknown_index(
                open.category,
                unknown_reason_for(open.category, open.internal),
            );
            self.unknown_add(slot, outcome, open.mechanism);
        }
    }

    /// Count one refused start: no bucket, S1 untouched, PARTIAL
    /// cover. The refused open stays tracked (bounded by live
    /// machines) so its terminal lands counted; its live S1 shows in
    /// the fixed unknown summary.
    fn refuse(
        &mut self,
        key: (RegistryInstanceId, OperationId),
        instance: RegistryInstanceId,
        category: &'static str,
        started_ts_ns: u64,
        mechanism: Option<u64>,
        internal: bool,
    ) {
        self.refused.insert(
            key,
            RefusedOpen {
                instance,
                category,
                started_ts_ns,
                mechanism,
                internal,
            },
        );
        let slot = unknown_index(category, unknown_reason_for(category, internal));
        self.unknown_activate(slot);
        self.evidence.rows_refused = self.evidence.rows_refused.saturating_add(1);
        self.evidence.partial = true;
    }

    /// Bind receipts for one category: binding categories keep them,
    /// generation/digest/reference-only/KEM categories drop them
    /// with evidence (their key side is `not_applicable` or
    /// `role_unavailable`, never a fabricated association).
    /// Borrows the effect's slice (S1 emits at most two receipts per
    /// effect), so even refused terminals allocate nothing.
    fn bound_slice<'a>(
        category: &str,
        receipts: &'a [KeyReceipt],
        evidence: &mut KeyUseEvidence,
    ) -> &'a [KeyReceipt] {
        if !binds_keys(category) {
            evidence.dropped_receipts = evidence
                .dropped_receipts
                .saturating_add(receipts.len() as u64);
            return &[];
        }
        if receipts.len() > 2 {
            // Unreachable: S1 emits at most two receipts per effect
            // (asserted at emission) — counted loudly if it ever does.
            debug_assert!(false, "at most two receipts per effect");
            evidence.dropped_receipts = evidence
                .dropped_receipts
                .saturating_add(receipts.len().saturating_sub(2) as u64);
            return &receipts[..2];
        }
        receipts
    }

    /// Resolve one operation's bound receipts to their buckets:
    /// usable receipts to proved aggregate keys, unusable ones to
    /// fixed unknown summaries. The primary (first non-secondary
    /// receipt — `wrapped_object` is secondary, H9 §82) carries the
    /// terminal's partition; a secondary-only operation has no
    /// primary, so its terminal partitions unknown while its proved
    /// secondary associations stand. Stack-held (at most two
    /// receipts per effect), so even refused terminals allocate
    /// nothing.
    fn resolve(
        instance: RegistryInstanceId,
        category: &'static str,
        receipts: &[KeyReceipt],
    ) -> ([ResolvedAssoc; 2], usize) {
        debug_assert!(receipts.len() <= 2, "bound_slice truncates first");
        let primary = receipts
            .iter()
            .position(|receipt| receipt.role != KeyRole::WrappedKey);
        let mut slots = [ResolvedAssoc::NONE; 2];
        let mut len = 0usize;
        for (index, receipt) in receipts.iter().enumerate().take(slots.len()) {
            let bucket = match row_label(receipt) {
                Some(label) => AssocBucket::Proved(AggKey {
                    instance,
                    object: receipt.key.as_u64(),
                    category,
                    role: role_label(receipt.role),
                    metadata: label,
                }),
                None => AssocBucket::Unknown(unknown_index(category, metadata_reason(receipt))),
            };
            slots[len] = ResolvedAssoc {
                bucket,
                primary: Some(index) == primary,
            };
            len += 1;
        }
        (slots, len)
    }

    /// Apply one seal's (or failure's) retirement effects to the
    /// open associations (H9 §66): object retirements by exact key,
    /// session ends by model attribution. Runs BEFORE any replay or
    /// disposal the same seal/failure triggers, so a terminal can
    /// never complete a binding its own seal just unproved.
    #[cfg(test)]
    pub(crate) fn apply_invalidations(&mut self, effects: &ObjectEffects, model: &ObjectSemantics) {
        for effect in &effects.effects {
            self.apply_invalidation(effect, model);
        }
    }

    /// Shared core for a budgeted original span and the legacy whole-result
    /// adapter. No model lookup can replace a frozen metadata-at-use receipt.
    fn apply_invalidation(&mut self, effect: &ObjectEffect, model: &ObjectSemantics) {
        match effect {
            ObjectEffect::Destroyed { object, .. }
            | ObjectEffect::Retired { object, .. }
            | ObjectEffect::AccessEnded { object, .. } => {
                // Parked evidence expires with its view (every end
                // path ends the view exactly once; nothing makes it
                // live again).
                self.parked.remove(&object.as_u64());
                self.retire_object(*object);
            }
            ObjectEffect::Downgraded { object, .. }
            | ObjectEffect::MetadataInvalidated { object, .. }
            | ObjectEffect::MetadataConflict { object, .. } => self.retire_object(*object),
            ObjectEffect::SessionEnded { session, .. } => self.retire_session(*session, model),
            _ => {}
        }
    }

    /// End every active association on one object before its S1
    /// terminal (H9 §66): each loses its join once, closing active
    /// to `key_join_lost` immediately; the terminal still lands
    /// later through the ordinary path (routing once to the
    /// unknown-key summary, never double-closing).
    pub(crate) fn retire_object(&mut self, object: ObjectId) {
        let mut lost = Vec::new();
        for open in self.open.values_mut() {
            for assoc in &mut open.associations {
                if assoc.key == object && !assoc.lost {
                    assoc.lost = true;
                    lost.push(assoc.bucket);
                }
            }
        }
        self.close_lost_buckets(&lost);
    }

    /// End every active association whose key the model attributes
    /// to one ended session (domain/session loss, H9 §66). Closes
    /// like [`Self::retire_object`].
    pub(crate) fn retire_session(&mut self, session: SessionIncarnation, model: &ObjectSemantics) {
        let mut lost = Vec::new();
        for open in self.open.values_mut() {
            for assoc in &mut open.associations {
                if assoc.lost {
                    continue;
                }
                let ended = model
                    .receipt_snapshot(assoc.key)
                    .is_some_and(|snapshot| snapshot.session == session);
                if ended {
                    assoc.lost = true;
                    lost.push(assoc.bucket);
                }
            }
        }
        self.close_lost_buckets(&lost);
    }

    /// Close newly-lost associations' proved buckets at invalidation
    /// time: active out, `key_join_lost` in. Unknown-bucket
    /// associations keep their live S1 active until the terminal
    /// (which routes the outcome); the evidence counts every join
    /// lost, proved or not.
    fn close_lost_buckets(&mut self, lost: &[AssocBucket]) {
        for bucket in lost {
            self.evidence.join_lost = self.evidence.join_lost.saturating_add(1);
            if let AssocBucket::Proved(key) = bucket {
                let counters = self
                    .aggregates
                    .get_mut(key)
                    .expect("lost joins close reserved buckets");
                counters.active = counters.active.saturating_sub(1);
                counters.key_join_lost = counters.key_join_lost.saturating_add(1);
            }
        }
    }

    /// Assemble this quantum's positional receipts: the seal's
    /// references qualified to the settled call's ticket (never
    /// another call's), each carrying the input ordinal the qualified
    /// model join minted — never a renumbering of successful
    /// references (holes stay holes; equal handles keep both
    /// positions). Found-handle references join no input and yield no
    /// receipt. Metadata (presence, label, attribution) is the
    /// snapshot the join froze into the effect — never the model's
    /// current state, so routing delay cannot backfill an earlier
    /// use. Callers pass the seal's verified single settled call
    /// (see [`JointStaging::apply_seal`]).
    #[cfg(test)]
    pub(crate) fn receipts_for_call(
        &mut self,
        seal: &SealSuccess,
        settled: &SealedCall,
        _model: &ObjectSemantics,
        position: u64,
    ) -> Vec<KeyReceipt> {
        self.receipts_for_effects(&seal.effects.effects, settled, position)
    }

    /// Whether the settled call is same-thread nested re-entry: the
    /// model left exactly this ticket unresolved under the precise
    /// `SameThreadNested` gap. Ticket-qualified like the receipts
    /// below — never another call's gap.
    pub(crate) fn is_same_thread_nested(effects: &[ObjectEffect], settled: &SealedCall) -> bool {
        effects.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Unresolved { call, reason }
                    if *call == settled.ticket
                        && *reason == crate::semantics_objects::ObjectGap::SameThreadNested
            )
        })
    }

    /// This replay's completion evidence (keymeta §9): the settled
    /// call's length trailer outcome plus, for result-creating
    /// directs, the exact-one fresh view. Fail-closed: anything but
    /// an exact-one created view yields no fresh view, never a guess.
    pub(crate) fn completion_evidence_for_effects(
        effects: &[ObjectEffect],
        settled: &SealedCall,
    ) -> crate::keymeta::CompletionEvidence {
        let mut fresh_view = None;
        let mut created = 0u32;
        for effect in effects {
            if let ObjectEffect::Created { call, object, .. } = effect
                && *call == settled.ticket
            {
                created = created.saturating_add(1);
                fresh_view = Some(object.as_u64());
            }
        }
        crate::keymeta::CompletionEvidence {
            length: settled.length,
            fresh_view: if created == 1 { fresh_view } else { None },
        }
    }

    /// New H9 reads only its exact original End span. Ticket/input filtering
    /// preserves holes and equal-handle roles without a scan of other calls.
    fn receipts_for_effects(
        &mut self,
        effects: &[ObjectEffect],
        settled: &SealedCall,
        position: u64,
    ) -> Vec<KeyReceipt> {
        let mut receipts = Vec::new();
        for effect in effects {
            let ObjectEffect::Referenced {
                call,
                object,
                input,
                metadata,
                label,
                key_type,
                attribution_valid,
                first_observed,
                ..
            } = effect
            else {
                continue;
            };
            if *call != settled.ticket {
                continue;
            }
            let Some(input) = input else {
                continue;
            };
            let role = self.classify_role(settled.function, *input);
            receipts.push(KeyReceipt {
                key: *object,
                function: settled.function,
                input: *input,
                role,
                position,
                metadata: *metadata,
                label: *label,
                key_type: *key_type,
                attribution_valid: *attribution_valid,
                first_observed: *first_observed,
                lost: false,
            });
        }
        receipts
    }

    /// Classify one input's role from its descriptor action, function
    /// and input ordinal. Unclassified inputs keep their receipt
    /// with [`KeyRole::Other`] plus evidence — never a guessed role,
    /// never a dropped reference.
    fn classify_role(&mut self, function: u32, ordinal: u8) -> KeyRole {
        let name = pkcs11_module::function_name(usize::try_from(function).unwrap_or(usize::MAX));
        let action = p11scope_ebpf_common::object_policy::object_descriptor(function)
            .map(|descriptor| descriptor.action);
        match (name, action, ordinal) {
            (Some("C_WrapKey"), _, 0) => KeyRole::WrappingKey,
            (Some("C_WrapKey"), _, 1) => KeyRole::WrappedKey,
            (Some("C_DeriveKey"), _, _) => KeyRole::BaseKey,
            (Some("C_UnwrapKey"), _, _) => KeyRole::UnwrappingKey,
            (Some("C_EncapsulateKey"), _, _) => KeyRole::EncapsulationKey,
            (Some("C_DecapsulateKey"), _, _) => KeyRole::DecapsulationKey,
            (_, Some(p11scope_ebpf_common::object_policy::ObjectAction::Access), 0) => {
                KeyRole::OperationKey
            }
            _ => {
                self.evidence.unclassified_roles =
                    self.evidence.unclassified_roles.saturating_add(1);
                KeyRole::Other
            }
        }
    }
}

/// A sink tee: every effect feeds the key-use reducer and the outer
/// sink. Used by [`JointStaging::apply_seal`] so one replay drives
/// both consumers from the same single pass.
pub(crate) struct KeyUseTee<'a, S: OperationSink> {
    outer: &'a mut S,
    keyuse: &'a mut KeyUseReducer,
    instance: RegistryInstanceId,
    /// Prospective-association ledgers (N1c): the shared owner when
    /// present, else the scene fallback; ends release to the minter.
    shared: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
    fallback: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
    source: Option<&'a crate::semantics_objects::journal::StagedResourceOrigin>,
}

impl<'a, S: OperationSink> KeyUseTee<'a, S> {
    /// Tee one reduction's effects into the shared reducer plus an
    /// outer sink (the registry's guarded Joint arm uses a
    /// no-op outer: effects feed only the reducer there).
    pub(crate) fn new(
        outer: &'a mut S,
        keyuse: &'a mut KeyUseReducer,
        instance: RegistryInstanceId,
        shared: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
        fallback: Option<&'a mut crate::semantics_objects::journal::StagingLedger>,
    ) -> Self {
        Self {
            outer,
            keyuse,
            instance,
            shared,
            fallback,
            source: None,
        }
    }
}

impl<S: OperationSink> OperationSink for KeyUseTee<'_, S> {
    const WANTS_EFFECTS: bool = true;

    fn emit(&mut self, effect: OperationEffect) {
        self.keyuse.observe_effect_from_stage(
            self.instance,
            &effect,
            self.shared.as_deref_mut(),
            self.fallback.as_deref_mut(),
            self.source,
        );
        self.outer.emit(effect);
    }
}

/// Budgeted-disposal tee: `Ended` terminals feed the preserved
/// reducer with their fallback association releases queued for the
/// shared leaf budget (never a synchronous index walk). Other
/// effects (which the budgeted invalidation never emits, but a
/// future retire scope might) fall back to immediate disposal-mint
/// handling with the fallback ledger. Preserves terminal reasons
/// and effect order (the caller drains the queue FIFO before
/// absorbing).
pub(crate) struct DisposalTee<'a> {
    keyuse: &'a mut KeyUseReducer,
    instance: RegistryInstanceId,
    assoc_queue: &'a mut VecDeque<u64>,
    captured: &'a mut VecDeque<OperationEffect>,
}

impl<'a> DisposalTee<'a> {
    pub(crate) fn new(
        keyuse: &'a mut KeyUseReducer,
        instance: RegistryInstanceId,
        assoc_queue: &'a mut VecDeque<u64>,
        captured: &'a mut VecDeque<OperationEffect>,
    ) -> Self {
        Self {
            keyuse,
            instance,
            assoc_queue,
            captured,
        }
    }
}

impl OperationSink for DisposalTee<'_> {
    const WANTS_EFFECTS: bool = true;

    fn emit(&mut self, effect: OperationEffect) {
        match &effect {
            OperationEffect::Ended {
                id,
                outcome,
                length,
                corroboration,
                ..
            } => {
                self.keyuse.observe_ended_queued_for_disposal(
                    self.instance,
                    id,
                    outcome,
                    length,
                    corroboration,
                    self.assoc_queue,
                );
            }
            // Retire and invalidation cursors emit only `Ended`; a
            // `Started` (today unreachable here) captures FIFO for the
            // budgeted mint drain instead of minting synchronously, so
            // no disposal path can walk a mint unbudgeted.
            OperationEffect::Started { .. } => {
                self.captured.push_back(effect);
            }
            _ => {
                self.keyuse
                    .observe_effect_from_stage(self.instance, &effect, None, None, None);
            }
        }
    }
}

/// Capturing sink for one head's synchronous observe: the effects
/// queue FIFO into the drain instead of minting synchronously, so a
/// fallback mint never walks unbounded inside the atomic region.
/// Bounded by the head's own effects (a Bounded head touches O(1)
/// machines, so at most a few effects).
struct CaptureSink {
    effects: Vec<OperationEffect>,
}

impl OperationSink for CaptureSink {
    const WANTS_EFFECTS: bool = true;

    fn emit(&mut self, effect: OperationEffect) {
        self.effects.push(effect);
    }
}

/// One staged head retained across its budgeted disposal: the
/// peeked position plus whether the head observes Bounded (`false`
/// pops for 1 unit; retiring and PENDING heads run their cursors
/// first and pop without observing). Retained once at selection, so
/// the classification never re-reads on short credit.
struct PendingHead {
    position: u64,
    bounded: bool,
}

/// One peeked staged head awaiting classification: the charged peek
/// retains its facts here, so a refused classify grant resumes
/// without re-peeking (re-peeking would livelock 1-unit polls: the
/// peek spends the unit the classify needs).
struct PeekedHead {
    position: u64,
    native: Option<crate::attach::capture::NativeDomainId>,
    facts: SemanticCall,
    origin: EffectOrigin,
}

/// Charge-then-classify one staged head: grants the classify lookup
/// before the peek reads it (login/logout slot resolution reads the
/// open map once; every other shape classifies pure). Returns `None`
/// WITHOUT classifying when the grant refuses (caller yields with
/// the head retained; nothing read).
fn classify_head_charged(
    throwaway: &EdgeSemantics,
    facts: &SemanticCall,
    gate: &mut crate::semantics_objects::journal::LeafBudget,
) -> Option<crate::semantics_edge::RetirePeek> {
    let descriptor = crate::kinds::descriptor(&facts.function)
        .unwrap_or(p11scope_ebpf_common::SlotSemantics::COUNT_ONLY);
    if matches!(
        descriptor.lifecycle,
        x if x == p11scope_ebpf_common::lifecycle::LOGIN
            || x == p11scope_ebpf_common::lifecycle::LOGOUT
    ) && crate::semantics_edge::EdgeSemantics::auth_retires_slot(facts)
        && !gate.try_charge()
    {
        return None;
    }
    Some(throwaway.would_retire_scope(facts))
}

/// Resumable cursor for the final preserved-summary absorb: merges
/// a fully-closed preservation reducer's fixed unknown summaries
/// into the shared reducer one row per leaf through the shared gate
/// (one fused row merge per step, like one slot snapshot per sweep
/// visit), then folds evidence once. Shares the row and evidence
/// merge helpers with the synchronous absorb so the two cannot
/// drift.
struct PreservedAbsorbCursor {
    other_unknown: Box<[UnknownCounters; UNKNOWN_BUCKETS]>,
    other_ever_live: [bool; UNKNOWN_BUCKETS],
    other_evidence: KeyUseEvidence,
    next: usize,
    evidence_done: bool,
}

impl PreservedAbsorbCursor {
    fn new(other: KeyUseReducer) -> Self {
        debug_assert!(other.open.is_empty() && other.refused.is_empty());
        debug_assert!(other.aggregates.is_empty());
        debug_assert!(other.pending_shared_releases.is_empty());
        Self {
            other_unknown: other.unknown,
            other_ever_live: other.unknown_ever_live,
            other_evidence: other.evidence,
            next: 0,
            evidence_done: false,
        }
    }

    /// Drive one absorb step through the shared pre-debit `gate`:
    /// one fixed-summary row per leaf, then the evidence fold once.
    /// Returns whether the absorb completed; false yields with the
    /// row index retained, resuming on fresh credit.
    fn poll(
        &mut self,
        keyuse: &mut KeyUseReducer,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> bool {
        loop {
            if self.next >= UNKNOWN_BUCKETS {
                if self.evidence_done {
                    return true;
                }
                if !gate.try_charge() {
                    return false;
                }
                #[cfg(test)]
                keyuse.bump_absorb_read_for_test();
                keyuse.absorb_evidence_counts(&self.other_evidence);
                self.evidence_done = true;
                return true;
            }
            if !gate.try_charge() {
                return false;
            }
            #[cfg(test)]
            keyuse.bump_absorb_read_for_test();
            let index = self.next;
            keyuse.absorb_bucket(
                index,
                &self.other_unknown[index],
                self.other_ever_live[index],
            );
            self.next = index + 1;
        }
    }
}

/// One captured `Started` effect awaiting its budgeted mint: the
/// admission (duplicate check, resolution, budget check) already ran
/// synchronously; the mint cursor walks and commits through the
/// shared gate; the open lands on commit, the refused row on refusal
/// (mirroring the synchronous Started arm on both paths).
struct PendingStartDrain {
    key: (RegistryInstanceId, OperationId),
    instance: RegistryInstanceId,
    category: &'static str,
    mechanism: Option<u64>,
    started_ts_ns: u64,
    internal: bool,
    slots: [ResolvedAssoc; 2],
    slots_len: usize,
    receipts: Vec<KeyReceipt>,
    mint: crate::semantics_objects::journal::LedgerMintCursor,
}

/// Resumable cursor for one feed's stranded staged disposal: holds
/// the preservation reducers across credits so no credit exceeds its
/// leaf budget. Each head's H9 chain unlink drains first (one leaf
/// per head/next/inspect read); its removed pool charge is RETAINED
/// until the payload drops (drop-then-refund, never an early refund
/// while the payload lives). The head then pops, reduces (Joint)
/// and counts, with its effects captured FIFO and drained in emission
/// order: `Started` mints walk and commit through the shared gate one
/// leaf per unit (the unfinished mint and the H9 payload lease wait
/// together until insert or refusal commits), `Ended` closes queue
/// their releases, directs reduce synchronously. Finalization drains
/// the throwaway via a resumable budgeted invalidation (one leaf per
/// machine pop + terminal, pending/detached drop, or open unbind)
/// with fallback association releases queued FIFO and drained through
/// the same gate (one leaf per chain read), preserving terminal
/// reasons and effect order until the per-feed results merge once
/// through the resumable absorb (one row per leaf, then the evidence
/// fold). At most one leaf per unit.
/// Worst-case leaves for one non-retiring staged head's atomic
/// reduction (pop + synchronous edge observe + effect capture +
/// key-use admit): 1 pop plus a blanket margin for the O(1)
/// uninstrumented sync reads (edge gets, key-use admits), rounded to
/// 56. Association mint walks are NOT inside this reserve: they drain
/// per-leaf through the same gate after the pop (a long-bucket walk
/// spans credits instead of exceeding one). The caller reserve-checks
/// (`try_charge_n`) before starting a head and yields without
/// starting when fewer remain (retry with a fresh credit). Retiring
/// and PENDING heads use resumable cursors (exact per-leaf, no
/// bound).
const HEAD_WORST: usize = 56;
/// Bounded atomic region minus its pop: the pop charges 1 at its own
/// read, so the reserve covers the remaining 55 (same 56 total, with
/// every read charged where it happens).
const HEAD_OBSERVE_RESERVE: usize = HEAD_WORST - 1;

pub(crate) struct FeedDisposalCursor {
    instance: RegistryInstanceId,
    is_joint: bool,
    throwaway: Option<EdgeSemantics>,
    preserved: Option<KeyUseReducer>,
    pending_release: Option<crate::semantics_objects::journal::LedgerReleaseCursor>,
    pending_head: Option<PendingHead>,
    pending_peek: Option<PeekedHead>,
    /// Retained H9 charge from a completed unlink whose payload has
    /// not yet dropped: held across yields (including the pop-credit
    /// boundary), through the captured effects' budgeted drain until
    /// the mint commits or refuses, and refunded once after the
    /// payload drop. `None` when no unlink has completed ahead of its
    /// drop. On terminal cancellation the cursor drops with the
    /// lease, refunding once.
    pending_lease: Option<(
        usize,
        Option<crate::semantics_edge::resources::ResourceLease>,
    )>,
    invalidate: Option<crate::semantics_edge::EdgeInvalidationCursor>,
    /// All-scope retire cursor for one staged head (C_Finalize OK,
    /// CRYPTOKI_NOT_INITIALIZED, Cancelled terminals): held across
    /// credits until the head's retire drains, then the head pops
    /// WITHOUT a second observe (the cursor already applied the
    /// retire; a second observe would double-retire).
    head_retire_all: Option<crate::semantics_edge::EdgeInvalidationCursor>,
    /// Subset-scope retire cursor for one staged head (Session /
    /// SessionMachines / Slot / Selected): same hold-and-pop discipline.
    head_retire: Option<crate::semantics_edge::EdgeRetireCursor>,
    /// Budgeted pending-admission cursor for one staged PENDING head
    /// (route + origin capture + insert + oldest-first eviction, one
    /// leaf per visit): held across credits until the admission
    /// commits, then the head pops WITHOUT a second observe (a second
    /// observe would double-queue).
    head_pending: Option<crate::semantics_edge::PendingAdmissionCursor>,
    /// Captured head effects awaiting the FIFO drain, in emission
    /// order: the drain empties this before the next head is selected
    /// or the feed finalizes, so preservation completes per head.
    pending_effects: VecDeque<OperationEffect>,
    /// Captured `Started` effect awaiting its budgeted mint commit.
    pending_start: Option<PendingStartDrain>,
    /// Set once the head's retire cursor completes (All or subset):
    /// the pending head pops without observe on re-entry.
    head_retired: bool,
    assoc_queue: VecDeque<u64>,
    assoc_release: Option<crate::semantics_objects::journal::LedgerReleaseCursor>,
    finalize_started: bool,
    /// Resumable final preserved-summary absorb (one row per leaf,
    /// then the evidence fold): set once the finalization
    /// invalidation and association releases complete, driven
    /// through the shared gate until the feed finalizes.
    preserved_absorb: Option<PreservedAbsorbCursor>,
    finalized: bool,
}

impl FeedDisposalCursor {
    pub(crate) fn new(instance: RegistryInstanceId, is_joint: bool) -> Self {
        Self {
            instance,
            is_joint,
            throwaway: is_joint.then(EdgeSemantics::default),
            preserved: is_joint.then(KeyUseReducer::new),
            pending_release: None,
            pending_head: None,
            pending_peek: None,
            pending_lease: None,
            invalidate: None,
            head_retire_all: None,
            head_retire: None,
            head_pending: None,
            pending_effects: VecDeque::new(),
            pending_start: None,
            head_retired: false,
            assoc_queue: VecDeque::with_capacity(crate::semantics_edge::MAX_EDGE_ACTIVE_OPS),
            assoc_release: None,
            finalize_started: false,
            preserved_absorb: None,
            finalized: !is_joint,
        }
    }

    /// Test-only retained-lease bytes: `Some` while an unlinked head's
    /// charge is held ahead of its payload drop.
    #[cfg(test)]
    pub(crate) fn pending_lease_bytes_for_test(&self) -> Option<usize> {
        self.pending_lease.as_ref().map(|(bytes, _)| *bytes)
    }

    /// Test-only drain state: whether a captured `Started` mint or
    /// further captured effects still await the budgeted drain.
    #[cfg(test)]
    pub(crate) fn has_inflight_drain_for_test(&self) -> bool {
        self.pending_start.is_some() || !self.pending_effects.is_empty()
    }

    /// Test-only read of the throwaway edge's unified read counter
    /// (0 for pure feeds, which keep no throwaway).
    #[cfg(test)]
    pub(crate) fn throwaway_edge_reads_for_test(&self) -> usize {
        self.throwaway
            .as_ref()
            .map_or(0, |edge| edge.test_edge_reads_for_test())
    }

    /// Test-only reset of the throwaway edge's unified read counter.
    #[cfg(test)]
    pub(crate) fn reset_throwaway_edge_reads_for_test(&self) {
        if let Some(edge) = self.throwaway.as_ref() {
            edge.reset_test_edge_reads_for_test();
        }
    }

    /// Drive one feed's disposal through the shared pre-debit
    /// `gate`. Returns whether the feed completed. `fallback`
    /// carries the association ledger for Joint preservation (`None`
    /// for pure feeds, unused); the caller prepares its table before
    /// the credited polls (disposal start does in production), since
    /// table construction is outside every leaf credit — an
    /// unprepared fallback refuses Full without a table. `keyuse`
    /// absorbs the preserved summaries once at the end. The caller
    /// counts the feed visit itself before the first poll.
    pub(crate) fn poll(
        &mut self,
        feed: &mut JointStaging,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        mut fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        keyuse: &mut KeyUseReducer,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> bool {
        loop {
            if gate.remaining() == 0 {
                return false;
            }
            if let Some(release) = self.assoc_release.as_mut() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "queued assoc release needs its ledger");
                    return false;
                };
                let (done, result) = fallback_ledger.release_step(release, gate);
                if !done {
                    return false;
                }
                self.assoc_release = None;
                drop(result);
                continue;
            }
            if let Some(ticket) = self.assoc_queue.pop_front() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "queued assoc release needs its ledger");
                    self.assoc_queue.push_front(ticket);
                    return false;
                };
                let cursor = fallback_ledger.release_assoc_cursor(ticket);
                self.assoc_release = Some(cursor);
                continue;
            }
            if let Some(release) = self.pending_release.as_mut() {
                let (done, result) = ledger.release_step(release, gate);
                if !done {
                    return false;
                }
                self.pending_release = None;
                if let Some(lease) = result {
                    debug_assert!(self.pending_lease.is_none());
                    self.pending_lease = Some(lease);
                }
                continue;
            }
            if self.invalidate.is_some() {
                if !self.is_joint {
                    self.invalidate = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let invalidate = self.invalidate.as_mut().expect("invalidation retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_invalidation_step(invalidate, &mut tee, gate);
                if !done {
                    return false;
                }
                self.invalidate = None;
                continue;
            }
            if self.preserved_absorb.is_some() {
                if !self.is_joint {
                    self.preserved_absorb = None;
                    continue;
                }
                let absorb = self.preserved_absorb.as_mut().expect("absorb retained");
                if !absorb.poll(keyuse, gate) {
                    return false;
                }
                self.preserved_absorb = None;
                continue;
            }
            if self.head_retire_all.is_some() {
                if !self.is_joint {
                    self.head_retire_all = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let retire = self.head_retire_all.as_mut().expect("head retire retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_invalidation_step(retire, &mut tee, gate);
                if !done {
                    return false;
                }
                self.head_retire_all = None;
                self.head_retired = true;
                continue;
            }
            if self.head_retire.is_some() {
                if !self.is_joint {
                    self.head_retire = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let retire = self.head_retire.as_mut().expect("head retire retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_retire_step(retire, &mut tee, gate);
                if !done {
                    return false;
                }
                self.head_retire = None;
                self.head_retired = true;
                continue;
            }
            if self.head_pending.is_some() {
                if !self.is_joint {
                    self.head_pending = None;
                    continue;
                }
                let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                let pending = self.head_pending.as_mut().expect("head admission retained");
                let mut tee = DisposalTee::new(
                    preserved,
                    self.instance,
                    &mut self.assoc_queue,
                    &mut self.pending_effects,
                );
                let done = throwaway.poll_pending_admission_step(pending, &mut tee, gate);
                if !done {
                    return false;
                }
                self.head_pending = None;
                self.head_retired = true;
                continue;
            }
            if self.pending_head.is_some() {
                if self.head_retired {
                    let expected = self.pending_head.as_ref().expect("head retained").position;
                    let Some(popped) = feed.pop_head_charged(expected, gate) else {
                        return false;
                    };
                    feed.frontier = feed.frontier.max(popped.position);
                    feed.history_disposed = feed.history_disposed.saturating_add(1);
                    self.pending_head = None;
                    self.head_retired = false;
                    drop(popped);
                    if self.pending_start.is_none() && self.pending_effects.is_empty() {
                        drop(self.pending_lease.take());
                    }
                    continue;
                }
                if !self.is_joint {
                    let expected = self.pending_head.as_ref().expect("head retained").position;
                    let Some(popped) = feed.pop_head_charged(expected, gate) else {
                        return false;
                    };
                    feed.frontier = feed.frontier.max(popped.position);
                    feed.history_disposed = feed.history_disposed.saturating_add(1);
                    self.pending_head = None;
                    drop(popped);
                    drop(self.pending_lease.take());
                    continue;
                }
                let pending = self.pending_head.as_ref().expect("head retained");
                let (expected, bounded) = (pending.position, pending.bounded);
                if bounded && !gate.try_charge_n(HEAD_OBSERVE_RESERVE) {
                    return false;
                }
                let Some(popped) = feed.pop_head_charged(expected, gate) else {
                    return false;
                };
                {
                    let throwaway = self.throwaway.as_mut().expect("joint keeps reducers");
                    let mut capture = CaptureSink {
                        effects: Vec::new(),
                    };
                    // Conservative unbound: disposal observes without seal
                    // evidence, so `observe_with_effects` hard-codes
                    // `internal=false` and every Started effect drains with
                    // nesting unproven. Refused and receipt-less terminals
                    // keep their unknown-row route, but NSS self-test inner
                    // calls disposed after a void read `unbound`, never
                    // `same_thread_nested` (the budgeted drain threads the
                    // flag through; the disposal path only ever carries
                    // false). Pinned by the conservative-unbound twin.
                    throwaway.observe_with_effects(&popped.facts, &popped.origin, &mut capture);
                    self.pending_effects.extend(capture.effects);
                }
                feed.frontier = feed.frontier.max(popped.position);
                feed.history_disposed = feed.history_disposed.saturating_add(1);
                self.pending_head = None;
                // The payload drops before its lease refunds, and the
                // lease stays retained while captured effects await
                // the drain, so the mint commits or refuses with the
                // H9 custody still held (like the synchronous replay,
                // which mints while the staged member is live).
                drop(popped);
                if self.pending_start.is_none() && self.pending_effects.is_empty() {
                    drop(self.pending_lease.take());
                }
                continue;
            }
            // Drain captured effects FIFO before selecting the next
            // head or finalizing: preservation completes per head, in
            // emission order (a retained mint and its H9 payload lease
            // wait here together, never past the finalize absorb).
            if self.pending_start.is_some() || !self.pending_effects.is_empty() {
                if !self.is_joint {
                    self.pending_start = None;
                    self.pending_effects.clear();
                    continue;
                }
                if !self.poll_effect_drain(fallback.as_deref_mut(), gate) {
                    return false;
                }
                // The drain completed: every captured mint committed
                // or refused, so the popped payload's retained H9
                // lease refunds now (after the payload drop).
                drop(self.pending_lease.take());
                continue;
            }
            if self.pending_peek.is_none() {
                match feed.peek_head_charged(gate) {
                    StagedPeek::Yield => return false,
                    StagedPeek::Empty => {
                        if self.finalized {
                            return true;
                        }
                        if !self.is_joint {
                            self.finalized = true;
                            return true;
                        }
                        if !self.finalize_started {
                            if self.throwaway.is_none() || self.preserved.is_none() {
                                debug_assert!(false, "joint finalizes once with live reducers");
                                return false;
                            }
                            let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                            self.invalidate =
                                Some(throwaway.start_budgeted_invalidation(true, None, false));
                            self.finalize_started = true;
                            continue;
                        }
                        debug_assert!(self.invalidate.is_none());
                        debug_assert!(self.assoc_queue.is_empty());
                        debug_assert!(self.assoc_release.is_none());
                        debug_assert!(self.pending_head.is_none());
                        debug_assert!(self.pending_start.is_none());
                        debug_assert!(self.pending_effects.is_empty());
                        debug_assert!(self.pending_lease.is_none());
                        // The throwaway stays (resourceless, drained: drop timing
                        // is unobservable) so post-finalize read accounting keeps
                        // its counter; the cursor drop frees it with the void.
                        assert!(self.throwaway.is_some(), "joint finalizes once");
                        if self.preserved_absorb.is_none() && self.preserved.is_some() {
                            let preserved = self.preserved.take().expect("joint finalizes once");
                            self.preserved_absorb = Some(PreservedAbsorbCursor::new(preserved));
                        }
                        if self.preserved_absorb.is_some() {
                            continue;
                        }
                        debug_assert!(self.preserved.is_none());
                        self.finalized = true;
                        return true;
                    }
                    StagedPeek::Head {
                        position,
                        native,
                        facts,
                        origin,
                    } => {
                        self.pending_peek = Some(PeekedHead {
                            position,
                            native,
                            facts,
                            origin,
                        });
                    }
                }
            }
            if self.pending_lease.is_some() {
                debug_assert!(false, "a retained lease always pairs with its head");
                return false;
            }
            // Classify once (charged) and start retiring and admission
            // cursors now; their arms run after the unlink drains (loop
            // order), so the unlink-then-work order stands. NoOp/Bounded
            // retain their marker for the pop arm. Pure feeds pop
            // directly. A refused classify grant yields with the peek
            // retained (no re-peek, no re-read).
            let (position, native, bounded) = if !self.is_joint {
                let peeked = self.pending_peek.take().expect("peek retained");
                (peeked.position, peeked.native, false)
            } else {
                let retained = self.pending_peek.as_ref().expect("peek retained");
                let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                let Some(peek) = classify_head_charged(throwaway, &retained.facts, gate) else {
                    return false;
                };
                let peeked = self.pending_peek.take().expect("peek retained");
                let (position, native) = (peeked.position, peeked.native);
                let bounded = match peek {
                    crate::semantics_edge::RetirePeek::All {
                        count_reconciliations,
                    } => {
                        let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                        self.head_retire_all = Some(throwaway.start_budgeted_invalidation(
                            false,
                            Some(&peeked.origin),
                            count_reconciliations,
                        ));
                        false
                    }
                    crate::semantics_edge::RetirePeek::Subset(scope) => {
                        let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                        self.head_retire =
                            Some(throwaway.start_budgeted_retire(scope, &peeked.origin));
                        false
                    }
                    crate::semantics_edge::RetirePeek::Pending => {
                        let throwaway = self.throwaway.as_ref().expect("joint keeps reducers");
                        self.head_pending = Some(throwaway.start_pending_admission(peeked.facts));
                        false
                    }
                    crate::semantics_edge::RetirePeek::NoOp => false,
                    crate::semantics_edge::RetirePeek::Bounded => true,
                };
                (position, native, bounded)
            };
            let cursor = match native {
                Some(native) => ledger.release_cursor_collected(native, position),
                None => ledger.release_cursor(position),
            };
            self.pending_head = Some(PendingHead { position, bounded });
            self.pending_release = Some(cursor);
            continue;
        }
    }

    /// Drain captured head effects FIFO through the shared pre-debit
    /// `gate`: `Started` mints walk and commit through the gate one
    /// leaf per unit (the unfinished mint waits here until insert or
    /// refusal commits), `Ended` closes queue their releases, directs
    /// reduce synchronously (no ledger). Returns whether the queue
    /// drained; false yields with the retained mint/effects resuming
    /// on fresh credit. Preserves the synchronous Started arm's rows,
    /// evidence, refusals and custody on every path.
    fn poll_effect_drain(
        &mut self,
        mut fallback: Option<&mut crate::semantics_objects::journal::StagingLedger>,
        gate: &mut crate::semantics_objects::journal::LeafBudget,
    ) -> bool {
        use crate::semantics_objects::journal::MintStepOutcome;
        loop {
            // A drained queue reports done even without gate left:
            // the caller refunds the popped payload's retained H9
            // lease on completion, and an empty-but-gateless false
            // would strand that retention past the finalize.
            if self.pending_start.is_none() && self.pending_effects.is_empty() {
                return true;
            }
            if gate.remaining() == 0 {
                return false;
            }
            // FIFO: an Ended close's queued association release drains
            // before any later Started mint starts or resumes, so a
            // replacement's outcome never depends on where a credit
            // boundary lands. A refused grant yields with the release
            // retained (the mint waits behind it); trailing releases
            // with no later effects drain via the outer arms.
            if self.assoc_release.is_some() || !self.assoc_queue.is_empty() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "a queued assoc release needs its ledger");
                    return false;
                };
                if let Some(release) = self.assoc_release.as_mut() {
                    let (done, result) = fallback_ledger.release_step(release, gate);
                    if !done {
                        return false;
                    }
                    self.assoc_release = None;
                    drop(result);
                    continue;
                }
                if let Some(ticket) = self.assoc_queue.pop_front() {
                    let cursor = fallback_ledger.release_assoc_cursor(ticket);
                    self.assoc_release = Some(cursor);
                    continue;
                }
            }
            if self.pending_start.is_some() {
                let Some(fallback_ledger) = fallback.as_deref_mut() else {
                    debug_assert!(false, "a started drain needs its ledger");
                    return false;
                };
                let start = self.pending_start.as_mut().expect("started drain retained");
                match fallback_ledger.mint_step(&mut start.mint, gate) {
                    MintStepOutcome::Yield => return false,
                    MintStepOutcome::Done(result) => {
                        let start = self.pending_start.take().expect("started drain retained");
                        let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                        match result {
                            Ok(ticket) => preserved.drain_started_post(start, ticket),
                            Err(_) => preserved.refuse(
                                start.key,
                                start.instance,
                                start.category,
                                start.started_ts_ns,
                                start.mechanism,
                                start.internal,
                            ),
                        }
                    }
                }
                continue;
            }
            let Some(effect) = self.pending_effects.pop_front() else {
                return true;
            };
            match effect {
                OperationEffect::Started {
                    id,
                    category,
                    mechanism,
                    key_receipt,
                    origin,
                    internal,
                } => {
                    let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                    let started = preserved.drain_started_pre(
                        self.instance,
                        id,
                        category,
                        mechanism,
                        key_receipt,
                        origin.ts_ns,
                        internal,
                        fallback.as_deref(),
                    );
                    if let Some(started) = started {
                        self.pending_start = Some(started);
                    }
                }
                OperationEffect::Ended {
                    id,
                    outcome,
                    length,
                    corroboration,
                    ..
                } => {
                    let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                    preserved.observe_ended_queued_for_disposal(
                        self.instance,
                        &id,
                        &outcome,
                        &length,
                        &corroboration,
                        &mut self.assoc_queue,
                    );
                }
                effect => {
                    let preserved = self.preserved.as_mut().expect("joint keeps reducers");
                    preserved.observe_effect_from_stage(self.instance, &effect, None, None, None);
                }
            }
        }
    }
}

#[cfg(test)]
mod disposal_tests {
    use super::*;
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::{LeafBudget, StagingLedger};

    fn call(function: &str, session: u64, rv: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            rv,
            session,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    fn init_call(function: &str, session: u64, mechanism: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            session,
            mechanism,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    fn origin(function: &str, session: u64, ts_ns: u64) -> EffectOrigin {
        EffectOrigin {
            function: function.into(),
            session,
            ts_ns,
        }
    }

    fn joint_feed() -> JointStaging {
        JointStaging::select_joint_for_test()
    }

    fn unknown_sums(keyuse: &KeyUseReducer) -> [u64; 4] {
        let mut sums = [0u64; 4];
        for row in keyuse.unknown_counters().iter() {
            sums[0] += row.completed;
            sums[1] += row.failed;
            sums[2] += row.cancelled;
            sums[3] += row.unknown;
        }
        sums
    }

    #[test]
    fn feed_disposal_finalize_with_65_truncated_opens_is_resumable() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(7);
        for position in 1..=65u64 {
            let session = 1000 + position;
            feed.stage(
                init_call("C_SignInit", session, 0x000d, 100 + position),
                origin("C_SignInit", session, 100 + position),
                position,
                &mut ledger,
            )
            .unwrap();
        }
        assert_eq!(feed.staged_len(), 65);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0;
        let mut max_spent = 0;
        let mut sum_spent = 0;
        let mut sum_reads = 0;
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            let spent = gate.spent();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test();
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            assert!(
                reads <= spent,
                "poll {polls} reads {reads} above debited {spent}"
            );
            max_spent = max_spent.max(spent);
            sum_spent += spent;
            sum_reads += reads;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 512, "the 65-open disposal must complete");
        }
        assert!(polls > 2, "65 opens need several credits, got {polls}");
        assert_eq!(max_spent, 64, "at least one full credit is exercised");
        assert!(sum_reads <= sum_spent);
        assert_eq!(feed.staged_len(), 0);
        assert_eq!(feed.history_disposed(), 65);
        assert_eq!(unknown_sums(&keyuse)[3], 65, "65 truncated Unknown rows");
        assert_eq!(unknown_sums(&keyuse)[2], 0, "no Cancelled rows here");
        assert_eq!(ledger.staged(), 0, "every H9 released");
        assert_eq!(
            fallback.census(),
            0,
            "every fallback association released exactly once"
        );
    }

    /// Disposal is conservative unbound: without seal evidence the
    /// Started drain carries `internal=false` always, so disposed
    /// heads (including NSS self-test inner calls after a void) read
    /// `unbound`-family reasons, never `same_thread_nested`.
    #[test]
    fn feed_disposal_is_conservative_unbound_never_nested() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(31);
        for position in 1..=4u64 {
            let session = 3000 + position;
            feed.stage(
                init_call("C_SignInit", session, 0x000d, 100 + position),
                origin("C_SignInit", session, 100 + position),
                position,
                &mut ledger,
            )
            .unwrap();
        }
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0;
        loop {
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 64, "the disposal must complete");
        }
        assert_eq!(unknown_sums(&keyuse)[3], 4, "four truncated Unknown rows");
        let nested_at = UNKNOWN_REASONS
            .iter()
            .position(|reason| *reason == SAME_THREAD_NESTED_REASON)
            .expect("the frozen vocabulary names nesting");
        for (cat_at, category) in UNKNOWN_CATEGORIES.iter().enumerate() {
            let at = cat_at * UNKNOWN_REASONS.len() + nested_at;
            let row = &keyuse.unknown_counters()[at];
            assert_eq!(
                row.unknown + row.completed + row.failed + row.cancelled,
                0,
                "category {category} keeps no nested rows"
            );
        }
    }

    #[test]
    fn feed_disposal_c_finalize_head_with_65_machines_retires_resumably() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(9);
        for position in 1..=65u64 {
            let session = 2000 + position;
            feed.stage(
                init_call("C_SignInit", session, 0x000d, 100 + position),
                origin("C_SignInit", session, 100 + position),
                position,
                &mut ledger,
            )
            .unwrap();
        }
        feed.stage(
            call("C_Finalize", p11scope_ebpf_common::SESSION_NONE, 0, 1000),
            origin("C_Finalize", p11scope_ebpf_common::SESSION_NONE, 1000),
            66,
            &mut ledger,
        )
        .unwrap();
        assert_eq!(feed.staged_len(), 66);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0;
        let mut max_spent = 0;
        let mut sum_spent = 0;
        let mut sum_reads = 0;
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            let spent = gate.spent();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test();
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            assert!(
                reads <= spent,
                "poll {polls} reads {reads} above debited {spent}"
            );
            max_spent = max_spent.max(spent);
            sum_spent += spent;
            sum_reads += reads;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 1024, "the finalize retire must complete");
        }
        assert!(polls > 2, "65 retires need several credits, got {polls}");
        assert_eq!(max_spent, 64, "at least one full credit is exercised");
        assert!(sum_reads <= sum_spent);
        assert_eq!(feed.staged_len(), 0);
        assert_eq!(feed.history_disposed(), 66);
        assert_eq!(
            unknown_sums(&keyuse)[2],
            65,
            "the 65 retired opens close Cancelled (not Unknown)"
        );
        assert_eq!(ledger.staged(), 0, "every H9 released");
        assert_eq!(
            fallback.census(),
            0,
            "every fallback association released exactly once"
        );
    }

    #[test]
    fn feed_disposal_last_unit_unlink_retains_lease_until_pop() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(11);
        feed.stage(
            init_call("C_SignInit", 3001, 0x000d, 100),
            origin("C_SignInit", 3001, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let pool_before = pool.snapshot().charged_bytes;
        let mut unlink_polls = 0;
        loop {
            let mut gate = LeafBudget::new(1);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(!done, "one-unit credits cannot finish a head plus finalize");
            unlink_polls += 1;
            assert!(unlink_polls < 64, "the unlink must complete");
            if cursor.pending_lease_bytes_for_test().is_some() {
                break;
            }
        }
        assert_eq!(feed.staged_len(), 1, "the head stays staged");
        assert_eq!(
            pool.snapshot().charged_bytes,
            pool_before,
            "no pool refund while the payload lives"
        );
        pool.reference_set_limit(pool.snapshot().charged_bytes);
        assert!(
            fallback.mint_keyassoc(16).is_err(),
            "exact-fit: no room while the H9 lease is retained"
        );
        let mut gate = LeafBudget::new(64);
        let done = cursor.poll(
            &mut feed,
            &mut ledger,
            Some(&mut fallback),
            &mut keyuse,
            &mut gate,
        );
        let _ = done;
        assert_eq!(feed.staged_len(), 0, "the pop drops the payload");
        assert_eq!(
            cursor.pending_lease_bytes_for_test(),
            None,
            "the drop refunds the retained lease"
        );
        assert!(
            pool.snapshot().charged_bytes < pool_before,
            "the pop refunds the pool charge"
        );
        pool.reference_set_limit(usize::MAX);
        assert!(
            fallback.mint_keyassoc(16).is_ok(),
            "room returns once the payload drops"
        );
    }

    /// Queued disposal `Ended` handling matches the synchronous arm
    /// exactly (same closes, unknown summaries, evidence, refusals;
    /// ledger releases deferred FIFO without loss): random opens then
    /// random terminals, sync vs queued + budgeted drain, over 50
    /// seeds. Guards the duplicated `Ended` arm against drift.
    #[test]
    fn queued_ended_matches_synchronous_observe() {
        use crate::semantics_edge::OperationId;
        for seed in 0..50u64 {
            let mut snapshots = Vec::new();
            for path in 0..2 {
                let mut state = seed.wrapping_add(0xabcd_ef01_2345_6789);
                let mut next = || {
                    state ^= state >> 12;
                    state ^= state << 25;
                    state ^= state >> 27;
                    state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
                    state
                };
                let pool = SemanticResourcePool::default();
                let mut fallback = StagingLedger::with_resources(pool.reserver());
                fallback.prepare_capacity().unwrap();
                let instance =
                    crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(
                        (100 + seed) as u32,
                    );
                let mut keyuse = KeyUseReducer::new();
                let opens = 1 + (next() % 20);
                let mut ids = Vec::new();
                for ordinal in 0..opens {
                    let id = OperationId::from_ordinal_for_test(1 + ordinal);
                    ids.push(id);
                    let effect = OperationEffect::Started {
                        id,
                        category: "sign",
                        mechanism: Some(0x000d),
                        key_receipt: None,
                        origin: origin("C_SignInit", 1, 100 + ordinal),
                        internal: false,
                    };
                    keyuse.observe_effect(instance, &effect, None, Some(&mut fallback));
                }
                let mut queue = VecDeque::new();
                for id in &ids {
                    if next().is_multiple_of(4) {
                        continue;
                    }
                    let outcome = match next() % 4 {
                        0 => OperationOutcome::Completed,
                        1 => OperationOutcome::Failed,
                        2 => OperationOutcome::Cancelled,
                        _ => OperationOutcome::Unknown,
                    };
                    if path == 0 {
                        let effect = OperationEffect::Ended {
                            id: *id,
                            category: "sign",
                            outcome,
                            origin: origin("C_Sign", 1, 500),
                            length: None,
                            corroboration: None,
                        };
                        keyuse.observe_effect(instance, &effect, None, Some(&mut fallback));
                    } else {
                        keyuse.observe_ended_queued_for_disposal(
                            instance, id, &outcome, &None, &None, &mut queue,
                        );
                    }
                }
                if path == 1 {
                    while let Some(ticket) = queue.pop_front() {
                        let mut cursor = fallback.release_assoc_cursor(ticket);
                        loop {
                            let mut gate = LeafBudget::new(64);
                            let (done, result) = fallback.release_step(&mut cursor, &mut gate);
                            if done {
                                drop(result);
                                break;
                            }
                        }
                    }
                }
                snapshots.push((
                    unknown_sums(&keyuse),
                    fallback.census(),
                    fallback.charged_bytes(),
                    keyuse.evidence(),
                    keyuse.open().len(),
                    keyuse.refused_opens().len(),
                    pool.snapshot().charged_bytes,
                ));
            }
            assert_eq!(
                snapshots[1], snapshots[0],
                "seed {seed}: queued + drain matches sync"
            );
        }
    }

    /// A replacement's queued release drains before its mint starts:
    /// with room for exactly one association, an Ended close followed
    /// by a Started must free the old ticket before the new mint
    /// reserves, so the mint succeeds exactly like the synchronous
    /// release-then-mint order instead of refusing on pool pressure.
    #[test]
    fn effect_drain_releases_before_started_mint() {
        use crate::semantics_edge::OperationId;
        let tag = "drain-fifo";
        let pool = SemanticResourcePool::default();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let one_assoc =
            assoc_bytes as usize + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
        pool.reference_set_limit(pool.snapshot().charged_bytes + one_assoc);
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(37);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let old = OperationId::from_ordinal_for_test(1);
        let started_old = OperationEffect::Started {
            id: old,
            category: "sign",
            mechanism: Some(0x000d),
            key_receipt: None,
            origin: origin("C_SignInit", 5001, 100),
            internal: false,
        };
        cursor
            .preserved
            .as_mut()
            .expect("joint keeps reducers")
            .observe_effect(instance, &started_old, None, Some(&mut fallback));
        assert_eq!(fallback.census(), 1, "{tag}: the old assoc is live");
        assert!(
            fallback.mint_keyassoc(16).is_err(),
            "{tag}: premise: no room for a second assoc while the old lives"
        );
        let new = OperationId::from_ordinal_for_test(2);
        cursor.pending_effects.push_back(OperationEffect::Ended {
            id: old,
            category: "sign",
            outcome: OperationOutcome::Cancelled,
            origin: origin("C_SignInit", 5001, 200),
            length: None,
            corroboration: None,
        });
        cursor.pending_effects.push_back(OperationEffect::Started {
            id: new,
            category: "sign",
            mechanism: Some(0x000d),
            key_receipt: None,
            origin: origin("C_SignInit", 5001, 200),
            internal: false,
        });
        let mut polls = 0usize;
        loop {
            let mut gate = LeafBudget::new(64);
            if cursor.poll_effect_drain(Some(&mut fallback), &mut gate) {
                break;
            }
            polls += 1;
            assert!(polls < 64, "{tag}: the drain must complete");
        }
        let preserved = cursor.preserved.as_ref().expect("joint keeps reducers");
        assert_eq!(
            preserved.evidence().rows_refused,
            0,
            "{tag}: the replacement mint succeeds after the release"
        );
        assert!(
            preserved.open().contains_key(&(instance, new)),
            "{tag}: the new operation is open"
        );
        assert!(
            !preserved.open().contains_key(&(instance, old)),
            "{tag}: the replaced operation closed"
        );
        assert_eq!(
            fallback.census(),
            1,
            "{tag}: the old ticket freed exactly once; the new one lives"
        );
        assert!(
            cursor.assoc_queue.is_empty() && cursor.assoc_release.is_none(),
            "{tag}: no release strands behind the mint"
        );
    }

    fn pending_call(session: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: "C_SignUpdate".into(),
            rv: pkcs11_types::CkRv::PENDING.0,
            session,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    /// Drive one feed disposal to completion with `budget`-unit
    /// polls, asserting `reads <= spent <= budget` every poll over ALL
    /// unified counters (reservation leaves + slot visits on both
    /// ledgers, staged-queue peeks/pops, throwaway edge reads, final
    /// absorb rows). Returns (polls, total spent, total reads).
    fn drive_disposal_checked(
        cursor: &mut FeedDisposalCursor,
        feed: &mut JointStaging,
        ledger: &mut StagingLedger,
        fallback: &mut StagingLedger,
        keyuse: &mut KeyUseReducer,
        budget: usize,
        tag: &str,
    ) -> (usize, usize, usize) {
        let mut polls = 0usize;
        let (mut total_spent, mut total_reads) = (0usize, 0usize);
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            feed.reset_test_feed_reads_for_test();
            cursor.reset_throwaway_edge_reads_for_test();
            keyuse.reset_test_absorb_reads_for_test();
            let mut gate = LeafBudget::new(budget);
            let done = cursor.poll(feed, ledger, Some(&mut *fallback), keyuse, &mut gate);
            let spent = gate.spent();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test()
                + feed.test_feed_reads_for_test()
                + cursor.throwaway_edge_reads_for_test()
                + keyuse.test_absorb_reads_for_test();
            assert!(
                spent <= budget,
                "{tag} poll {polls} spent {spent} above {budget}"
            );
            assert!(
                reads <= spent,
                "{tag} poll {polls} reads {reads} above debited {spent}"
            );
            total_spent += spent;
            total_reads += reads;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        (polls, total_spent, total_reads)
    }

    /// Drive one feed disposal to completion with 64-unit polls,
    /// asserting the reservation-level `reads <= spent <= 64` every
    /// poll (budgeted leaves + slot visits + sync-walk reads on both
    /// ledgers). Returns (polls, total sync-walk reads): the budgeted
    /// disposal must never walk synchronously, so the total is zero
    /// after the fix.
    fn drive_disposal_reservation_checked(
        cursor: &mut FeedDisposalCursor,
        feed: &mut JointStaging,
        ledger: &mut StagingLedger,
        fallback: &mut StagingLedger,
        keyuse: &mut KeyUseReducer,
        tag: &str,
    ) -> (usize, usize) {
        let mut polls = 0usize;
        let mut total_sync = 0usize;
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            ledger.reset_test_preflight_reads_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            fallback.reset_test_preflight_reads_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(feed, ledger, Some(&mut *fallback), keyuse, &mut gate);
            let spent = gate.spent();
            let sync =
                ledger.test_preflight_reads_for_test() + fallback.test_preflight_reads_for_test();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test()
                + sync;
            assert!(spent <= 64, "{tag} poll {polls} spent {spent} above 64");
            assert!(
                reads <= spent,
                "{tag} poll {polls} reservation reads {reads} above debited {spent}"
            );
            total_sync += sync;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        (polls, total_sync)
    }

    /// Context-specific `C_Login` must not retire the slot's
    /// operations: sync and feed disposal agree exactly (terminal
    /// reason/count/order) for context-specific OK (exempt), ordinary
    /// OK (retires), ordinary PIN_LOCKED (retires) and
    /// context-specific PIN_LOCKED (retires: the exemption needs OK).
    #[test]
    fn feed_disposal_login_scope_matches_synchronous_observe() {
        use pkcs11_types::CkRv;
        for (user_type, rv, retired) in [
            (2u32, CkRv::OK.0, false),
            (1u32, CkRv::OK.0, true),
            (1u32, CkRv::PIN_LOCKED.0, true),
            (2u32, CkRv::PIN_LOCKED.0, true),
        ] {
            let tag = format!("user_type={user_type} rv={rv:#x}");
            let heads = [
                call("C_OpenSession", 7, CkRv::OK.0, 100),
                init_call("C_SignInit", 7, 0x000d, 110),
                SemanticCall {
                    function: "C_Login".into(),
                    session: 7,
                    user_type,
                    rv,
                    ts_ns: 120,
                    ..SemanticCall::default()
                },
                call("C_SignFinal", 7, CkRv::OK.0, 130),
            ];
            let instance =
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(21);
            let mut sync_edge = EdgeSemantics::default();
            let mut sync_keyuse = KeyUseReducer::new();
            let sync_pool = SemanticResourcePool::default();
            let mut sync_fallback = StagingLedger::with_resources(sync_pool.reserver());
            sync_fallback.prepare_capacity().unwrap();
            let mut sync_effects = Vec::new();
            for head in &heads {
                let head_origin = EffectOrigin {
                    function: head.function.clone(),
                    session: head.session,
                    ts_ns: head.ts_ns,
                };
                let mut effects = Vec::new();
                sync_edge.observe_with_effects(head, &head_origin, &mut effects);
                for effect in &effects {
                    sync_keyuse.observe_effect(instance, effect, None, Some(&mut sync_fallback));
                }
                sync_effects.extend(effects);
            }
            let mut started = 0;
            let mut ended = Vec::new();
            for effect in &sync_effects {
                match effect {
                    OperationEffect::Started { .. } => started += 1,
                    OperationEffect::Ended { outcome, .. } => ended.push(*outcome),
                    _ => panic!("{tag}: unexpected sync effect"),
                }
            }
            if retired {
                assert_eq!(
                    (started, ended.as_slice()),
                    (1, [OperationOutcome::Cancelled].as_slice()),
                    "{tag}: sync retires the active sign"
                );
            } else {
                assert_eq!(
                    (started, ended.as_slice()),
                    (1, [OperationOutcome::Completed].as_slice()),
                    "{tag}: sync completes the active sign"
                );
            }
            let pool = SemanticResourcePool::default();
            let mut ledger = StagingLedger::with_resources(pool.reserver());
            ledger.prepare_capacity().unwrap();
            let mut fallback = StagingLedger::with_resources(pool.reserver());
            fallback.prepare_capacity().unwrap();
            let mut feed = joint_feed();
            for (index, head) in heads.iter().enumerate() {
                let head_origin = EffectOrigin {
                    function: head.function.clone(),
                    session: head.session,
                    ts_ns: head.ts_ns,
                };
                feed.stage(head.clone(), head_origin, (index + 1) as u64, &mut ledger)
                    .unwrap();
            }
            let mut cursor = FeedDisposalCursor::new(instance, true);
            let mut keyuse = KeyUseReducer::new();
            let mut polls = 0;
            loop {
                let mut gate = LeafBudget::new(64);
                let done = cursor.poll(
                    &mut feed,
                    &mut ledger,
                    Some(&mut fallback),
                    &mut keyuse,
                    &mut gate,
                );
                polls += 1;
                if done {
                    break;
                }
                assert!(polls < 64, "{tag}: the disposal must complete");
            }
            assert_eq!(feed.staged_len(), 0, "{tag}");
            assert_eq!(feed.history_disposed(), 4, "{tag}");
            assert_eq!(
                unknown_sums(&keyuse),
                unknown_sums(&sync_keyuse),
                "{tag}: terminal counts match sync"
            );
            assert_eq!(
                keyuse.evidence(),
                sync_keyuse.evidence(),
                "{tag}: evidence matches sync"
            );
            assert_eq!(
                (fallback.census(), fallback.charged_bytes()),
                (sync_fallback.census(), sync_fallback.charged_bytes()),
                "{tag}: fallback custody matches sync"
            );
            assert_eq!(keyuse.open().len(), 0, "{tag}: every open closed");
            assert_eq!(keyuse.refused_opens().len(), 0, "{tag}: nothing refused");
        }
    }

    /// 256 staged PENDING calls admit with no eviction: every poll
    /// keeps its edge reads within its debit, the final completes
    /// the bound machine, and the independently counted edge visits
    /// are exactly route + capture per admission (no scan) plus the
    /// finalize invalidation popping all 256 pendings.
    #[test]
    fn feed_disposal_256_staged_pending_admits_without_eviction() {
        let tag = "pending-256";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(23);
        feed.stage(
            init_call("C_SignInit", 1, 0x000d, 100),
            origin("C_SignInit", 1, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        for session in 1..=256u64 {
            feed.stage(
                pending_call(session, 100 + session),
                origin("C_SignUpdate", session, 100 + session),
                1 + session,
                &mut ledger,
            )
            .unwrap();
        }
        feed.stage(
            call("C_SignFinal", 1, 0, 500),
            origin("C_SignFinal", 1, 500),
            258,
            &mut ledger,
        )
        .unwrap();
        assert_eq!(feed.staged_len(), 258);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut edge_reads = 0usize;
        let mut polls = 0usize;
        loop {
            cursor.reset_throwaway_edge_reads_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            let spent = gate.spent();
            let throwaway = cursor.throwaway_edge_reads_for_test();
            assert!(spent <= 64, "{tag} poll {polls} spent {spent} above 64");
            assert!(
                throwaway <= spent,
                "{tag} poll {polls} edge reads {throwaway} above debited {spent}"
            );
            edge_reads += throwaway;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        // One SIGN bit per PENDING: route lookup + origin capture +
        // insert, no scan at exactly the bound (256 <=
        // MAX_EDGE_PENDING), then the finalize invalidation pops all
        // 256 pendings.
        assert_eq!(
            crate::semantics_edge::MAX_EDGE_PENDING,
            256,
            "the twin poses exactly the bound"
        );
        assert_eq!(
            edge_reads,
            256 * 3 + 256,
            "{tag}: 256 admissions x (route + capture + insert) + 256 finalize pops"
        );
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 258, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [1, 0, 0, 0],
            "{tag}: the final completes the bound machine"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: every H9 released");
        assert_eq!(fallback.census(), 0, "{tag}: the assoc released");
    }

    /// The 257th staged PENDING evicts exactly the oldest record: the
    /// scan visits every record once (257 visits) with the poll's edge
    /// reads inside its debit, the evicted origin's live machine ends
    /// Unknown, the later final finds no machine, and the finalize
    /// invalidation pops the 256 survivors.
    #[test]
    fn feed_disposal_257th_staged_pending_evicts_oldest_resumably() {
        let tag = "pending-257";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(25);
        feed.stage(
            init_call("C_SignInit", 1, 0x000d, 100),
            origin("C_SignInit", 1, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        for session in 1..=257u64 {
            feed.stage(
                pending_call(session, 100 + session),
                origin("C_SignUpdate", session, 100 + session),
                1 + session,
                &mut ledger,
            )
            .unwrap();
        }
        feed.stage(
            call("C_SignFinal", 1, 0, 600),
            origin("C_SignFinal", 1, 600),
            259,
            &mut ledger,
        )
        .unwrap();
        assert_eq!(feed.staged_len(), 259);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut edge_reads = 0usize;
        let mut polls = 0usize;
        loop {
            cursor.reset_throwaway_edge_reads_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            let spent = gate.spent();
            let throwaway = cursor.throwaway_edge_reads_for_test();
            assert!(spent <= 64, "{tag} poll {polls} spent {spent} above 64");
            assert!(
                throwaway <= spent,
                "{tag} poll {polls} edge reads {throwaway} above debited {spent}"
            );
            edge_reads += throwaway;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        // 257 admissions x (route + capture + insert) + one
        // 257-record oldest scan + the victim removal + the evicted
        // origin's liveness check + its visit + terminal + the
        // finalize invalidation popping the 256 survivors: exactly
        // one eviction.
        assert_eq!(
            edge_reads,
            257 * 3 + 257 + 1 + 1 + 2 + 256,
            "{tag}: one 257-visit scan, one victim removal, one Unknown end, 256 finalize pops"
        );
        assert!(polls > 6, "{tag}: the scan spans several credits");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 259, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the evicted machine ends Unknown; the final finds nothing"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: every H9 released");
        assert_eq!(fallback.census(), 0, "{tag}: the assoc released");
    }

    /// Sequential fallback churn leaves 32 live tickets in bucket 105,
    /// so the head's mint (ticket 15,509) walks 65 leaves (head + 32
    /// candidates + 32 nexts): the drain debits every one through the
    /// shared budget across polls instead of exceeding a whole credit.
    #[test]
    fn feed_disposal_fallback_mint_with_long_bucket_is_resumable() {
        let tag = "mint-churn";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        assert_eq!(
            StagingLedger::assoc_bucket_for_test(15_509),
            105,
            "the churn target bucket is pinned"
        );
        let bytes = std::mem::size_of::<crate::semantics_key_use::OpenKeyUse>() as u64;
        let mut retained = 0usize;
        for ticket in 1..15_509u64 {
            let minted = fallback.mint_keyassoc(bytes).unwrap();
            assert_eq!(minted, ticket, "sequential tickets");
            if StagingLedger::assoc_bucket_for_test(ticket) == 105 {
                retained += 1;
            } else {
                fallback.release_keyassoc(ticket);
            }
        }
        assert_eq!(retained, 32, "32 live tickets collide in bucket 105");
        assert_eq!(fallback.census(), 32);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(27);
        feed.stage(
            init_call("C_SignInit", 4001, 0x000d, 100),
            origin("C_SignInit", 4001, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (polls, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert!(polls > 1, "{tag}: the 65-leaf walk spans credits");
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 1, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
        assert_eq!(
            fallback.census(),
            32,
            "{tag}: survivors stay; the head assoc released exactly once"
        );
        assert_eq!(
            fallback.charged_bytes(),
            32 * bytes,
            "{tag}: exact survivor custody"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// First use of a cold fallback prepares its table before the
    /// credited polls (the caller prepares, as disposal start does in
    /// production): the head mints, preserves and releases normally
    /// with every poll inside its debit and no refusal.
    #[test]
    fn feed_disposal_cold_fallback_prepares_before_credited_polls() {
        let tag = "mint-first-use";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        assert!(
            !fallback.is_prepared_for_test(),
            "{tag}: premise: the fallback starts cold"
        );
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(29);
        feed.stage(
            init_call("C_SignInit", 4002, 0x000d, 100),
            origin("C_SignInit", 4002, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (_, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 1, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            0,
            "{tag}: the prepared mint succeeds"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
        assert_eq!(fallback.census(), 0, "{tag}: the assoc released");
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// An unprepared fallback refuses honestly without a table: the
    /// refused row closes Unknown at finalize with explicit
    /// evidence, inside every poll's debit, and no ticket or vacancy
    /// is consumed.
    #[test]
    fn feed_disposal_unprepared_fallback_refuses_honestly() {
        let tag = "mint-unprepared";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        assert!(
            !fallback.is_prepared_for_test(),
            "{tag}: premise: the fallback stays cold"
        );
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(41);
        feed.stage(
            init_call("C_SignInit", 4007, 0x000d, 100),
            origin("C_SignInit", 4007, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (_, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            1,
            "{tag}: exactly one refused row"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the refused open closes Unknown"
        );
        assert_eq!(fallback.census(), 0, "{tag}: no assoc minted");
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// The final preserved-summary absorb debits its fold across
    /// polls: one leaf per fixed-summary row plus one for the
    /// evidence fold (139 absorbs), every poll inside its debit.
    #[test]
    fn feed_disposal_final_absorb_debits_across_polls() {
        let tag = "final-absorb";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(43);
        feed.stage(
            init_call("C_SignInit", 4008, 0x000d, 100),
            origin("C_SignInit", 4008, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0usize;
        let mut total_absorb = 0usize;
        loop {
            keyuse.reset_test_absorb_reads_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(gate.spent() <= 64, "{tag} poll {polls} spent above 64");
            total_absorb += keyuse.test_absorb_reads_for_test();
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        assert!(polls > 3, "{tag}: the absorb spans several credits");
        assert_eq!(
            total_absorb,
            UNKNOWN_BUCKETS + 1,
            "{tag}: one leaf per summary row plus the evidence fold"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
    }

    /// A pool-full fallback mint refuses the open without consuming
    /// a ticket: the refused row closes Unknown at finalize with
    /// explicit evidence, inside every poll's debit. The fallback
    /// ledger holds a dedicated exact-fit pool (a shared pool would
    /// regain room from the head's own H9 refund before the mint).
    #[test]
    fn feed_disposal_pool_refusal_refuses_open_without_ticket() {
        let tag = "mint-pool-refusal";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mint_pool = SemanticResourcePool::default();
        let mut fallback = StagingLedger::with_resources(mint_pool.reserver());
        fallback.prepare_capacity().unwrap();
        mint_pool.reference_set_limit(mint_pool.snapshot().charged_bytes);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(31);
        feed.stage(
            init_call("C_SignInit", 4003, 0x000d, 100),
            origin("C_SignInit", 4003, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (_, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the refused open closes Unknown"
        );
        assert_eq!(
            keyuse.evidence().rows_refused,
            1,
            "{tag}: exactly one refused row"
        );
        assert_eq!(fallback.census(), 0, "{tag}: no assoc minted");
        mint_pool.reference_set_limit(usize::MAX);
        let ticket = fallback.mint_keyassoc(16).unwrap();
        assert_eq!(ticket, 1, "{tag}: the refusal consumed no ticket");
        fallback.release_keyassoc(ticket);
    }

    /// Shared-pool custody across a refused mint: the popped head's H9
    /// lease stays retained while its association mint walks a long
    /// bucket across credits, so an exact-fit shared pool refuses the
    /// mint (no room until the H9 refunds after the drain). The freed
    /// H9 room alone fits the association, so only retention refuses.
    #[test]
    fn feed_disposal_shared_pool_h9_lease_held_through_refused_mint() {
        let tag = "h9-shared-refusal";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        assert_eq!(
            StagingLedger::assoc_bucket_for_test(15_509),
            105,
            "the churn target bucket is pinned"
        );
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let mut retained = 0usize;
        for ticket in 1..15_509u64 {
            let minted = fallback.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(minted, ticket, "sequential tickets");
            if StagingLedger::assoc_bucket_for_test(ticket) == 105 {
                retained += 1;
            } else {
                fallback.release_keyassoc(ticket);
            }
        }
        assert_eq!(retained, 32, "32 live tickets collide in bucket 105");
        assert_eq!(fallback.census(), 32);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(33);
        feed.stage(
            init_call("C_SignInit", 4005, 0x000d, 100),
            origin("C_SignInit", 4005, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let head_bytes = feed
            .staged_head_charged_bytes_for_test()
            .expect("one head staged");
        assert!(
            head_bytes >= assoc_bytes,
            "{tag}: premise: the freed H9 room ({head_bytes}) fits the assoc ({assoc_bytes})"
        );
        pool.reference_set_limit(pool.snapshot().charged_bytes);
        assert!(
            fallback.mint_keyassoc(16).is_err(),
            "{tag}: exact-fit: no room while the H9 is held"
        );
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let pool_held = pool.snapshot().charged_bytes;
        let mut polls = 0usize;
        let mut saw_inflight = false;
        loop {
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(gate.spent() <= 64, "{tag} poll {polls} spent above 64");
            if feed.staged_len() == 0 && cursor.has_inflight_drain_for_test() {
                saw_inflight = true;
                assert!(
                    cursor.pending_lease_bytes_for_test().is_some(),
                    "{tag} poll {polls}: the H9 lease stays retained across the mint yield"
                );
                assert_eq!(
                    pool.snapshot().charged_bytes,
                    pool_held,
                    "{tag} poll {polls}: no pool refund while the mint is in flight"
                );
            }
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        assert!(saw_inflight, "{tag}: the 65-leaf walk must yield mid-mint");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            1,
            "{tag}: exactly one refused row"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the refused open closes Unknown"
        );
        assert_eq!(
            fallback.census(),
            32,
            "{tag}: survivors stay; no assoc minted"
        );
        assert!(
            pool.snapshot().charged_bytes < pool_held,
            "{tag}: the H9 refunds after the drain"
        );
        let ticket = fallback.mint_keyassoc(assoc_bytes).unwrap();
        assert_eq!(ticket, 15_509, "{tag}: the refusal consumed no ticket");
        fallback.release_keyassoc(ticket);
    }

    /// Shared-pool custody across a committed mint: the popped head's
    /// H9 lease stays retained while its association mint walks a long
    /// bucket across credits, and refunds only after the mint commits.
    /// The pool never drops below its held charge while the drain is
    /// in flight.
    #[test]
    fn feed_disposal_shared_pool_h9_lease_held_through_committed_mint() {
        let tag = "h9-shared-commit";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        assert_eq!(
            StagingLedger::assoc_bucket_for_test(15_509),
            105,
            "the churn target bucket is pinned"
        );
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let mut retained = 0usize;
        for ticket in 1..15_509u64 {
            let minted = fallback.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(minted, ticket, "sequential tickets");
            if StagingLedger::assoc_bucket_for_test(ticket) == 105 {
                retained += 1;
            } else {
                fallback.release_keyassoc(ticket);
            }
        }
        assert_eq!(retained, 32, "32 live tickets collide in bucket 105");
        assert_eq!(fallback.census(), 32);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(35);
        feed.stage(
            init_call("C_SignInit", 4006, 0x000d, 100),
            origin("C_SignInit", 4006, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let pool_held = pool.snapshot().charged_bytes;
        let mut polls = 0usize;
        let mut saw_inflight = false;
        loop {
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(gate.spent() <= 64, "{tag} poll {polls} spent above 64");
            if feed.staged_len() == 0 && cursor.has_inflight_drain_for_test() {
                saw_inflight = true;
                assert!(
                    cursor.pending_lease_bytes_for_test().is_some(),
                    "{tag} poll {polls}: the H9 lease stays retained across the mint yield"
                );
                assert!(
                    pool.snapshot().charged_bytes >= pool_held,
                    "{tag} poll {polls}: no early refund while the drain is in flight"
                );
            }
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        assert!(saw_inflight, "{tag}: the 65-leaf walk must yield mid-mint");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            0,
            "{tag}: no refusal with room"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
        assert_eq!(
            fallback.census(),
            32,
            "{tag}: survivors stay; the head assoc released exactly once"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// A staged replacement resolves identically on every credit
    /// schedule: with room for exactly one association, the second
    /// Init's Ended close frees the old ticket before its Started
    /// mints, so every uniform schedule from 56 to 64 units matches
    /// the synchronous release-then-mint oracle exactly (refusals,
    /// terminals, custody, ticket sequence).
    #[test]
    fn feed_disposal_replacement_matches_sync_on_every_schedule() {
        let tag = "replacement-schedule";
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let one_assoc =
            assoc_bytes as usize + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
        // Premise on a scratch pair: the sizing holds exactly one
        // assoc (a second mint refuses while the first lives).
        {
            let scratch_pool = SemanticResourcePool::default();
            let mut scratch = StagingLedger::with_resources(scratch_pool.reserver());
            scratch.prepare_capacity().unwrap();
            scratch_pool.reference_set_limit(scratch_pool.snapshot().charged_bytes + one_assoc);
            let first = scratch.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(first, 1, "{tag}: premise: first mint fits");
            assert!(
                scratch.mint_keyassoc(assoc_bytes).is_err(),
                "{tag}: premise: second mint refuses while the first lives"
            );
            scratch.release_keyassoc(first);
        }
        let heads = [
            init_call("C_SignInit", 5001, 0x000d, 100),
            init_call("C_SignInit", 5001, 0x000d, 200),
            call("C_SignFinal", 5001, pkcs11_types::CkRv::OK.0, 300),
        ];
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(39);
        // Synchronous oracle: release-then-mint per effect, same
        // exactly-one pool sizing.
        let sync_pool = SemanticResourcePool::default();
        let mut sync_fallback = StagingLedger::with_resources(sync_pool.reserver());
        sync_fallback.prepare_capacity().unwrap();
        sync_pool.reference_set_limit(sync_pool.snapshot().charged_bytes + one_assoc);
        let mut sync_edge = EdgeSemantics::default();
        let mut sync_keyuse = KeyUseReducer::new();
        for head in &heads {
            let head_origin = EffectOrigin {
                function: head.function.clone(),
                session: head.session,
                ts_ns: head.ts_ns,
            };
            let mut effects = Vec::new();
            sync_edge.observe_with_effects(head, &head_origin, &mut effects);
            for effect in &effects {
                sync_keyuse.observe_effect(instance, effect, None, Some(&mut sync_fallback));
            }
        }
        let sync_snapshot = (
            unknown_sums(&sync_keyuse),
            sync_keyuse.evidence().rows_refused,
            sync_keyuse.evidence().refused_terminals,
            sync_keyuse.evidence().partial,
            sync_keyuse.open().len(),
            sync_fallback.census(),
            sync_fallback.charged_bytes(),
        );
        assert_eq!(
            sync_snapshot,
            ([1, 0, 1, 0], 0, 0, false, 0, 0, 0),
            "{tag}: sync closes the replaced Cancelled and the final Completed"
        );
        let sync_ticket = sync_fallback.mint_keyassoc(assoc_bytes).unwrap();
        assert_eq!(sync_ticket, 3, "{tag}: sync consumed two tickets");
        for budget in 56..=64usize {
            let stag = format!("{tag}-b{budget}");
            let pool = SemanticResourcePool::default();
            let mut ledger = StagingLedger::with_resources(pool.reserver());
            ledger.prepare_capacity().unwrap();
            let mint_pool = SemanticResourcePool::default();
            let mut fallback = StagingLedger::with_resources(mint_pool.reserver());
            fallback.prepare_capacity().unwrap();
            mint_pool.reference_set_limit(mint_pool.snapshot().charged_bytes + one_assoc);
            let mut feed = joint_feed();
            for (index, head) in heads.iter().enumerate() {
                let head_origin = EffectOrigin {
                    function: head.function.clone(),
                    session: head.session,
                    ts_ns: head.ts_ns,
                };
                feed.stage(head.clone(), head_origin, (index + 1) as u64, &mut ledger)
                    .unwrap();
            }
            let mut cursor = FeedDisposalCursor::new(instance, true);
            let mut keyuse = KeyUseReducer::new();
            drive_disposal_checked(
                &mut cursor,
                &mut feed,
                &mut ledger,
                &mut fallback,
                &mut keyuse,
                budget,
                &stag,
            );
            let snapshot = (
                unknown_sums(&keyuse),
                keyuse.evidence().rows_refused,
                keyuse.evidence().refused_terminals,
                keyuse.evidence().partial,
                keyuse.open().len(),
                fallback.census(),
                fallback.charged_bytes(),
            );
            assert_eq!(
                snapshot, sync_snapshot,
                "{stag}: schedule {budget} matches the sync oracle"
            );
            let ticket = fallback.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(
                ticket, sync_ticket,
                "{stag}: schedule {budget} consumed the sync ticket sequence"
            );
            assert_eq!(ledger.staged(), 0, "{stag}: every H9 released");
        }
    }

    /// Budgeted Started drain matches the synchronous Started arm
    /// exactly (same rows, unknowns, evidence, refusals, custody):
    /// random starts incl. duplicates, pool-full mints and churned
    /// buckets, sync vs capture + 3-unit budgeted drain, over 50
    /// seeds. Guards the duplicated Started arm against drift. The
    /// disposal only ever drains receipt-less starts (its throwaway
    /// observes without receipts); the drain mirrors the full arm.
    /// Three units is the smallest drainable granule: the walk
    /// advances one leaf per unit, but the atomic commit needs its
    /// pop plus both index-link head reads together (a short grant
    /// restores the slot and retries idempotently).
    #[test]
    fn started_drain_matches_synchronous_observe() {
        use crate::semantics_edge::OperationId;
        use crate::semantics_objects::journal::MintStepOutcome;
        for seed in 0..50u64 {
            let mut snapshots = Vec::new();
            for path in 0..2 {
                let mut state = seed.wrapping_add(0x51ed_1eed_51ed_1eed);
                let mut next = || {
                    state ^= state >> 12;
                    state ^= state << 25;
                    state ^= state >> 27;
                    state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
                    state
                };
                let pool = SemanticResourcePool::default();
                let mut fallback = StagingLedger::with_resources(pool.reserver());
                fallback.prepare_capacity().unwrap();
                let bytes = size_of::<OpenKeyUse>() as u64;
                for _ in 0..(next() % 24) {
                    let ticket = fallback.mint_keyassoc(bytes).unwrap();
                    if next().is_multiple_of(3) {
                        fallback.release_keyassoc(ticket);
                    }
                }
                match next() % 3 {
                    0 => pool.reference_set_limit(pool.snapshot().charged_bytes),
                    1 => {
                        let room = 2
                            * (bytes as usize
                                + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING);
                        pool.reference_set_limit(pool.snapshot().charged_bytes + room);
                    }
                    _ => {}
                }
                let instance =
                    crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(
                        (200 + seed) as u32,
                    );
                let mut keyuse = KeyUseReducer::new();
                let starts = 1 + (next() % 12);
                for ordinal in 0..starts {
                    let id = OperationId::from_ordinal_for_test(1 + (next() % 8));
                    let category = match next() % 4 {
                        0 => "sign",
                        1 => "generate_key",
                        2 => "digest",
                        _ => "encrypt",
                    };
                    let effect = OperationEffect::Started {
                        id,
                        category,
                        mechanism: (next().is_multiple_of(2)).then_some(0x000d),
                        key_receipt: None,
                        origin: origin("C_SignInit", 1, 100 + ordinal),
                        internal: false,
                    };
                    if path == 0 {
                        keyuse.observe_effect(instance, &effect, None, Some(&mut fallback));
                    } else {
                        let OperationEffect::Started {
                            id,
                            category,
                            mechanism,
                            key_receipt,
                            origin,
                            internal,
                        } = effect
                        else {
                            unreachable!("constructed Started");
                        };
                        let started = keyuse.drain_started_pre(
                            instance,
                            id,
                            category,
                            mechanism,
                            key_receipt,
                            origin.ts_ns,
                            internal,
                            Some(&fallback),
                        );
                        let Some(mut started) = started else {
                            continue;
                        };
                        let mut iters = 0;
                        loop {
                            let mut gate = LeafBudget::new(3);
                            match fallback.mint_step(&mut started.mint, &mut gate) {
                                MintStepOutcome::Yield => {
                                    iters += 1;
                                    assert!(iters < 100_000, "seed {seed}: the mint must commit");
                                }
                                MintStepOutcome::Done(Ok(ticket)) => {
                                    keyuse.drain_started_post(started, ticket);
                                    break;
                                }
                                MintStepOutcome::Done(Err(_)) => {
                                    keyuse.refuse(
                                        started.key,
                                        started.instance,
                                        started.category,
                                        started.started_ts_ns,
                                        started.mechanism,
                                        started.internal,
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
                snapshots.push((
                    unknown_sums(&keyuse),
                    fallback.census(),
                    fallback.charged_bytes(),
                    keyuse.evidence(),
                    keyuse.open().len(),
                    keyuse.refused_opens().len(),
                    keyuse.aggregates().len(),
                    pool.snapshot().charged_bytes,
                ));
            }
            assert_eq!(
                snapshots[1], snapshots[0],
                "seed {seed}: budgeted drain matches sync"
            );
        }
    }

    /// One-unit polls never read past their grant: every 1-unit poll
    /// over a cursor-driven feed (retire + admission heads only;
    /// Bounded heads need a 56-unit reserve by design) debits exactly
    /// what it reads, refused leaves resume with state and custody
    /// intact, and the disposal completes with nothing lost.
    #[test]
    fn feed_disposal_one_unit_polls_never_read_past_grant() {
        use pkcs11_types::CkRv;
        let tag = "gate-one-unit";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(33);
        let heads = [
            call("C_OpenSession", 7, CkRv::OK.0, 100),
            pending_call(7, 110),
            SemanticCall {
                function: "C_Login".into(),
                session: 7,
                user_type: 1,
                rv: CkRv::OK.0,
                ts_ns: 120,
                ..SemanticCall::default()
            },
            call("C_CloseSession", 7, CkRv::OK.0, 130),
        ];
        for (index, head) in heads.iter().enumerate() {
            let head_origin = EffectOrigin {
                function: head.function.clone(),
                session: head.session,
                ts_ns: head.ts_ns,
            };
            feed.stage(head.clone(), head_origin, (index + 1) as u64, &mut ledger)
                .unwrap();
        }
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        drive_disposal_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            1,
            tag,
        );
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 4, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 0],
            "{tag}: retires without machines emit no terminals"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: every H9 released");
        assert_eq!(fallback.census(), 0, "{tag}: nothing minted");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantics_objects::journal::{BirthKind, JournalDomainProof};

    fn proof(cookie: u64, incarnation: u32, era: u64) -> JournalDomainProof {
        JournalDomainProof::scripted_for_test(cookie, 0, 0, 0, 0, incarnation, era)
    }

    fn receipt(proof: JournalDomainProof) -> BootstrapReceipt {
        BootstrapReceipt::scripted(proof, BirthKind::AttachObserved, 7, 0)
    }

    fn fallen_back(old: BootstrapReceipt) -> JointStaging {
        let mut feed = JointStaging::select_s1_only();
        feed.selected_receipt = Some(old);
        feed.degraded_window = Some(DegradedWindow::Fallback);
        feed.segment_resumable = false;
        feed
    }

    /// The association refuses early exactly the births the drain
    /// would refuse as segment-unresumable: same-domain births onto
    /// a fallback-closed proof-destroyed segment. Everything else
    /// proceeds to the drain's own decision.
    #[test]
    fn reselect_segment_doomed_names_only_drain_refused_births() {
        let old_proof = proof(71, 3, 9);
        let old = receipt(old_proof);
        // Same proof lineage onto a destroyed segment: doomed.
        let feed = fallen_back(old);
        assert!(feed.reselect_segment_doomed(&old_proof));
        // A superseding incarnation reseeds past the destroyed
        // segment: allowed.
        let feed = fallen_back(old);
        assert!(!feed.reselect_segment_doomed(&proof(71, 4, 9)));
        // A foreign lineage refuses Foreign at the drain, not
        // segment: allowed here.
        let feed = fallen_back(old);
        assert!(!feed.reselect_segment_doomed(&proof(72, 3, 9)));
        // Same incarnation but another era is another domain (also
        // Foreign at the drain): allowed here.
        let feed = fallen_back(old);
        assert!(!feed.reselect_segment_doomed(&proof(71, 3, 10)));
        // A loss-closed segment reseeds: allowed.
        let mut feed = fallen_back(old);
        feed.degraded_window = Some(DegradedWindow::Loss);
        assert!(!feed.reselect_segment_doomed(&old_proof));
        // A resumable fallback segment reseeds: allowed.
        let mut feed = fallen_back(old);
        feed.segment_resumable = true;
        assert!(!feed.reselect_segment_doomed(&old_proof));
        // No selected receipt: nothing to reseed onto (the drain
        // refuses NoSegment instead): allowed here.
        let mut feed = fallen_back(old);
        feed.selected_receipt = None;
        assert!(!feed.reselect_segment_doomed(&old_proof));
        // No degraded window (pristine feed): allowed.
        let mut feed = fallen_back(old);
        feed.degraded_window = None;
        assert!(!feed.reselect_segment_doomed(&old_proof));
        // A cooling feed is not reseedable yet (the drain refuses
        // NoSegment instead): allowed here.
        let mut feed = fallen_back(old);
        feed.reseeded_cooldown = 3;
        assert!(!feed.reselect_segment_doomed(&old_proof));
    }

    /// The association refuses early exactly the births the reseed
    /// arm would refuse as stuck-barred: a superseding fresh proof
    /// onto a stuck-degraded feed. Same-proof retries, unbarred
    /// feeds, foreign lineages and segment-doomed births all proceed
    /// (the arm decides those). The probe omits the arm's cut checks
    /// (NoProgress/BelowFence) by design: the birth cut is not
    /// available pre-consume, and the bar blocks the arm however
    /// stale the cut is — in the double-blocked corner the probe
    /// names the bar where the arm would name the cut, and both
    /// blockers are real.
    #[test]
    fn reseed_stuck_barred_names_only_barred_reseeds() {
        fn barred(old: BootstrapReceipt) -> JointStaging {
            let mut feed = JointStaging::select_s1_only();
            feed.selected_receipt = Some(old);
            feed.degraded_window = Some(DegradedWindow::Loss);
            feed.segment_resumable = false;
            feed.fresh_reseed_barred = true;
            feed
        }
        let old_proof = proof(71, 3, 9);
        let old = receipt(old_proof);
        // Fresh proof onto a stuck-degraded feed: barred.
        let feed = barred(old);
        assert!(feed.reseed_stuck_barred(&proof(71, 4, 9)));
        // Same proof retries past the bar (F6 narrowness): allowed.
        let feed = barred(old);
        assert!(!feed.reseed_stuck_barred(&old_proof));
        // Unbarred feed: allowed.
        let mut feed = barred(old);
        feed.fresh_reseed_barred = false;
        assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
        // A foreign lineage refuses Foreign at the arm, not barred:
        // allowed here.
        let feed = barred(old);
        assert!(!feed.reseed_stuck_barred(&proof(72, 4, 9)));
        // Same incarnation but another era is another domain (also
        // Foreign at the arm): allowed here.
        let feed = barred(old);
        assert!(!feed.reseed_stuck_barred(&proof(71, 3, 10)));
        // A fallback-closed proof-destroyed segment refuses Segment
        // at the arm (same proof), not barred: allowed here.
        let mut feed = barred(old);
        feed.degraded_window = Some(DegradedWindow::Fallback);
        assert!(!feed.reseed_stuck_barred(&old_proof));
        // ...while a superseding incarnation bypasses the segment
        // doom and reaches the bar: barred.
        let mut feed = barred(old);
        feed.degraded_window = Some(DegradedWindow::Fallback);
        assert!(feed.reseed_stuck_barred(&proof(71, 4, 9)));
        // No selected receipt: nothing to reseed onto (the arm
        // refuses NoSegment instead): allowed here.
        let mut feed = barred(old);
        feed.selected_receipt = None;
        assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
        // No degraded window (pristine feed): allowed.
        let mut feed = barred(old);
        feed.degraded_window = None;
        assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
        // A cooling feed is not reseedable yet (the arm refuses
        // NoSegment instead): allowed here.
        let mut feed = barred(old);
        feed.reseeded_cooldown = 3;
        assert!(!feed.reseed_stuck_barred(&proof(71, 4, 9)));
    }

    /// RED twin (stuck bar recovery): the bar lifts on fresh proof of
    /// health alone — a served cooldown plus a healthy session — with
    /// no void, and only then. Each blocker alone keeps it.
    #[test]
    fn stuck_bar_lifts_after_cooldown_and_health_without_a_void() {
        fn barred(old: BootstrapReceipt) -> JointStaging {
            let mut feed = JointStaging::select_s1_only();
            feed.selected_receipt = Some(old);
            feed.degraded_window = Some(DegradedWindow::Loss);
            feed.fresh_reseed_barred = true;
            feed
        }
        let old = receipt(proof(71, 3, 9));
        let fresh = proof(71, 4, 9);
        // Cooling: kept, healthy or not.
        let mut feed = barred(old);
        feed.reseeded_cooldown = 1;
        assert!(!feed.lift_settled_stuck_bar(true));
        assert!(!feed.lift_settled_stuck_bar(false));
        // Served, but the session is still unhealthy: kept.
        feed.tick_reseed_cooldown();
        assert!(!feed.lift_settled_stuck_bar(false));
        assert!(feed.reseed_stuck_barred(&fresh), "still barred");
        // Served and healthy: lifted, once.
        assert!(feed.lift_settled_stuck_bar(true));
        assert!(!feed.lift_settled_stuck_bar(true), "lifts once");
        assert!(!feed.reseed_stuck_barred(&fresh), "the fresh proof reseeds");
        assert!(!feed.fresh_reseed_barred);
        // An unbarred feed reports no lift.
        let mut feed = barred(old);
        feed.fresh_reseed_barred = false;
        assert!(!feed.lift_settled_stuck_bar(true));
    }

    /// Flowing heads never trip the stuck backstop: a head that
    /// seals (pops) with a new head behind it resets the streak,
    /// and drained staging resets it too — only the SAME
    /// unconsumed head across the TTL expires. Kills the
    /// never-reset mutant.
    #[test]
    fn flowing_backlog_heads_never_expire() {
        fn head(position: u64) -> StagedCall {
            StagedCall {
                facts: SemanticCall {
                    function: "C_Sign".into(),
                    ..SemanticCall::default()
                },
                origin: EffectOrigin {
                    function: "C_Sign".into(),
                    session: 7,
                    ts_ns: 0,
                },
                position,
                resource_native: None,
                resource_origin: None,
                original_invocation: None,
            }
        }
        let mut feed = JointStaging::select_s1_only();
        feed.staged.push_back(head(41));
        for _ in 0..BACKLOG_HEAD_STUCK_TTL_PASSES {
            feed.tick_backlog_stuck();
        }
        assert_eq!(
            feed.backlog_head_stuck(),
            BACKLOG_HEAD_STUCK_TTL_PASSES - 1,
            "the first tick arms the streak at zero"
        );
        // The head seals and the next head stages: progress.
        feed.staged.pop_front();
        feed.staged.push_back(head(42));
        for _ in 0..BACKLOG_HEAD_STUCK_TTL_PASSES {
            feed.tick_backlog_stuck();
        }
        assert_eq!(
            feed.backlog_head_stuck(),
            BACKLOG_HEAD_STUCK_TTL_PASSES - 1,
            "a changed head restarts the streak"
        );
        assert!(
            feed.take_expired_backlog_head().is_none(),
            "flowing heads never expire"
        );
        assert_eq!(feed.staged.len(), 1, "nothing disposed");
        // Drained staging resets as well.
        feed.staged.pop_front();
        feed.tick_backlog_stuck();
        assert_eq!(feed.backlog_head_stuck(), 0, "drained staging resets");
    }
}
