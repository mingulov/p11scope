//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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

/// A key history starts at the first call of a program; calls that came
/// before it can no longer be counted under a key.
pub(crate) const JOINT_BIRTH_AFTER_CALLS: &str = "joint_birth_after_calls";

mod counters;
mod disposal_cursor;
mod labels;
mod reducer_attribute;
mod reducer_evidence;
mod reducer_invalidate;
mod reducer_observe;
mod sizes;
mod staging_apply;
mod staging_dispose;
mod staging_feed;
mod staging_select;
mod tees;
mod waiting_calls;
pub(crate) use counters::*;
pub(crate) use disposal_cursor::*;
pub(crate) use labels::*;
pub(crate) use sizes::*;
pub(crate) use tees::*;
pub(crate) use waiting_calls::UnfencedEnd;
use waiting_calls::WaitingCalls;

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
    Complete {
        replayed: usize,
        disposed: usize,
    },
    /// All delivered, and the segment ended: a call the seal does not know may
    /// have changed what the handles name. Its key needs a successor.
    Ended {
        replayed: usize,
        disposed: usize,
    },
    Yielded {
        replayed: usize,
        disposed: usize,
    },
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
    /// A collected call that the journal does not have: it never learns what
    /// the call did to the handles.
    fn lost_beginning(&self) -> bool {
        self.resource_native.is_some() && self.original_invocation.is_none()
    }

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
    staged: WaitingCalls,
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
    /// Calls a decided seal had no proof for, passed without a key and not
    /// told to the registry yet.
    unproved: u64,
    /// The history ended for good and its key is not fenced yet.
    unfenced_end: bool,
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
    /// The last seal of this feed waited for the return of a call. Cleared by
    /// a seal that delivers.
    waits_for_running_call: bool,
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

#[cfg(test)]
mod disposal_tests;

#[cfg(test)]
mod tests;
