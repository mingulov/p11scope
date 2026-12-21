//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

/// Diagnostic-only seal bootstrap refusal arms: which
/// bootstrap check refused a seal. Counts only; no identities, paths
/// or payloads. Disclosed on stderr when verbose text is requested,
/// never a contract and never part of reports. Instrumentation only:
/// it changes no Joint decision, seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SealBootstrapCounts {
    /// Fresh-evidence takes that failed, by refusal variant (see
    /// `take_arm_name` for the slot order).
    pub(crate) take_failed: [u64; SealBootstrapCounts::TAKE_ARMS],
    /// Birth re-verifications that failed, by refusal variant (see
    /// `reverify_arm_name` for the slot order).
    pub(crate) reverify_failed: [u64; SealBootstrapCounts::REVERIFY_ARMS],
    /// Seals refused because the birth cut does not cover retained
    /// staged history for the key.
    pub(crate) covers_failed: u64,
    /// Seals refused on a pinned-cut mismatch (rebirth above a
    /// different cut for the same key-era).
    pub(crate) pin_failed: u64,
    /// Seals refused at any other bootstrap-mismatch arm (missing
    /// key, era mismatch, stream-cut rejection, cut above frontier).
    pub(crate) other_failed: u64,
}

impl SealBootstrapCounts {
    /// Take-failure slots: one per `BirthObservationRefusal`
    /// variant. A new variant extends this count, the name table and
    /// the index match together (the index match is exhaustive, so a
    /// new variant fails to compile until it is placed).
    pub(crate) const TAKE_ARMS: usize = 25;
    /// Re-verify-failure slots: one per `BirthRefusal` variant,
    /// with the same extend-together rule.
    pub(crate) const REVERIFY_ARMS: usize = 8;
    /// Take-failure slot names in index order.
    pub(super) const TAKE_ARM_NAMES: [&'static str; Self::TAKE_ARMS] = [
        "CurrentPartition",
        "StreamCut",
        "AbsenceHistory",
        "MarkerNotReady",
        "LatchTripped",
        "SpentExhausted",
        "CustodyLost",
        "AttachmentMismatch",
        "MarkerPublished",
        "RowUnreadable",
        "BindingMismatch",
        "GenerationMismatch",
        "AppearanceForeign",
        "AppearanceNotAdvanced",
        "AppearanceRejected",
        "NegativeFenceMismatch",
        "RetainedWitnessMismatch",
        "EpochDrift",
        "CaptureDrift",
        "WitnessStale",
        "TakeDeadline",
        "SessionBorrowed",
        "Stopped",
        "AuthorityExhausted",
        "CoverageFailed",
    ];
    /// Re-verify-failure slot names in index order.
    pub(super) const REVERIFY_ARM_NAMES: [&'static str; Self::REVERIFY_ARMS] = [
        "ImageTainted",
        "ImageUnknown",
        "ClosureStale",
        "NoveltyBroken",
        "AbsenceUnproven",
        "EvidenceMismatch",
        "BelowVoidFence",
        "AttachHistoryBroken",
    ];

    /// Slot for one take-failure refusal (exhaustive: a new variant
    /// must take a slot here and a name above).
    pub(crate) fn take_index(refusal: crate::attach::BirthObservationRefusal) -> usize {
        use crate::attach::BirthObservationRefusal::*;
        match refusal {
            CurrentPartition => 0,
            StreamCut => 1,
            AbsenceHistory => 2,
            MarkerNotReady => 3,
            LatchTripped => 4,
            SpentExhausted => 5,
            CustodyLost => 6,
            AttachmentMismatch => 7,
            MarkerPublished => 8,
            RowUnreadable => 9,
            BindingMismatch => 10,
            GenerationMismatch => 11,
            AppearanceForeign => 12,
            AppearanceNotAdvanced => 13,
            AppearanceRejected => 14,
            NegativeFenceMismatch => 15,
            RetainedWitnessMismatch => 16,
            EpochDrift => 17,
            CaptureDrift => 18,
            WitnessStale => 19,
            TakeDeadline => 20,
            SessionBorrowed => 21,
            Stopped => 22,
            AuthorityExhausted => 23,
            CoverageFailed => 24,
        }
    }

    /// Slot for one re-verify refusal (exhaustive, same rule).
    pub(crate) fn reverify_index(refusal: BirthRefusal) -> usize {
        use BirthRefusal::*;
        match refusal {
            ImageTainted => 0,
            ImageUnknown => 1,
            ClosureStale => 2,
            NoveltyBroken => 3,
            AbsenceUnproven => 4,
            EvidenceMismatch => 5,
            BelowVoidFence => 6,
            AttachHistoryBroken => 7,
        }
    }

    /// Name of one take-failure slot (`None` past the table: a
    /// misplaced index prints nothing rather than panicking).
    pub(crate) fn take_arm_name(index: usize) -> Option<&'static str> {
        Self::TAKE_ARM_NAMES.get(index).copied()
    }

    /// Name of one re-verify-failure slot (same fail-soft rule).
    pub(crate) fn reverify_arm_name(index: usize) -> Option<&'static str> {
        Self::REVERIFY_ARM_NAMES.get(index).copied()
    }

    /// Total failed takes across all refusal variants.
    pub(crate) fn take_failed_total(&self) -> u64 {
        self.take_failed
            .iter()
            .fold(0u64, |total, count| total.saturating_add(*count))
    }

    /// Total failed re-verifications across all refusal variants.
    pub(crate) fn reverify_failed_total(&self) -> u64 {
        self.reverify_failed
            .iter()
            .fold(0u64, |total, count| total.saturating_add(*count))
    }
}

/// Diagnostic-only per-stage seal counts: which gate refused,
/// waited, passed or stopped a seal, plus successes and current
/// staging gauges. Every seal attempt that reaches staging
/// adjudication lands in exactly one gate; attempts refused before
/// it are counted elsewhere, never here: collection-audit voids
/// (`Fault*`, `Malformed`, `CounterUnprovable`, `H3Loss`,
/// `H3Exhausted`, `Discarded`, `IngestBreakLoss`, plus audit-level
/// `H3Pending`, `ClosureStale` and `ResourceUnavailable` — whose
/// staging-adjudication twins count stage gates instead) in the
/// void/failure telemetry, and bootstrap mismatches per arm in
/// `SealBootstrapCounts` (a below-fence resumption carries the
/// `BootstrapMismatch` gap but has its own stage gate). Counts only;
/// no identities, paths or payloads. Disclosed on stderr when
/// verbose text is requested, never a contract and never part of
/// reports. Instrumentation only: it changes no Joint decision,
/// seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SealStageCounts {
    pub(crate) domain_tainted: u64,
    pub(crate) image_tainted: u64,
    pub(crate) drain_mismatch: u64,
    pub(crate) domain_ended: u64,
    pub(crate) closure_stale: u64,
    pub(crate) frontier_regression: u64,
    pub(crate) below_fence: u64,
    pub(crate) unbound_staging: u64,
    pub(crate) attribution_pending: u64,
    pub(crate) claim_unmatched: u64,
    pub(crate) fresh_birth_no_history: u64,
    pub(crate) floors_past_frontier: u64,
    pub(crate) abandon_return_pending: u64,
    pub(crate) refused_return_pending: u64,
    pub(crate) h3_pending: u64,
    pub(crate) model_refused: u64,
    pub(crate) success: u64,
    pub(crate) stopped: u64,
    pub(crate) adapter_invalidated: u64,
    pub(crate) resource_unavailable: u64,
    pub(crate) cut_exhausted: u64,
    pub(crate) open_staged: u64,
    pub(crate) refused_staged: u64,
    pub(crate) claims_held: u64,
}

/// One seal-stage gate (diagnostic-only): counted by
/// `JournalAdapter::note_seal_stage`, never authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealStageGate {
    DomainTainted,
    ImageTainted,
    DrainMismatch,
    DomainEnded,
    ClosureStale,
    FrontierRegression,
    BelowFence,
    UnboundStaging,
    AttributionPending,
    ClaimUnmatched,
    FreshBirthNoHistory,
    FloorsPastFrontier,
    AbandonReturnPending,
    RefusedReturnPending,
    H3Pending,
    ModelRefused,
    Success,
    Stopped,
    AdapterInvalidated,
    /// A seal-time convert shortfall (missing H8 reservation), not an
    /// audit-void resource refusal (which stays in void telemetry).
    ResourceUnavailable,
    /// A `u64::MAX` floor increment with no successor. The seal's
    /// floor inputs never exceed the consumed frontier, so this is
    /// unreachable end to end; the gate exists so the line stays
    /// exhaustive.
    CutExhausted,
}

/// One seal bootstrap refusal arm (diagnostic-only): counted by
/// `JournalAdapter::note_bootstrap_arm`, never authority.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SealBootstrapArm {
    /// The fresh-evidence take failed with this refusal.
    Take(crate::attach::BirthObservationRefusal),
    /// Birth re-verification failed with this refusal.
    Reverify(BirthRefusal),
    /// The birth cut does not cover retained staged history.
    Covers,
    /// A pinned-cut mismatch for the key-era.
    Pin,
    /// Any other bootstrap-mismatch arm.
    Other,
}

/// Why a seal attempt answered `BoundNotReady` (internal diagnostics
/// and the frame's future-input decision; never authority).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealWait {
    None,
    UnboundStaging,
    AttributionPending,
    /// A fresh birth whose key has no staged call of its own above the
    /// birth cut inside this frontier: only the caller's future calls
    /// can ground it, so an immutable frame can never seal it.
    FreshBirthNoHistory,
    FloorsPastFrontier,
    AbandonReturnPending,
    RefusedReturnPending,
}

/// Finite seal/audit refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalGap {
    FaultChanged,
    FaultUnreadable,
    FaultSaturated,
    Malformed,
    /// A cumulative reader counter regressed or saturated; the lost
    /// history bound cannot be established from this audit.
    CounterUnprovable,
    /// Resource custody could not retain an original invocation or a
    /// required physical role. This is separate from malformed wire/loss.
    ResourceUnavailable,
    H3Pending,
    H3Loss,
    AdapterInvalidated,
    DomainTainted,
    ImageTainted,
    FrontierRegression,
    BootstrapMismatch,
    /// A required terminal or capacity bound is not yet established within
    /// this frontier: staged inputs are kept for a later seal, nothing is
    /// published, and no proof is voided.
    BoundNotReady,
    ModelRefused,
    DomainEnded,
    ClosureStale,
    Stopped,
    /// The collection's Session drain is not the proof's: history
    /// collected through one Session never seals under another's key.
    /// A wiring refusal, not a loss: nothing is voided.
    DrainMismatch,
    /// The H0 allocator is exhausted: no future history can certify.
    /// The adapter stops permanently.
    H3Exhausted,
    /// The retained reader consumed kernel-discarded reservations
    /// during the collection: lost history voids the seal.
    Discarded,
    /// A required strict cut increment overflowed the cut space:
    /// `u64::MAX` has no successor, so no fence above it can be
    /// derived. The seal refuses explicitly instead of saturating
    /// into a vacuous re-seal; staged inputs are kept.
    CutExhausted,
    /// A staged entry no admission claim can ever name: a claim on its
    /// own entry-time identity reports a return it cannot have made,
    /// two entries share one entry-time identity, or its END's H0
    /// position was disposed (clean H3 coverage) without a claim. The
    /// image is tainted; the seal ends named instead of waiting.
    ClaimUnmatched,
    /// A linked stream broke while ingesting: the void fenced the
    /// consumed history as an explicitly lost interval (no key
    /// refused) and dropped staged custody. Later seals re-prove
    /// above the recorded fence; nothing re-covers fenced history.
    IngestBreakLoss,
    /// Ruling O6-2b: a quantum collected before any journal key existed
    /// was disposed without an admission (a request closed it before
    /// any admission bound a grant). Its interval is fenced as loss and
    /// every call still open in it is counted, named loss, never
    /// attributed; the images keep no permanent taint and re-enter
    /// Joint at the next admission that binds above the fence.
    PregrantNonAdmission,
    /// The same pre-key disposal for a capacity or terminal loss.
    PregrantRawLoss,
}

impl JournalGap {
    /// Frozen snake_case name for disclosures (`joint_seal_<label>_<class>`).
    /// Never the `Debug` spelling: renaming a variant must not change
    /// published output.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::FaultChanged => "fault_changed",
            Self::FaultUnreadable => "fault_unreadable",
            Self::FaultSaturated => "fault_saturated",
            Self::Malformed => "malformed",
            Self::CounterUnprovable => "counter_unprovable",
            Self::ResourceUnavailable => "resource_unavailable",
            Self::H3Pending => "h3_pending",
            Self::H3Loss => "h3_loss",
            Self::AdapterInvalidated => "adapter_invalidated",
            Self::DomainTainted => "domain_tainted",
            Self::ImageTainted => "image_tainted",
            Self::FrontierRegression => "frontier_regression",
            Self::BootstrapMismatch => "bootstrap_mismatch",
            Self::BoundNotReady => "bound_not_ready",
            Self::ModelRefused => "model_refused",
            Self::DomainEnded => "domain_ended",
            Self::ClosureStale => "closure_stale",
            Self::Stopped => "stopped",
            Self::DrainMismatch => "drain_mismatch",
            Self::H3Exhausted => "h3_exhausted",
            Self::Discarded => "discarded",
            Self::CutExhausted => "cut_exhausted",
            Self::ClaimUnmatched => "claim_unmatched",
            Self::IngestBreakLoss => "ingest_break_loss",
            Self::PregrantNonAdmission => "pregrant_nonadmission",
            Self::PregrantRawLoss => "pregrant_raw_loss",
        }
    }
}

/// One deferred adapter rejection, activated when it reaches the head
/// of the queue (activation clears the per-void wipe record, exactly
/// as the synchronous void did when it ran).
pub(super) struct RejectionPlan {
    pub(super) ticket: u64,
    pub(super) mode: RecoveryMode,
    pub(super) upper: u64,
    /// Whether the failure scope (every key in key order) is
    /// accumulated by the cursor.
    pub(super) scope: bool,
    pub(super) retire: Option<super::state::DomainRetirement>,
    /// A seal-time doom's key and frozen live set.
    pub(super) doom: Option<(JournalDomainKey, BTreeSet<JournalDomainKey>)>,
}

/// A finished deferred rejection: the effects its cursor applied, for
/// all-key rejections the failure scope it accumulated, and a gap the
/// cursor decided (an S1-only negative's image fallback).
pub(crate) struct CompletedRejection {
    pub(super) ticket: u64,
    pub(super) effects: ObjectEffects,
    pub(super) scope: Option<Vec<ObjectDomain>>,
    pub(super) gap: Option<JournalGap>,
}

/// One image's preservation liveness basis under construction:
/// live keys collected so far, key-table membership and scan
/// extent frozen at first touch, resume cursor into the frozen
/// extent, and completion. The per-image key list never removes
/// or reorders, so indices below the frozen length stay stable
/// across slices; keys attested after first touch stay out of
/// this basis (fail closed: their absence routes toward taint,
/// never toward a forged doom).
#[derive(Clone)]
pub(in crate::semantics_objects) struct PreservedBasis {
    /// Indexed membership: a decision's claimant check is one lookup
    /// per claimant, never a scan of the completed basis.
    pub(in crate::semantics_objects) live: BTreeSet<JournalDomainKey>,
    pub(in crate::semantics_objects) keyed: bool,
    pub(in crate::semantics_objects) next: usize,
    pub(in crate::semantics_objects) frozen_len: usize,
    pub(in crate::semantics_objects) done: bool,
}

impl PreservedBasis {
    /// A basis whose key-list membership and extent froze at first touch.
    pub(in crate::semantics_objects) fn frozen(keyed: bool, frozen_len: usize) -> Self {
        Self {
            live: BTreeSet::new(),
            keyed,
            next: 0,
            frozen_len,
            done: false,
        }
    }
}

/// Outcome of one bounded production-seal scan (every staged-row
/// predicate a seal decides on, one cursor, one paid unit per visit).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BarrierCheck {
    /// Unbound staging bars seals (birth covers, barrier stands).
    Barrier,
    /// No barrier stands and every row and identity was examined.
    Clear,
    /// Birth does not cover retained staged history for this key.
    BirthMismatch,
    /// Budget exhausted mid-scan: call again to resume.
    Yielded,
}

/// Resumable watchdog barrier-scan cursor (park check): open resumes by
/// key, refused by index. Its inputs stamp drops it whenever any
/// barrier input (open, refused, image bindings) changed, so a visited
/// prefix never stands for rows that changed under it.
#[derive(Clone, Debug)]
pub(crate) struct BarrierScan {
    pub(super) stamp: (u64, u64, u64, u64),
    pub(super) open_after: Option<JournalNativeKey>,
    pub(super) refused_index: usize,
    pub(super) refused_phase: bool,
}

/// The revisions of every adapter input a production seal scan or its
/// decision reads. Each field is a [`Tracked`] or [`OpenTable`]
/// wrapper whose only mutable access bumps its revision, so equal
/// revisions prove no input changed since the scan stamped them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealInputRevision {
    pub(super) open: u64,
    pub(super) refused: u64,
    pub(super) image_keys: u64,
    pub(super) claims: u64,
    pub(super) keys: u64,
    pub(super) tainted_images: u64,
    pub(super) taint_evidence: u64,
    pub(super) taint_overflow: u64,
    pub(super) sightings: u64,
    pub(super) voided_through: u64,
    pub(super) void_wiped: u64,
}

/// What a production seal scan serves: a seal attempt (birth coverage
/// refuses early), or the disposed-frame terminal check (no birth).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealScanMode {
    Seal,
    AwaitsOnly,
}

/// The exact inputs one scan's partial and completed answers depend
/// on: every adapter input's revision plus the seal target. A scan
/// whose stamp differs from the current one is dropped whole (cursor,
/// accumulators, identity facts, prepaid credit) and restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SealScanStamp {
    pub(super) inputs: SealInputRevision,
    pub(super) frontier: u64,
    pub(super) key: JournalDomainKey,
    pub(super) birth_cut: u64,
    pub(super) mode: SealScanMode,
}

/// Resume position of one production seal scan.
#[derive(Clone, Copy, Debug)]
pub(super) enum SealScanPhase {
    /// Open rows past the key (`None` starts at the first).
    Open { after: Option<JournalNativeKey> },
    /// Refused begins from the index.
    Refused { index: usize },
    /// Per-identity claim coverage past the identity.
    Identities { after: Option<CallIdentity> },
    /// Every row and identity examined: the facts are final.
    Done,
}

/// Per-identity aggregates over this image's staged rows: the same
/// counts the attribution, terminal and invocation-claim checks keyed
/// by identity before, gathered on the one paid row visit.
#[derive(Clone, Copy, Default)]
pub(super) struct IdentityFacts {
    /// Staged calls at or below the frontier attributing here
    /// (unconverted opens plus refused begins).
    pub(super) mine: u64,
    /// Of those, unconverted opens (the terminal check's count).
    pub(super) mine_open: usize,
    /// Contradiction evidence over the open `mine` rows: the latest
    /// void-wiped ordinal, or permanent once any row has none.
    pub(super) evidence_max: u64,
    pub(super) evidence_perm: bool,
    /// The last such open row's staged END at or below the frontier.
    pub(super) candidate_end: Option<p11scope_ebpf_common::Event>,
    /// Every retained staged BEGIN of this identity (any key, any
    /// conversion state).
    pub(super) total: usize,
}

impl std::fmt::Debug for IdentityFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityFacts")
            .field("mine", &self.mine)
            .field("mine_open", &self.mine_open)
            .field("evidence_max", &self.evidence_max)
            .field("evidence_perm", &self.evidence_perm)
            .field("candidate_end", &self.candidate_end.is_some())
            .field("total", &self.total)
            .finish()
    }
}

/// The first invocation-claim validation failure in identity order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimValidation {
    /// Two staged BEGINs share an identity, or the claim count is not
    /// exactly one: taint the identity's image.
    Ambiguous((u64, u64)),
    /// The claim's admission or END fingerprint is not loss-audited.
    H3Pending,
}

/// Every fact a seal decides on after the barrier, accumulated over
/// one paid scan instead of one synchronous table pass per gate.
#[derive(Clone, Copy, Debug)]
pub(super) struct SealScanFacts {
    pub(super) birth_mismatch: bool,
    /// The deciding birth mismatch is a straddler of the predecessor's
    /// fallback fence: its begin ordinal (see
    /// [`JournalDeathMarks::straddler`]).
    pub(super) straddler_begin: Option<u64>,
    /// The scan stopped at its deciding birth mismatch, under an
    /// inherited fallback fence, with staged rows it never visited:
    /// straddlers past the charge are unknown, not absent.
    pub(super) straddlers_unscanned: bool,
    pub(super) barrier: bool,
    /// Some barrier row is settled history this frame already holds:
    /// an unbound open BEGIN with its terminal at or below the
    /// frontier, or an unbound refused BEGIN.
    pub(super) barrier_settled: bool,
    /// The lowest begin ordinal of the unbound open BEGINs still in
    /// flight at the cut (no terminal at or below the frontier): their
    /// return, and the S1 call that disposes or refuses their image,
    /// can only arrive in a later quantum.
    pub(super) barrier_in_flight_min: Option<u64>,
    pub(super) attribution_pending: bool,
    pub(super) unmatched_perm: bool,
    pub(super) unmatched_max: Option<u64>,
    pub(super) claims_cover: bool,
    pub(super) terminal_blocked: bool,
    pub(super) terminal_waiting: bool,
    pub(super) terminal_uncovered: bool,
    pub(super) staged_history: bool,
    pub(super) history_through: bool,
    pub(super) pending_bound: Option<u64>,
    pub(super) held: Option<u64>,
    pub(super) dooming: bool,
    pub(super) doom_capable: bool,
    pub(super) abandon_unready: bool,
    pub(super) refused_unready: bool,
    pub(super) validation: Option<ClaimValidation>,
}

impl Default for SealScanFacts {
    fn default() -> Self {
        Self {
            birth_mismatch: false,
            straddler_begin: None,
            straddlers_unscanned: false,
            barrier: false,
            barrier_settled: false,
            barrier_in_flight_min: None,
            attribution_pending: false,
            unmatched_perm: false,
            unmatched_max: None,
            claims_cover: true,
            terminal_blocked: false,
            terminal_waiting: false,
            terminal_uncovered: false,
            staged_history: false,
            history_through: false,
            pending_bound: None,
            held: None,
            dooming: false,
            doom_capable: false,
            abandon_unready: false,
            refused_unready: false,
            validation: None,
        }
    }
}

impl SealScanFacts {
    pub(super) fn note_unmatched(&mut self, evidence: Option<u64>) {
        match evidence {
            None => self.unmatched_perm = true,
            Some(at) => {
                self.unmatched_max = Some(self.unmatched_max.map_or(at, |kept| kept.max(at)));
            }
        }
    }

    /// Whether the frontier's staging waits only on a future terminal
    /// (the settlement's fallback for undecided waits).
    pub(super) fn awaits_terminal(&self) -> bool {
        !self.barrier && !self.terminal_blocked && self.terminal_waiting && !self.terminal_uncovered
    }
}

/// One seal outcome decided over a clear scan's final facts, before
/// its own table work runs (prepaid first, see
/// [`JournalAdapter::seal_decision_cost`]).
#[derive(Clone, Copy, Debug)]
pub(super) enum SealDecision {
    /// A staged call no claim can ever name: taint the image.
    Unmatched(Option<u64>),
    /// A gate that waits on more input.
    Wait(SealStageGate, SealWait),
    CutExhausted,
    /// A completed era with no new history seals empty.
    CompletedEra,
    /// A staged unbounded abandonment refuses the key.
    Doom {
        capable: bool,
    },
    /// An ambiguous invocation claim taints its image.
    Ambiguous((u64, u64)),
    H3Pending,
    /// Every rule passed: convert and settle under this model fence.
    Convert {
        fence: Option<u64>,
    },
}

/// Whether an `UnboundStaging` barrier whose lowest in-flight row is
/// `in_flight_min` (None when any barrier row is settled history) gets
/// its grace frame at `frontier`, given the last granted frontier: every
/// barrier row must be newer than the last grant, or this is the same
/// frame asking again.
pub(super) fn unbound_in_flight_grace_applies(
    in_flight_min: Option<u64>,
    granted: u64,
    frontier: u64,
) -> bool {
    in_flight_min.is_some_and(|min| min > granted || granted == frontier)
}

/// Open-table row visits one conversion makes per open row after its
/// prepay: the begin selection and the begin actions, the terminal
/// delta, the frozen replay table, the terminal selection and its
/// actions (up to two terminals per row: an end and an abandonment),
/// the settled open list, settlement's walk over the converted calls,
/// and pruning's earliest-open pass and removal pass.
pub(super) const SEAL_CONVERT_OPEN_PASSES: usize = 11;
/// Refused-table row visits one conversion makes per refused row: the
/// cut selection and its model refusals, the corroborated upper, the
/// compaction and the consumed rows' census and claim release.
pub(super) const SEAL_CONVERT_REFUSED_PASSES: usize = 5;
/// Row visits an image taint's synchronous drain makes per staged row:
/// the open selection, its derived-absence notes and the removal pass;
/// the refused selection, the retain and the dropped rows' census.
pub(super) const SEAL_TAINT_PASSES: usize = 3;
/// Key-list visits a doom makes per key of its image: the live-set
/// build and its frozen set.
pub(super) const SEAL_DOOM_KEY_PASSES: usize = 2;

/// One production seal scan held by its frame across polls: stamp,
/// resume phase, accumulated facts, the per-identity aggregates, the
/// per-call disposals it classified, and the credit prepaid toward the
/// decided outcome's own table work.
#[derive(Clone, Debug)]
pub(super) struct SealScan {
    pub(super) stamp: SealScanStamp,
    pub(super) phase: SealScanPhase,
    pub(super) facts: SealScanFacts,
    pub(super) identities: BTreeMap<CallIdentity, IdentityFacts>,
    pub(super) disposable: BTreeSet<JournalNativeKey>,
    pub(super) prepaid: usize,
}

/// Production-seal scan work held by its frame: the resumable scan and,
/// once it finishes, its final facts. Both survive same-frame retries
/// while the stamp stands; any input change drops them on next use.
#[derive(Clone, Debug, Default)]
pub(crate) struct SealBarrierState {
    pub(super) scan: Option<SealScan>,
}

impl SealBarrierState {
    #[cfg(test)]
    pub(crate) fn progress_for_test(&self) -> Option<SealScanProgress> {
        self.scan.as_ref().map(|scan| SealScanProgress {
            identities: scan.identities.len(),
            prepaid: scan.prepaid,
            done: matches!(scan.phase, SealScanPhase::Done),
        })
    }
}

/// One production-seal attempt: either a decided seal outcome, or a
/// yielded barrier scan that spent its slice and must resume with
/// more budget before the seal can decide.
#[allow(clippy::large_enum_variant)] // Seal attempts stay allocation-free; Yielded is a transient fuel signal, Decided moves its large outcome once per seal.
pub(crate) enum SealAttempt {
    Decided(Result<SealSuccess, SealFailure>),
    Yielded,
}

/// Row-scale units per seal credit (INV-2): one machine seal or
/// delivery call funds its barrier scan from a fresh slice of this
/// many units while its steps draw from the shared action pool. Never
/// raise this: an unfinished scan resumes on the next call's slice.
pub(crate) const SEAL_CREDIT_UNITS: usize = 64;

/// Split seal budgets: row-scale barrier-scan work vs step-scale
/// advance/delivery work. Machine calls split the two (each call
/// funds its scan from a fresh [`SEAL_CREDIT_UNITS`] slice while
/// steps draw from the shared action pool, so a small seal still
/// decides in one service); direct unit calls share one pool for
/// both (the lane's per-row charge model).
pub(crate) struct SealPools<'a> {
    pub(super) scan: &'a mut usize,
    pub(super) steps: SealSteps<'a>,
}

/// Step pool: shared with the scan pool, or a pool of its own.
pub(crate) enum SealSteps<'a> {
    Shared,
    Split(&'a mut usize),
}

impl<'a> SealPools<'a> {
    pub(crate) fn shared(pool: &'a mut usize) -> Self {
        Self {
            scan: pool,
            steps: SealSteps::Shared,
        }
    }

    pub(crate) fn split(scan: &'a mut usize, steps: &'a mut usize) -> Self {
        Self {
            scan,
            steps: SealSteps::Split(steps),
        }
    }

    pub(crate) fn scan(&mut self) -> &mut usize {
        self.scan
    }

    pub(crate) fn steps(&mut self) -> &mut usize {
        match &mut self.steps {
            SealSteps::Shared => &mut *self.scan,
            SealSteps::Split(steps) => steps,
        }
    }
}

/// Resumable scoped-recovery phases in order.
#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) enum ScopedRecoveryPhase {
    /// Classify open entries past the cursor (None starts at first).
    ClassifyOpen { after: Option<JournalNativeKey> },
    /// Classify refused begins from the index.
    ClassifyRefused { index: usize },
    /// Decide preservation for wiped opens past the cursor
    /// (collect only; nothing applies yet).
    Preserve { after: Option<JournalNativeKey> },
    /// Mark decided image taints past the cursor (irreversible
    /// first, so no later seal can use a doomed image).
    PreserveTaint { after: Option<(u64, u64)> },
    /// Refuse decided abandonment keys past the cursor (tainted
    /// images keep precedence: their keys are skipped).
    PreserveDoom { after: Option<JournalDomainKey> },
    /// Mark owed taint-overflow keys past the adapter cursor (one
    /// unit per key). The refusals already published when their
    /// taints overflowed, so seals refuse throughout the drain.
    OverflowDrain,
    /// Drain tainted images' open entries past the cursor (absence
    /// plus census plus refund per entry).
    TaintDrainOpen { after: Option<JournalNativeKey> },
    /// Drain tainted images' refused begins (read/write cursors).
    TaintDrainRefused { read: usize, write: usize },
    /// Fence stuck domains from the index.
    Fence { index: usize },
    /// Fence every key past the cursor (stream voids): void fence
    /// plus model loss per key, bootstrap pins cleared, failure
    /// scope accumulated.
    FenceAll { after: Option<JournalDomainKey> },
    /// Release and drop wiped opens past the cursor.
    WipeOpen { after: Option<JournalNativeKey> },
    /// Compact refused begins (read/write cursors into the vec).
    WipeRefused { read: usize, write: usize },
    /// Stop: collect keys with converted open entries past the cursor.
    StopOpen { after: Option<JournalNativeKey> },
    /// Stop: index refused begins by image from the index.
    StopRefused { index: usize },
    /// Stop: decide and refuse each key past the cursor in key order
    /// (`visiting` resumes inside the key's refused list; `None` means
    /// the next key's visit is not yet paid).
    StopKeys {
        after: Option<JournalDomainKey>,
        visiting: Option<StopVisit>,
    },
    /// Stop: drop staged custody (bulk frees, one unit).
    StopClear,
    /// Accumulate the failure scope over every key past the cursor.
    ScopeAll { after: Option<JournalDomainKey> },
    /// Seal-time doom: drop the doomed key's image's open entries that
    /// converted for it or attribute to it.
    DoomOpen { after: Option<JournalNativeKey> },
    /// Seal-time doom: compact its refused begins.
    DoomRefused { read: usize, write: usize },
    /// Localized raw: refuse keys on tainted images past the cursor.
    RawKeys { after: Option<JournalDomainKey> },
    /// Localized raw: drop tainted images' open entries.
    RawOpen { after: Option<JournalNativeKey> },
    /// Localized raw: compact tainted images' refused begins.
    RawRefused { read: usize, write: usize },
    /// Localized raw: drop tainted images' claims per identity.
    RawClaims {
        after: Option<CallIdentity>,
        current: Option<CallIdentity>,
    },
    /// S1-only: collect the subjects' retained domains.
    S1Subjects { after: Option<JournalNativeKey> },
    /// S1-only: add independent tainted-image keys to the union.
    S1Tainted { after: Option<JournalDomainKey> },
    /// S1-only: refuse every key in the frozen union.
    S1Refuse { after: Option<JournalDomainKey> },
    /// S1-only: dispose the exact originals with their own claims.
    S1Dispose { after: Option<JournalNativeKey> },
    /// Retire the standing model domain only.
    Retire,
    /// Rebuild nothing: the census stays incremental (each removal
    /// decrements), so no survivor scan is needed.
    Done,
}

/// One domain's bootstrap: its Session-issued birth grant, verified at
/// attestation and re-verified by the seal, so a chain break between
/// attestation and seal still refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BootstrapReceipt {
    pub(super) grant: SessionBirthGrant,
}

impl BootstrapReceipt {
    /// Production birth attestation: the Session grant is the birth
    /// authority; the adapter checks its bundled native evidence plus
    /// the live closure generation and its retained sightings/audit
    /// chain as a backstop (an inconsistent grant refuses). The seal
    /// re-verifies with fresh evidence before converting.
    pub(crate) fn attest(
        adapter: &JournalAdapter,
        grant: &SessionBirthGrant,
    ) -> Result<Self, BirthRefusal> {
        if grant.closure_generation != adapter.closure_generation {
            return Err(BirthRefusal::ClosureStale);
        }
        let fenced_through = adapter.key_resume_fence(grant.proof.key);
        // ExecMarker cuts backdate to the cookie mint (scan-delayed
        // exec detection); the receipt carries the effective cut so
        // the seal re-verifies and pins the same value attestation
        // checked. Other kinds keep the quantum cut exactly.
        let birth_cut =
            adapter.exec_marker_cut(&grant.proof, grant.birth, grant.birth_cut, fenced_through);
        if let Some(stream) = grant.stream
            && (stream.native.journal_tag() != grant.proof.key.domain_tag
                || !adapter.accepts_birth_cut(&JournalBirthCut {
                    binding: stream,
                    ordinal: ConsumptionOrdinal(birth_cut),
                }))
        {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if birth_cut < fenced_through {
            return Err(BirthRefusal::BelowVoidFence);
        }
        adapter.verify_birth(
            &grant.proof,
            grant.birth,
            birth_cut,
            fenced_through,
            &grant.evidence,
            grant.closure_generation,
        )?;
        let mut grant = *grant;
        grant.birth_cut = birth_cut;
        Ok(Self { grant })
    }

    pub(crate) fn proof(&self) -> JournalDomainProof {
        self.grant.proof
    }

    /// The immutable qualified incarnation already proven by this receipt.
    pub(crate) fn domain(&self) -> ObjectDomain {
        self.grant.proof.domain()
    }

    pub(crate) fn birth(&self) -> BirthKind {
        self.grant.birth
    }

    pub(crate) fn birth_cut(&self) -> u64 {
        self.grant.birth_cut
    }

    pub(crate) fn closure_generation(&self) -> u64 {
        self.grant.closure_generation
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
    ) -> Self {
        Self {
            grant: SessionBirthGrant::scripted(proof, birth, birth_cut, closure_generation),
        }
    }
}

/// One settled call for H9: its model ticket, function and cuts. Read-only
/// output; H9 orders by these cuts but mints nothing from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealedCall {
    pub(crate) ticket: CallToken,
    pub(crate) key: CallKey,
    pub(crate) function: u32,
    pub(crate) begin_cut: u64,
    pub(crate) end_cut: Option<u64>,
    pub(crate) abandoned: bool,
    /// Correlation fingerprint (H9 exact binding): the sealed
    /// session and mechanism class, mirroring the call's origin
    /// fact. The staged head must match exactly (see
    /// [`SealedCall::matches_head`]).
    pub(crate) session: super::HandleInput<super::SessionHandle>,
    pub(crate) mechanism: super::state::MechClass,
    /// The settled END's validated length outcome (keymeta §9):
    /// `Some` only for 648-byte END+length forms (a read value or an
    /// unavailable trailer). Never part of correlation
    /// ([`SealedCall::matches_head`]); the Joint replay binds it to
    /// the operation it measured.
    pub(crate) length: Option<crate::keymeta::LengthOutcome>,
}

impl SealedCall {
    /// Whether this sealed call IS the staged head's call (H9 exact
    /// correlation): FIRST the same admitted invocation — the sealed
    /// key's admission ordinal IS the head's H0 position (C2
    /// identity: conversion mints tickets from queued admissions, so
    /// value-equal shapes from different invocations never match) —
    /// then the same catalog function, the same session, and the same
    /// mechanism capture shape up to the producer's return rewrites
    /// (below). Value words are never compared (only
    /// the finite class crosses); an unreadable sealed session never
    /// matches; a session-less staged head matches only a
    /// session-less sealed call.
    pub(crate) fn matches_head(
        &self,
        function: u32,
        session: u64,
        mechanism_capture: u32,
        head_position: u64,
    ) -> bool {
        if self.key.admission() != head_position {
            return false;
        }
        if self.function != function {
            return false;
        }
        use super::state::MechClass;
        use p11scope_ebpf_common::{ARG_NONE, lifecycle};
        // The sealed fingerprint is the BEGIN's entry-time class; the
        // staged head carries the return-time S1 words. The admission
        // bound above was already checked against this BEGIN under the
        // producer's rewrite rules (`returned_words_agree`) before
        // conversion, so only those class-level rewrites are allowed
        // here: an absent session may read `SESSION_NONE` (or the
        // returned `C_OpenSession` handle), and a not-captured or
        // unreadable entry mechanism may read VALUE or UNREADABLE for a
        // mechanism-bearing function.
        let semantics = crate::kinds::DESCRIPTORS.get(function as usize + 1);
        let session_ok = match self.session {
            super::HandleInput::Value(handle) => handle.0 == session,
            super::HandleInput::Absent => {
                session == p11scope_ebpf_common::SESSION_NONE
                    || semantics.is_some_and(|semantics| {
                        semantics.session_arg == ARG_NONE
                            && semantics.lifecycle == lifecycle::OPEN_SESSION
                    })
            }
            super::HandleInput::Unreadable => false,
        };
        if !session_ok {
            return false;
        }
        let bits = mechanism_capture & capture::MECHANISM_MASK;
        let class = if bits == capture::MECHANISM_VALUE {
            MechClass::Value
        } else if bits == capture::MECHANISM_NULL {
            MechClass::Null
        } else if bits == capture::MECHANISM_UNREADABLE {
            MechClass::Unreadable
        } else {
            MechClass::NotCaptured
        };
        self.mechanism == class
            || (semantics.is_some_and(|semantics| semantics.mechanism_arg != ARG_NONE)
                && matches!(
                    self.mechanism,
                    MechClass::NotCaptured | MechClass::Unreadable
                )
                && matches!(class, MechClass::Value | MechClass::Unreadable))
    }
}

/// The sealed prefix H9 consumes: the proven domain, frontier, birth
/// and bootstrap cuts, the settled calls and the still-open keys. Built
/// only by a passing seal; the only path to a production
/// [`CompleteInputPrefix`].
#[derive(Debug)]
pub(crate) struct SealedObjectPrefix {
    pub(super) domain: ObjectDomain,
    pub(super) frontier: u64,
    pub(super) birth_cut: u64,
    pub(super) bootstrap: Option<u64>,
    pub(super) settled: Vec<SealedCall>,
    // Existing single-call H9 consumes only the current begin-ordered delta.
    // Replay steps may additionally name retained prior conversions appended
    // to this SAME table; they do not widen legacy replay permission.
    pub(super) settled_len: usize,
    pub(super) replay_steps: Vec<SealReplayStep>,
    // The original paid conversion locator follows the same table/steps.
    // No consumer can construct an index or substitute its allocation.
    pub(super) replay_index: Option<seal_replay::ReplayIndex>,
    pub(super) open: Vec<CallKey>,
}

#[allow(dead_code)] // H9's frozen read interface; H8 seals through it.
impl SealedObjectPrefix {
    /// The proven incarnation this prefix settles.
    pub(crate) fn domain(&self) -> ObjectDomain {
        self.domain
    }

    /// The sealed frontier cut (H9 orders S1 replay at or below it).
    pub(crate) fn frontier_cut(&self) -> u64 {
        self.frontier
    }

    /// The genuine birth cut this prefix was sealed under: proven
    /// history starts above it.
    pub(crate) fn birth_cut(&self) -> u64 {
        self.birth_cut
    }

    /// The model's bootstrap authority for this seal, when the seal
    /// claims any: strictly above the birth, the last sealed frontier,
    /// the void fence and every recorded or pending loss bound. A seal
    /// whose held calls pin below those floors claims nothing (`None`):
    /// it continues under the model's existing floor instead of
    /// presenting a bootstrap the model must refuse. The model input,
    /// not the birth.
    pub(crate) fn bootstrap_cut(&self) -> Option<u64> {
        self.bootstrap
    }

    /// The calls settled by this seal, in begin-cut order.
    pub(crate) fn settled(&self) -> &[SealedCall] {
        &self.settled[..self.settled_len]
    }

    /// The still-open keys at the frontier, for H9's pending alignment.
    pub(crate) fn open_keys(&self) -> &[CallKey] {
        &self.open
    }

    pub(in crate::semantics_objects) fn prefix(&self) -> CompleteInputPrefix {
        CompleteInputPrefix::from_sealed_parts(
            self.domain,
            self.frontier,
            &self.open,
            self.bootstrap,
        )
    }
}

/// A passing seal: the sealed prefix plus the conversion and settlement
/// effects that produced it.
#[derive(Debug)]
pub(crate) struct SealSuccess {
    pub(crate) prefix: SealedObjectPrefix,
    pub(crate) effects: ObjectEffects,
}

/// A refused seal: the finite gap plus any effects the refusal itself
/// applied (abandonment invalidations are reported, never swallowed).
#[derive(Debug)]
pub(crate) struct SealFailure {
    pub(super) scope: SealFailureScope,
    pub(crate) gap: JournalGap,
    pub(crate) effects: ObjectEffects,
    /// H3-loss acknowledgement: H0 positions below this watermark were
    /// voided by this seal. The joint tick forwards it to the H3
    /// finalizer (`acknowledge_h3_void`); `None` when this seal voided
    /// no H3 loss.
    pub(crate) h3_voided: Option<u64>,
    /// The void's recorded fence: the consumed-history upper cut the
    /// void fenced, when this failure IS a void. Feeds store it at
    /// their loss close and refuse below-fence receipts; `None` for
    /// every non-void refusal.
    pub(crate) fence: Option<u64>,
    /// The seal never observed fresh birth evidence: its evidence
    /// take failed with this refusal. `None` when the take
    /// succeeded or never ran. Only the take-failure arm sets this;
    /// every other constructor leaves it `None`.
    pub(crate) take_failed: Option<crate::attach::BirthObservationRefusal>,
}

/// Identity of an existing adapter refusal, never positive authority.
/// Rare global losses retain at most JournalLimits::domain_keys domains.
#[derive(Debug)]
pub(super) enum SealFailureScope {
    Unqualified,
    Domain(ObjectDomain),
    AffectedDomains(Vec<ObjectDomain>),
}

impl SealFailure {
    /// Fill a deferred rejection's finished work into the failure that
    /// decided it: the effects its cursor applied and, for all-key
    /// rejections, the scope it accumulated (in key order).
    pub(crate) fn fill_rejection(&mut self, done: CompletedRejection) {
        if self.effects.effects.is_empty() {
            self.effects = done.effects;
        } else {
            self.effects.effects.extend(done.effects.effects);
        }
        if let Some(scope) = done.scope {
            self.scope = SealFailureScope::AffectedDomains(scope);
        }
        if let Some(gap) = done.gap {
            self.gap = gap;
        }
    }

    /// The scope a deferred all-key rejection carries until its cursor
    /// fills it (never `Unqualified`, so no domain narrowing rewrites it).
    pub(super) fn deferred_scope() -> SealFailureScope {
        SealFailureScope::AffectedDomains(Vec::new())
    }

    #[cfg(test)]
    pub(crate) fn affects_proof_for_test(&self, proof: &JournalDomainProof) -> bool {
        self.affects_domain(proof.domain())
    }

    pub(crate) fn affects_domain(&self, domain: ObjectDomain) -> bool {
        match &self.scope {
            SealFailureScope::Unqualified => false,
            SealFailureScope::Domain(owned) => *owned == domain,
            SealFailureScope::AffectedDomains(owned) => owned.contains(&domain),
        }
    }

    /// Delivery disposition for one seal failure: a take failed
    /// on contention, deadline or a live race is unknown, not
    /// negative, so it retries with staging intact (the next tick
    /// takes again) instead of ending the session; every other
    /// failure keeps its gap's disposition. Only the transient
    /// refusals retry: every other take refusal names a permanent
    /// fact (an unreadable row the recheck will never see again, a
    /// poisoned or wrong marker, lost custody, a mismatched binding,
    /// a rejected witness, a witness whose truth broke), so it
    /// keeps the prompt fallback. A take that stays failed degrades
    /// via the watchdog park, like any stuck retry. Failure
    /// selection, the audited disposition and the feed paths share
    /// this mapping.
    pub(crate) fn delivery_disposition(&self) -> crate::semantics_key_use::SealFailureDisposition {
        use crate::attach::BirthObservationRefusal as Refusal;
        use crate::semantics_key_use::SealFailureDisposition as Disposition;
        match self.take_failed {
            Some(
                Refusal::CurrentPartition
                | Refusal::EpochDrift
                | Refusal::TakeDeadline
                | Refusal::SessionBorrowed,
            ) => Disposition::Retry,
            _ => crate::semantics_key_use::disposition_of(self.gap),
        }
    }

    /// Union another failure's scope into this one (pending-void
    /// merge): domain sets unite; an unqualified side widens the
    /// union to unqualified.
    pub(crate) fn merge_scope_from(&mut self, other: &SealFailure) {
        let joined = match (&self.scope, &other.scope) {
            (
                SealFailureScope::AffectedDomains(mine),
                SealFailureScope::AffectedDomains(theirs),
            ) => {
                let mut domains = mine.clone();
                domains.extend(theirs.iter().cloned());
                domains.sort();
                domains.dedup();
                SealFailureScope::AffectedDomains(domains)
            }
            _ => SealFailureScope::Unqualified,
        };
        self.scope = joined;
    }
}

/// Finite attestation refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttestationRefusal {
    /// Original physical invocation is already below its irreversible
    /// return fence and no unique unconsumed retained START owns it.
    InvocationStale,
    ImageTainted,
    KeysExhausted,
    Stopped,
    /// Another live key for this image already converted: calls
    /// attributed under sole-key authority cannot be re-examined once
    /// a sibling instance appears.
    ImageSealed,
    /// The per-call claim store is full: conversion must dispose
    /// staged calls (or a void must clear them) before new admissions
    /// claim authority.
    ClaimsExhausted,
}

/// Finite Session-drain-bind refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DrainBindRefusal {
    /// The admission's native domain attested no key on this adapter:
    /// only attested domains bind drains.
    DomainUnattested,
    /// The domain already binds another EVENTS-map identity: the first
    /// Session binding wins, never a rebind.
    DrainConflict,
}

/// What accounting one predecessor-claimed original needed: retired
/// under its own sole claim, already gone, or orphaned (retained but
/// the strict retirement refused, so the caller must release it or fail
/// the step).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PredecessorRetireOutcome {
    /// The exact original retired under the predecessor: its own sole
    /// claim left the store with it and custody released.
    Retired,
    /// No exact retained original exists (a taint, void or disposal
    /// already released it, or it converted), and no delayed-END open
    /// entry either: nothing for any seal to wait on.
    NothingRetained,
    /// The exact original is retained but the strict sole-claim
    /// retirement refused (pruned or ambiguous claims, a subject mark,
    /// or a ledger mismatch): the caller must release it or fail the
    /// step, or the successor's seal waits on a call it can never
    /// attribute.
    Orphaned,
}

impl JournalAdapter {
    /// The plan's seal entry: audit (with a seal-time native fault
    /// re-read), re-verify the birth with fresh Session evidence,
    /// derive the model's fence, then convert staged history at or below
    /// the frontier, then settle. Validation precedes every model
    /// mutation; a model surprise fails closed with the key tainted.
    /// Staged inputs below a refused-but-recoverable seal are kept for
    /// a later seal; fault, malformed and H3 loss fence the void
    /// explicitly and drop staged proof.
    #[cfg(test)]
    pub(crate) fn seal(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
    ) -> Result<SealSuccess, SealFailure> {
        let requested = self.retained_failure_domain(bootstrap);
        self.seal_inner(model, audit, bootstrap, frontier, births, fault)
            .map_err(|mut failure| {
                if matches!(failure.scope, SealFailureScope::Unqualified)
                    && failure.gap != JournalGap::DrainMismatch
                    && let Some(domain) = requested
                {
                    failure.scope = SealFailureScope::Domain(domain);
                }
                failure
            })
    }

    pub(super) fn check_collection_owner(
        &self,
        audit: &JournalAuditReceipt,
    ) -> Result<(), SealFailure> {
        // A foreign/unbound EVENTS stream proves no loss of this adapter.
        // Check before global audit mutation, independently of the requested
        // bootstrap; an actual owned audit can still void owned domains when
        // that requested bootstrap is missing or otherwise invalid.
        if audit
            .drain_domain
            .is_some_and(|drained| !self.drain_pins.values().any(|pinned| *pinned == drained))
        {
            return Err(self.failure(JournalGap::DrainMismatch));
        }
        if self.stopped {
            return Err(self.global_failure(JournalGap::Stopped));
        }
        if self.invalidated {
            return Err(self.global_failure(JournalGap::AdapterInvalidated));
        }
        Ok(())
    }

    /// Shared seal entry guard for both seal wrappers: the collection
    /// owner check and the consumed-frontier check, with their stage
    /// notes. The notes are diagnostic-only; the refusals below are
    /// unchanged. The wrappers keep their distinct audit and fault
    /// handling after this guard.
    pub(super) fn check_seal_entry(
        &mut self,
        audit: &JournalAuditReceipt,
        frontier: u64,
    ) -> Result<(), SealFailure> {
        if let Err(failure) = self.check_collection_owner(audit) {
            match failure.gap {
                JournalGap::DrainMismatch => {
                    self.note_seal_stage(SealStageGate::DrainMismatch);
                }
                JournalGap::Stopped => {
                    self.note_seal_stage(SealStageGate::Stopped);
                }
                JournalGap::AdapterInvalidated => {
                    self.note_seal_stage(SealStageGate::AdapterInvalidated);
                }
                _ => {}
            }
            return Err(failure);
        }
        if frontier > self.consumed_through {
            self.note_seal_stage(SealStageGate::FrontierRegression);
            return Err(self.failure(JournalGap::FrontierRegression));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn seal_inner(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
    ) -> Result<SealSuccess, SealFailure> {
        let mark = self.rejection_mark();
        let outcome = (|| {
            let frontier = frontier.0;
            self.check_seal_entry(audit, frontier)?;
            self.audit_collected(model, audit, fault)?;
            let mut barrier = SealBarrierState::default();
            let mut budget = usize::MAX;
            let mut pools = SealPools::shared(&mut budget);
            match self.seal_domain_inner(
                model,
                audit,
                bootstrap,
                ConsumptionOrdinal(frontier),
                births,
                None,
                &mut barrier,
                &mut pools,
            ) {
                SealAttempt::Decided(outcome) => outcome,
                SealAttempt::Yielded => {
                    panic!("test-only seal with unbounded budget yielded its barrier scan")
                }
            }
        })();
        outcome.map_err(|failure| self.complete_rejection_now(model, mark, failure))
    }

    /// Per-domain conversion under the frame's already adjudicated collection.
    /// The opaque input can only be minted by that frame. A fresh fault read
    /// may add a later broad loss; it never takes or re-audits H3/counters.
    /// The barrier scan charges the pools' scan slice per examined row
    /// and resumes from `barrier` across retries; a yielded scan decides
    /// nothing and keeps `None` as this attempt's wait. The decision
    /// credit gate reads the step pool.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal_in_audit(
        &mut self,
        model: &mut ObjectSemantics,
        input: joint_audit::AuditedDomainInput<'_>,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
        replay: ReplayPreparation,
        barrier: &mut SealBarrierState,
        pools: &mut SealPools,
    ) -> SealAttempt {
        let (audit, bootstrap, frontier) = input.into_parts();
        self.seal_wait.set(SealWait::None);
        self.seal_awaits_terminal.set(false);
        self.seal_unbound_in_flight.set(None);
        let requested = self.retained_failure_domain(bootstrap);
        let attempt = (|| {
            if let Err(failure) = self.check_seal_entry(audit, frontier.0) {
                return SealAttempt::Decided(Err(failure));
            }
            let reading = fault.fault_epoch();
            let gap = match reading {
                Err(FaultReadError::Saturated) => Some(JournalGap::FaultSaturated),
                Err(FaultReadError::Unreadable) => Some(JournalGap::FaultUnreadable),
                Ok(epoch) if epoch > u64::from(u32::MAX) => Some(JournalGap::FaultSaturated),
                Ok(epoch) if epoch != audit.fault_after => Some(JournalGap::FaultChanged),
                // Regression to an older bracket after the frame pinned a
                // newer baseline (7→8→7): the reader is broken (the native
                // cell never regresses), so refuse even though the reading
                // equals the audited epoch. Without this the domain would
                // convert on stale evidence.
                Ok(epoch) if self.last_fault.is_some_and(|pinned| epoch != pinned) => {
                    Some(JournalGap::FaultChanged)
                }
                Ok(_) => None,
            };
            if let Some(gap) = gap {
                // An absorbed post-collection fault returns Ok and the
                // seal below proceeds; only real voids propagate.
                if let Err(failure) = self.reject_audit(model, audit, gap, reading) {
                    return SealAttempt::Decided(Err(failure));
                }
            }
            self.seal_domain_inner(
                model,
                audit,
                bootstrap,
                frontier,
                births,
                Some(replay),
                barrier,
                pools,
            )
        })();
        match attempt {
            SealAttempt::Yielded => SealAttempt::Yielded,
            SealAttempt::Decided(outcome) => {
                SealAttempt::Decided(outcome.map_err(|mut failure| {
                    if matches!(failure.scope, SealFailureScope::Unqualified)
                        && failure.gap != JournalGap::DrainMismatch
                        && let Some(domain) = requested
                    {
                        failure.scope = SealFailureScope::Domain(domain);
                    }
                    failure
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal_domain_inner(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        replay: Option<ReplayPreparation>,
        barrier: &mut SealBarrierState,
        pools: &mut SealPools,
    ) -> SealAttempt {
        let frontier = frontier.0;
        let key = bootstrap.proof().key;
        // A quarantine evidencing only fenced history lifts here (counted,
        // idempotent); anything else still refuses below.
        self.lift_fenced_image_taint((key.cookie, key.exec));
        let Some(state) = self.keys.get(&key) else {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        };
        if state.refused || state.tainted {
            self.note_seal_stage(SealStageGate::DomainTainted);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DomainTainted)));
        }
        if self.image_taint_blocks(
            (key.cookie, key.exec),
            state.void_fence.max(*self.voided_through),
        ) {
            self.note_seal_stage(SealStageGate::ImageTainted);
            return SealAttempt::Decided(Err(self.failure(JournalGap::ImageTainted)));
        }
        // The collection's drain must be the EVENTS-map identity the
        // Session bound to this proof's native domain: one Session's
        // history never seals under another's key. The binding comes
        // from Session authority before any collection, never from
        // presentation or a caller label. Scripted (test-only) audits
        // carry no drain and skip this binding.
        if let Some(drained) = audit.drain_domain
            && self.drain_pins.get(&key.domain_tag) != Some(&drained)
        {
            self.note_seal_stage(SealStageGate::DrainMismatch);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DrainMismatch)));
        }
        if state.era_ended {
            self.note_seal_stage(SealStageGate::DomainEnded);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DomainEnded)));
        }
        let completed = state.era_completed;
        // Era discipline: the proof carries the live era, or the next era
        // once the live one ended (handled below after the ended check can
        // observe it). Anything else is a mismatched bootstrap.
        if bootstrap.proof().era != state.era {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // The receipt's own generation must be live: a birth verified
        // under a replaced endpoint set proves nothing under this one.
        if bootstrap.closure_generation() != self.closure_generation {
            self.note_seal_stage(SealStageGate::ClosureStale);
            return SealAttempt::Decided(Err(self.failure(JournalGap::ClosureStale)));
        }
        if let Some(stream) = bootstrap.grant.stream
            && !self.accepts_birth_cut(&JournalBirthCut {
                binding: stream,
                ordinal: ConsumptionOrdinal(bootstrap.birth_cut()),
            })
        {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // Pull one fresh birth observation: the seal never receives a
        // reusable evidence value. A failed take refuses (the next tick
        // takes again), exactly like moved native evidence.
        let fresh = match births.take_birth_evidence() {
            Ok(fresh) => fresh,
            Err(refusal) => {
                // Diagnostic-only (bootstrap arms): count which refusal
                // failed the take. The refusal below is unchanged.
                self.note_bootstrap_arm(SealBootstrapArm::Take(refusal));
                // A failed take reports its refusal: delivery
                // retries transient takes with staging intact (the
                // next tick takes again) instead of ending the
                // session, while permanent take facts keep the
                // prompt fallback. The gap stays bootstrap
                // mismatch; takes that stay failed degrade via the
                // watchdog park, like any stuck retry.
                let mut failure = self.failure(JournalGap::BootstrapMismatch);
                failure.take_failed = Some(refusal);
                return SealAttempt::Decided(Err(failure));
            }
        };
        // Re-verify the birth with fresh Session evidence against
        // current retained truth: moved native evidence or a chain break
        // between attestation and seal still refuses. The fence is the
        // same global-aware fence attestation used, so the two agree.
        let fenced_through = self.key_resume_fence(key);
        if let Err(refusal) = self.verify_birth(
            &bootstrap.proof(),
            bootstrap.birth(),
            bootstrap.birth_cut(),
            fenced_through,
            &fresh,
            self.closure_generation,
        ) {
            // Diagnostic-only (bootstrap arms): count which refusal failed
            // re-verification. The refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Reverify(refusal));
            // The receipt generation was checked above, so only taint
            // keeps its own gap here.
            let gap = match refusal {
                BirthRefusal::ImageTainted => JournalGap::ImageTainted,
                _ => JournalGap::BootstrapMismatch,
            };
            if gap == JournalGap::ImageTainted {
                self.note_seal_stage(SealStageGate::ImageTainted);
            }
            return SealAttempt::Decided(Err(self.failure(gap)));
        }
        // The birth cut pins per key-era at first seal: a later seal for
        // the same era must carry the same cut. Rebirth above kept staged
        // history is refused — void first.
        if let Some(pinned) = state.bootstraps.get(&bootstrap.proof().era)
            && *pinned != bootstrap.birth_cut()
        {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Pin);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        if frontier < state.sealed_through {
            self.note_seal_stage(SealStageGate::FrontierRegression);
            return SealAttempt::Decided(Err(self.failure(JournalGap::FrontierRegression)));
        }
        if bootstrap.birth_cut() > frontier {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // Resumption below the void fence refuses: a fresh birth names
        // the fence it resumes at. At the fence is sound (the fenced
        // interval is explicitly lost, and conversion covers strictly
        // above the cut). The fence covers keys created after the void
        // as well as the keys the void fenced directly.
        if bootstrap.birth_cut() < fenced_through {
            // Diagnostic-only (Task 0): count the below-fence ending.
            // The refusal below is unchanged.
            self.seal_below_fence = self.seal_below_fence.saturating_add(1);
            self.note_seal_stage(SealStageGate::BelowFence);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        let image = (key.cookie, key.exec);
        // One paid scan decides every staged-row gate below. The birth
        // covers all retained staged history for the key (conversion
        // proves staged begins, so a cut at or above any of them would
        // certify history the birth excludes; a sibling key's staging
        // belongs to its own birth). Unclaimed staged history barriers
        // every seal past it: an entry no bound key can account for is
        // never silently excluded. It drops only through an explicit
        // void or a recorded refusal disposal (image taint, disposed
        // raw, or refused S1-only subjects), each with its gap and
        // ledger accounting. A birth failure wins even past an early
        // barrier.
        match self.scan_seal_inputs(
            barrier,
            frontier,
            pools.scan(),
            key,
            bootstrap.birth_cut(),
            audit,
            SealScanMode::Seal,
        ) {
            BarrierCheck::Barrier => {
                let facts = &barrier.scan.as_ref().expect("a decided seal scan").facts;
                self.seal_unbound_in_flight.set(
                    facts
                        .barrier_in_flight_min
                        .filter(|_| !facts.barrier_settled),
                );
                self.note_seal_stage(SealStageGate::UnboundStaging);
                return SealAttempt::Decided(Err(self.wait(SealWait::UnboundStaging)));
            }
            BarrierCheck::BirthMismatch => {
                // Diagnostic-only (bootstrap arms): count the refusing arm.
                // The refusal below is unchanged.
                self.note_bootstrap_arm(SealBootstrapArm::Covers);
                // A straddler of the predecessor's fallback fence is kept
                // for this key's own close to count (once per key).
                let facts = barrier.scan.as_ref().map(|scan| scan.facts);
                if let Some(begin) = facts.and_then(|facts| facts.straddler_begin) {
                    self.death_marks
                        .entry(key)
                        .or_default()
                        .straddler
                        .get_or_insert(begin);
                }
                if facts.is_some_and(|facts| facts.straddlers_unscanned) {
                    self.death_marks
                        .entry(key)
                        .or_default()
                        .straddlers_unscanned = true;
                }
                return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
            }
            BarrierCheck::Yielded => return SealAttempt::Yielded,
            BarrierCheck::Clear => {}
        }
        let scan = barrier.scan.as_mut().expect("a finished seal scan");
        let facts = scan.facts;
        let decision = Self::seal_decision(
            &facts,
            state,
            bootstrap.proof().era,
            bootstrap.birth_cut(),
            frontier,
            completed,
        );
        // The decided outcome's own table work (a taint drain, the doom's
        // live set, conversion and pruning) is paid row by row first,
        // resuming across polls under the same stamp.
        let owed = self.seal_decision_cost(&decision, image);
        if !self.prepay_seal_decision(scan, owed, pools.scan()) {
            return SealAttempt::Yielded;
        }
        // The scan spent from its own slice; re-bound the inline
        // allowance to what remains of the step pool so a later doom
        // or void never spends past the service budget.
        self.inline_credit = (*pools.steps()).min(SCOPED_RECOVERY_SLICE);
        if *pools.steps() == 0 {
            // The last step spent the last credit: the finished scan
            // stays cached, but applying the decision and its Future
            // settlement need a paid decision credit of their own.
            // Yield so the same frame resumes with fresh budget
            // (re-running entry, fault and birth checks) instead of
            // settling at zero.
            return SealAttempt::Yielded;
        }
        self.seal_awaits_terminal.set(facts.awaits_terminal());
        let disposable = &barrier
            .scan
            .as_ref()
            .expect("a finished seal scan")
            .disposable;
        SealAttempt::Decided(self.apply_seal_decision(
            model, decision, key, bootstrap, frontier, replay, disposable,
        ))
    }

    /// The seal's gates after a clear scan, in their fixed priority:
    /// attribution, fresh-birth history, model floors, the held pin, a
    /// completed era, abandonment dooms, return readiness, invocation
    /// claims, then conversion. O(1) over the scan's final facts.
    pub(super) fn seal_decision(
        facts: &SealScanFacts,
        state: &JournalDomainState,
        era: u64,
        birth_cut: u64,
        frontier: u64,
        completed: bool,
    ) -> SealDecision {
        // With sibling keys, every staged entry for this image needs
        // its attribution: this key's entries convert, a sibling's
        // wait for their own seal, and unclaimed shapes (or live
        // collisions) hold the seal until admission authority names
        // them. A staged call no claim can ever name ends the attempt
        // named instead of holding.
        if facts.unmatched_perm || facts.unmatched_max.is_some() {
            let evidence = if facts.unmatched_perm {
                None
            } else {
                facts.unmatched_max
            };
            return SealDecision::Unmatched(evidence);
        }
        if facts.attribution_pending || !facts.claims_cover {
            return SealDecision::Wait(
                SealStageGate::AttributionPending,
                SealWait::AttributionPending,
            );
        }
        // A fresh birth (no pinned cut for this era) must ground its
        // authority in new staged history: naming the void fence with
        // an advanced frontier but no convertible begin above the cut
        // certifies nothing, so the seal waits instead of succeeding
        // vacantly.
        if !state.bootstraps.contains_key(&era) && !facts.staged_history {
            return SealDecision::Wait(
                SealStageGate::FreshBirthNoHistory,
                SealWait::FreshBirthNoHistory,
            );
        }
        // The model's bootstrap authority is derived, not supplied:
        // strictly above the birth, the last sealed frontier, the void
        // fence and every recorded or pending loss bound (this key's
        // staged bounded abandonments and refused begins with their
        // corroborating returns in the frontier). Held calls pinning
        // below those floors make the seal a continuation: it claims no
        // new bootstrap. Only floors past the frontier wait for more
        // history — a repeated seal at an unchanged frontier never
        // succeeds vacuously.
        let floors = match derive_model_floors(
            birth_cut,
            state.sealed_through,
            state.void_fence,
            state.bounded_upper,
            facts.pending_bound.as_slice(),
        ) {
            Ok(floors) => floors,
            Err(gap) => {
                debug_assert_eq!(gap, JournalGap::CutExhausted);
                return SealDecision::CutExhausted;
            }
        };
        if floors > frontier {
            return SealDecision::Wait(
                SealStageGate::FloorsPastFrontier,
                SealWait::FloorsPastFrontier,
            );
        }
        let fence = match facts.held {
            Some(pinned) if pinned < floors => None,
            _ => Some(floors),
        };
        // A completed era has nothing left to prove: with no new history
        // for this key it seals empty, like an idle key, never reaching
        // the ended model domain.
        if completed && !facts.history_through {
            return SealDecision::CompletedEra;
        }
        // Unbounded abandonment of this key's mutating calls staged at or
        // below the frontier refuses this key permanently; effect-free
        // ones with neutral returns dispose per call inside conversion.
        if facts.dooming {
            return SealDecision::Doom {
                capable: facts.doom_capable,
            };
        }
        // This key's bounded abandonments, and its refused begins, need
        // their corroborating returns within the frontier.
        if facts.abandon_unready {
            return SealDecision::Wait(
                SealStageGate::AbandonReturnPending,
                SealWait::AbandonReturnPending,
            );
        }
        if facts.refused_unready {
            return SealDecision::Wait(
                SealStageGate::RefusedReturnPending,
                SealWait::RefusedReturnPending,
            );
        }
        match facts.validation {
            Some(ClaimValidation::Ambiguous(image)) => SealDecision::Ambiguous(image),
            Some(ClaimValidation::H3Pending) => SealDecision::H3Pending,
            None => SealDecision::Convert { fence },
        }
    }

    /// Rows a decided seal's own application visits, prepaid one unit
    /// per row before it runs: an image taint's synchronous drain
    /// ([`SEAL_TAINT_PASSES`] visits per staged row), the doom's
    /// live-set build ([`SEAL_DOOM_KEY_PASSES`] visits per image key), or
    /// conversion with settlement and pruning
    /// ([`SEAL_CONVERT_OPEN_PASSES`] per open row,
    /// [`SEAL_CONVERT_REFUSED_PASSES`] per refused row, one key pass).
    /// Waits and refusals without table work owe nothing.
    pub(super) fn seal_decision_cost(&self, decision: &SealDecision, image: (u64, u64)) -> usize {
        let keys = self.image_keys.get(&image).map_or(0, Vec::len);
        match decision {
            SealDecision::Unmatched(_) | SealDecision::Ambiguous(_) => self
                .open
                .len()
                .saturating_add(self.refused.len())
                .saturating_mul(SEAL_TAINT_PASSES),
            SealDecision::Doom { .. } => keys.saturating_mul(SEAL_DOOM_KEY_PASSES),
            SealDecision::Convert { .. } => self
                .open
                .len()
                .saturating_mul(SEAL_CONVERT_OPEN_PASSES)
                .saturating_add(
                    self.refused
                        .len()
                        .saturating_mul(SEAL_CONVERT_REFUSED_PASSES),
                )
                .saturating_add(keys),
            SealDecision::Wait(..)
            | SealDecision::CutExhausted
            | SealDecision::CompletedEra
            | SealDecision::H3Pending => 0,
        }
    }

    /// Apply one prepaid seal decision.
    #[allow(clippy::too_many_arguments)] // The decided outcome carries its key's bootstrap, frontier, prepaid replay storage and classified disposals.
    pub(super) fn apply_seal_decision(
        &mut self,
        model: &mut ObjectSemantics,
        decision: SealDecision,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        let image = (key.cookie, key.exec);
        match decision {
            SealDecision::Unmatched(evidence) => {
                self.taint_image_at(image, TaintCause::ClaimUnmatched, evidence);
                self.note_seal_stage(SealStageGate::ClaimUnmatched);
                Err(self.failure(JournalGap::ClaimUnmatched))
            }
            SealDecision::Wait(gate, wait) => {
                self.note_seal_stage(gate);
                Err(self.wait(wait))
            }
            SealDecision::CutExhausted => {
                self.note_seal_stage(SealStageGate::CutExhausted);
                Err(self.failure(JournalGap::CutExhausted))
            }
            SealDecision::CompletedEra => self.seal_completed_era(key, bootstrap, frontier, replay),
            SealDecision::Doom { capable } => {
                self.note_seal_stage(SealStageGate::DomainTainted);
                let live = self.live_keys_for_image(image);
                Err(self.doom_key_for_abandonment(model, key, bootstrap, &live, capable))
            }
            SealDecision::Ambiguous(tainted) => {
                // Do not let pruning/void turn this ambiguity into a later
                // singleton winner. Taint preserves every claim unconsumed.
                self.taint_image(tainted, TaintCause::ClaimAmbiguity);
                self.note_seal_stage(SealStageGate::ImageTainted);
                Err(self.failure(JournalGap::ImageTainted))
            }
            SealDecision::H3Pending => {
                self.note_seal_stage(SealStageGate::H3Pending);
                Err(self.failure(JournalGap::H3Pending))
            }
            SealDecision::Convert { fence } => {
                let outcome =
                    self.seal_validated(model, key, bootstrap, frontier, fence, replay, disposable);
                if outcome.is_ok() {
                    self.note_seal_stage(SealStageGate::Success);
                }
                outcome
            }
        }
    }

    /// The empty success of a completed era: nothing settles, no
    /// bootstrap is claimed, and the frontier advances exactly as an
    /// idle key's empty seal would. The model is not consulted.
    pub(super) fn seal_completed_era(
        &mut self,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        replay: Option<ReplayPreparation>,
    ) -> Result<SealSuccess, SealFailure> {
        let mut prefix = SealedObjectPrefix {
            domain: ObjectDomain::sealed(&bootstrap.proof()),
            frontier,
            birth_cut: bootstrap.birth_cut(),
            bootstrap: None,
            settled: Vec::new(),
            settled_len: 0,
            replay_steps: Vec::new(),
            replay_index: None,
            open: Vec::new(),
        };
        if let Some(replay) = replay {
            let Some((steps, index)) = replay.finish(0) else {
                self.note_seal_stage(SealStageGate::ModelRefused);
                return Err(self.failure(JournalGap::ModelRefused));
            };
            prefix.replay_steps = steps;
            prefix.replay_index = Some(index);
        }
        let state = self.keys.edit().get_mut(&key).expect("sealed key");
        state.sealed_through = frontier;
        self.note_seal_stage(SealStageGate::Success);
        Ok(SealSuccess {
            prefix,
            effects: ObjectEffects::default(),
        })
    }

    /// Preserve staged unbounded abandonments across a void: each
    /// one refuses its incarnation permanently (model invalidation
    /// reported) before staged custody is dropped. A sole live key
    /// takes its image's abandonments; with siblings, live claimants
    /// of the abandoned call's fingerprint refuse; an abandonment no
    /// live key can account for taints its image (unknown continuing
    /// effects), as does a keyless one. Either way the void fence
    /// never becomes replacement birth authority over continuing
    /// provider effects.
    pub(super) fn preserve_abandonment_refusals(
        &mut self,
        model: &mut ObjectSemantics,
        fence: u64,
    ) -> ObjectEffects {
        self.preserve_abandonment_refusals_scoped(model, None, fence)
    }

    /// Preserve staged unbounded abandonments as permanent refusals,
    /// optionally scoped to the exact entries one wipe erases (`None`
    /// preserves every entry, for stream voids). Entries outside the
    /// wiped set keep their abandonments staged for their own seals;
    /// every erased abandonment (including unbound barrier members)
    /// refuses its incarnation or taints its image before the wipe.
    /// Atomic callers (seal and raw-disposal voids) run this to
    /// completion: each image's liveness basis builds once through
    /// the shared cursor-based builder, chunked by the leaf bound,
    /// instead of rescanning the per-image index per entry. `fence`
    /// is the void's upper: it evidences the taints this wipe decides
    /// and scopes the doom's taint skip (a fenced quarantine never
    /// excuses a doom).
    pub(super) fn preserve_abandonment_refusals_scoped(
        &mut self,
        model: &mut ObjectSemantics,
        only_wiped: Option<&BTreeSet<JournalNativeKey>>,
        fence: u64,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let mut doomed: BTreeMap<JournalDomainKey, bool> = BTreeMap::new();
        let mut taint: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut neutral_absent: Vec<((u64, u64), JournalNativeKey, u32)> = Vec::new();
        let mut bases: BTreeMap<(u64, u64), PreservedBasis> = BTreeMap::new();
        for (key, entry) in self.open.iter() {
            if only_wiped.is_some_and(|wiped| !wiped.contains(key)) {
                continue;
            }
            let Some(staged) = entry.abandon.as_ref() else {
                continue;
            };
            if abandon_disposition(staged.abandon.reason())
                != Some(AbandonDisposition::UnboundedInvalidation)
            {
                continue;
            }
            if self.abandonment_disposes_here(entry) {
                // Effect-free abandonments carry no continuing
                // object effects: the void fence suffices, so the
                // wipe preserves no doom and taints no image for
                // them. Their late terminals stay expected-absent
                // (the wipe filter only covers unterminated calls).
                neutral_absent.push((entry.image, *key, entry.function));
                continue;
            }
            loop {
                let mut left = SCOPED_RECOVERY_SLICE;
                let mut budget = usize::MAX;
                if self.preserve_basis_step(&mut bases, entry.image, &mut left, &mut budget) {
                    break;
                }
            }
            let basis = bases.get(&entry.image).expect("completed basis");
            let (keys, tainted) = self.preserve_decision(basis, &shape_of_entry(entry));
            if tainted {
                taint.insert(entry.image);
            }
            // A doom grounded in any capable frame never mints past
            // it; only an exit-grounded doom does.
            let capable = !Self::abandon_proves_frame_dead(staged.abandon.reason());
            for key in keys {
                doomed
                    .entry(key)
                    .and_modify(|kept| *kept |= capable)
                    .or_insert(capable);
            }
        }
        for (image, key, function) in neutral_absent {
            self.note_derived_absence(image, key, function);
        }
        for image in taint {
            // Unaccounted abandonments evidence unknown continuing
            // effects: the taint holds until the TTL quarantine
            // expires (fences never lift it; re-taint on arrival).
            self.taint_image_at(image, TaintCause::UnclaimedInvalidation, None);
        }
        for (key, capable) in doomed {
            if self.image_taint_blocks((key.cookie, key.exec), fence) {
                continue;
            }
            let (era, registered) = self
                .keys
                .get(&key)
                .map(|state| (state.era, state.model_registered))
                .expect("doomed key");
            if registered {
                let domain = ObjectDomain::sealed(&JournalDomainProof { key, era });
                let refused = model.abandon_domain(domain, &mut self.ledger);
                effects.effects.extend(refused.effects);
            }
            let lived = self.key_is_live(key);
            self.keys.edit().get_mut(&key).expect("doomed key").refused = true;
            self.note_refused_mark(key, capable);
            self.claims_prune_dirty |= lived;
        }
        effects
    }

    /// Fence one void explicitly: every key's fence rises to the voided
    /// interval's upper cut, and every model-held domain records the
    /// interval as lost. Unregistered keys fence adapter-side only —
    /// their domains hold no model history to fence, and their future
    /// births still resume at or above the fence.
    pub(super) fn fence_void(&mut self, model: &mut ObjectSemantics, upper: u64) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let live: Vec<(JournalDomainKey, u64, bool)> = self
            .keys
            .iter()
            .map(|(key, state)| (*key, state.era, state.model_registered))
            .collect();
        for (key, era, registered) in live {
            let state = self.keys.edit().get_mut(&key).expect("fenced key");
            state.void_fence = state.void_fence.max(upper);
            if !registered {
                continue;
            }
            let domain = ObjectDomain::sealed(&JournalDomainProof { key, era });
            let lost = model.outcome_lost(
                super::LostOutcome::Voided(domain, RefCut::sealed(ConsumptionOrdinal(upper))),
                &mut self.ledger,
            );
            effects.effects.extend(lost.effects);
        }
        effects
    }

    /// Whether a seal barrier stands: unbound staging (an open or
    /// refused begin whose image was never attested) at or below the
    /// consumed frontier. Such entries barrier every seal past them.
    /// The watchdog consults this before parking: barrier-stuck
    /// consumers trip into re-arm and scoped void (which sheds the
    /// barrier) instead of parking (which would degrade them every
    /// frame while the barrier persists).
    ///
    /// Test-only synchronous scan: production (the watchdog) uses
    /// [`Self::has_seal_barrier_bounded`] and yields.
    #[cfg(test)]
    pub(crate) fn has_seal_barrier(&self) -> bool {
        self.has_unbound_staging(self.consumed_through)
    }

    /// The revisions of every seal-scan input. Equal values prove no
    /// staged row, refused begin, binding, claim, key state, taint,
    /// sighting, void fence or wipe record changed in between.
    pub(super) fn seal_input_revision(&self) -> SealInputRevision {
        SealInputRevision {
            open: self.open.revision(),
            refused: self.refused.revision(),
            image_keys: self.image_keys.revision(),
            claims: self.claims.revision(),
            keys: self.keys.revision(),
            tainted_images: self.tainted_images.revision(),
            taint_evidence: self.taint_evidence.revision(),
            taint_overflow: self.taint_overflow.revision(),
            sightings: self.sightings.revision(),
            voided_through: self.voided_through.revision(),
            void_wiped: self.void_wiped.revision(),
        }
    }

    /// Whether one claimant is a live key of `image`: exactly membership
    /// in [`Self::live_keys_for_image`] as an indexed lookup. Keys are
    /// never removed and the one key insertion also lists the key under
    /// its own image, so the image's key list holds exactly the keys
    /// whose (cookie, exec) is that image.
    pub(super) fn live_for_image(&self, image: (u64, u64), claimant: &JournalDomainKey) -> bool {
        (claimant.cookie, claimant.exec) == image && self.key_is_live(*claimant)
    }

    /// Test-only: count one paid seal-scan unit (row, identity or
    /// prepaid decision unit).
    #[cfg(test)]
    pub(super) fn note_seal_scan_unit(&self) {
        self.seal_scan_units
            .set(self.seal_scan_units.get().saturating_add(1));
    }

    /// Test-only: count one table pass of a decided seal's application
    /// (rows it visits after its prepay), for the prepay bound.
    #[cfg(test)]
    pub(super) fn note_seal_apply_visits(&self, rows: usize) {
        self.seal_apply_visits
            .set(self.seal_apply_visits.get().saturating_add(rows));
    }

    /// One bounded barrier scan: unbound staging at or below the
    /// consumed frontier, in stride slices through the budget with a
    /// resumable cursor. Yields when the budget exhausts; resumes
    /// next tick only while its barrier inputs (open, refused, image
    /// bindings, consumed frontier) are unchanged, restarting otherwise.
    pub(crate) fn has_seal_barrier_bounded(&mut self, budget: &mut usize) -> BarrierCheck {
        let frontier = self.consumed_through;
        let stamp = (
            self.open.revision(),
            self.refused.revision(),
            self.image_keys.revision(),
            frontier,
        );
        let mut scan = self
            .barrier_scan
            .take()
            .filter(|scan| scan.stamp == stamp)
            .unwrap_or(BarrierScan {
                stamp,
                open_after: None,
                refused_index: 0,
                refused_phase: false,
            });
        loop {
            if *budget == 0 {
                self.barrier_scan = Some(scan);
                return BarrierCheck::Yielded;
            }
            let allowance = SCOPED_RECOVERY_SLICE.min(*budget);
            let mut examined = 0usize;
            if !scan.refused_phase {
                let range = match scan.open_after {
                    None => self.open.range((
                        std::ops::Bound::<JournalNativeKey>::Unbounded,
                        std::ops::Bound::<JournalNativeKey>::Unbounded,
                    )),
                    Some(last) => self
                        .open
                        .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded)),
                };
                for (key, entry) in range {
                    if examined >= allowance {
                        break;
                    }
                    examined += 1;
                    scan.open_after = Some(*key);
                    if entry.converted_ticket.is_none()
                        && entry.begin_ordinal <= frontier
                        && !self.image_keys.contains_key(&entry.image)
                    {
                        *budget = budget.saturating_sub(examined);
                        self.barrier_scan = None;
                        return BarrierCheck::Barrier;
                    }
                }
                *budget = budget.saturating_sub(examined);
                if examined < allowance {
                    scan.refused_phase = true;
                    scan.refused_index = 0;
                    continue;
                }
            } else {
                while scan.refused_index < self.refused.len() && examined < allowance {
                    let refused = &self.refused[scan.refused_index];
                    scan.refused_index += 1;
                    examined += 1;
                    if refused.cut <= frontier && !self.image_keys.contains_key(&refused.image) {
                        *budget = budget.saturating_sub(examined);
                        self.barrier_scan = None;
                        return BarrierCheck::Barrier;
                    }
                }
                *budget = budget.saturating_sub(examined);
                if examined < allowance || scan.refused_index >= self.refused.len() {
                    self.barrier_scan = None;
                    return BarrierCheck::Clear;
                }
            }
        }
    }

    /// The current stamp for one production seal scan.
    pub(super) fn seal_scan_stamp(
        &self,
        frontier: u64,
        key: JournalDomainKey,
        birth_cut: u64,
        mode: SealScanMode,
    ) -> SealScanStamp {
        SealScanStamp {
            inputs: self.seal_input_revision(),
            frontier,
            key,
            birth_cut,
            mode,
        }
    }

    /// One bounded production-seal scan: every staged-row predicate the
    /// seal decides on (birth coverage, barrier, attribution, terminal
    /// wait, history, loss bounds, held pin, abandonment classes,
    /// return readiness), then the per-identity claim checks, through
    /// one resumable cursor that pays one unit of `budget` per visited
    /// row or identity before reading it. A birth failure wins at once
    /// in seal mode; a barrier decides after every row (a later birth
    /// failure wins) and skips the identity phase. The scan resumes only
    /// under an identical stamp: any change to any input, the frontier,
    /// key, birth cut or mode drops every partial and completed answer
    /// and restarts. A finished scan answers retries with zero visits.
    #[allow(clippy::too_many_arguments)] // One scan carries its key's birth inputs with its frontier, slice, audit and mode.
    pub(super) fn scan_seal_inputs(
        &self,
        state: &mut SealBarrierState,
        frontier: u64,
        budget: &mut usize,
        key: JournalDomainKey,
        birth_cut: u64,
        audit: &JournalAuditReceipt,
        mode: SealScanMode,
    ) -> BarrierCheck {
        let stamp = self.seal_scan_stamp(frontier, key, birth_cut, mode);
        if state.scan.as_ref().is_some_and(|scan| scan.stamp != stamp) {
            state.scan = None;
        }
        let scan = state.scan.get_or_insert_with(|| SealScan {
            stamp,
            phase: SealScanPhase::Open { after: None },
            facts: SealScanFacts::default(),
            identities: BTreeMap::new(),
            disposable: BTreeSet::new(),
            prepaid: 0,
        });
        let image = (key.cookie, key.exec);
        loop {
            match scan.phase {
                SealScanPhase::Done => {
                    return if scan.facts.birth_mismatch {
                        BarrierCheck::BirthMismatch
                    } else if scan.facts.barrier {
                        BarrierCheck::Barrier
                    } else {
                        BarrierCheck::Clear
                    };
                }
                SealScanPhase::Open { after } => {
                    let range = match after {
                        None => self.open.range((
                            std::ops::Bound::<JournalNativeKey>::Unbounded,
                            std::ops::Bound::<JournalNativeKey>::Unbounded,
                        )),
                        Some(last) => self
                            .open
                            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded)),
                    };
                    let mut finished = true;
                    for (native, entry) in range {
                        if *budget == 0 {
                            finished = false;
                            break;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        {
                            self.note_seal_scan_unit();
                            self.barrier_row_visits
                                .set(self.barrier_row_visits.get().saturating_add(1));
                        }
                        scan.phase = SealScanPhase::Open {
                            after: Some(*native),
                        };
                        self.visit_seal_open(scan, image, *native, entry, audit);
                        if scan.facts.birth_mismatch {
                            // Rows past the deciding one stay unpaid:
                            // under an inherited fence they may hold
                            // more straddlers (one peek, no visit).
                            scan.facts.straddlers_unscanned =
                                self.inherited_fallback_fence(key).is_some()
                                    && (self
                                        .open
                                        .range((
                                            std::ops::Bound::Excluded(*native),
                                            std::ops::Bound::Unbounded,
                                        ))
                                        .next()
                                        .is_some()
                                        || !self.refused.is_empty());
                            scan.phase = SealScanPhase::Done;
                            break;
                        }
                    }
                    if !finished {
                        return BarrierCheck::Yielded;
                    }
                    if !scan.facts.birth_mismatch {
                        scan.phase = SealScanPhase::Refused { index: 0 };
                    }
                }
                SealScanPhase::Refused { mut index } => {
                    while index < self.refused.len() {
                        if *budget == 0 {
                            scan.phase = SealScanPhase::Refused { index };
                            return BarrierCheck::Yielded;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        {
                            self.note_seal_scan_unit();
                            self.barrier_row_visits
                                .set(self.barrier_row_visits.get().saturating_add(1));
                        }
                        let refused = self.refused[index];
                        index += 1;
                        self.visit_seal_refused(scan, image, &refused);
                        if scan.facts.birth_mismatch {
                            // Kept when the deciding row itself left
                            // the count unknown.
                            scan.facts.straddlers_unscanned |=
                                self.inherited_fallback_fence(key).is_some()
                                    && index < self.refused.len();
                            break;
                        }
                    }
                    scan.phase = if scan.facts.birth_mismatch || scan.facts.barrier {
                        SealScanPhase::Done
                    } else {
                        SealScanPhase::Identities { after: None }
                    };
                }
                SealScanPhase::Identities { mut after } => {
                    loop {
                        let next = match after {
                            None => scan.identities.iter().next(),
                            Some(last) => scan
                                .identities
                                .range((
                                    std::ops::Bound::Excluded(last),
                                    std::ops::Bound::Unbounded,
                                ))
                                .next(),
                        };
                        let Some((identity, slot)) =
                            next.map(|(identity, slot)| (*identity, *slot))
                        else {
                            break;
                        };
                        if *budget == 0 {
                            scan.phase = SealScanPhase::Identities { after };
                            return BarrierCheck::Yielded;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        self.note_seal_scan_unit();
                        self.visit_seal_identity(&mut scan.facts, key, &identity, &slot, audit);
                        after = Some(identity);
                    }
                    scan.phase = SealScanPhase::Done;
                }
            }
        }
    }

    /// Bounded terminal-wait check for a disposed frame's selected
    /// target: the same paid scan as a seal (no birth check), resuming
    /// from `state` under an identical stamp. `None` when the budget
    /// exhausted mid-scan; a finished scan answers retries with zero
    /// visits.
    pub(in crate::semantics_objects) fn awaits_future_terminal_bounded(
        &self,
        state: &mut SealBarrierState,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        audit: &JournalAuditReceipt,
        budget: &mut usize,
    ) -> Option<bool> {
        match self.scan_seal_inputs(
            state,
            frontier.0,
            budget,
            bootstrap.proof().key,
            bootstrap.birth_cut(),
            audit,
            SealScanMode::AwaitsOnly,
        ) {
            BarrierCheck::Yielded => None,
            _ => Some(
                state
                    .scan
                    .as_ref()
                    .is_some_and(|scan| scan.facts.awaits_terminal()),
            ),
        }
    }

    /// One paid open-row visit: every seal predicate on this row, with
    /// the constant indexed lookups (claims for its identity, key
    /// liveness, image binding) that decide it.
    pub(super) fn visit_seal_open(
        &self,
        scan: &mut SealScan,
        image: (u64, u64),
        native: JournalNativeKey,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
    ) {
        let stamp = scan.stamp;
        let (key, frontier, birth_cut) = (stamp.key, stamp.frontier, stamp.birth_cut);
        let facts = &mut scan.facts;
        let unconverted = entry.converted_ticket.is_none();
        let within = entry.begin_ordinal <= frontier;
        if unconverted && within && !self.image_keys.contains_key(&entry.image) {
            facts.barrier = true;
            let terminated = entry.end.is_some_and(|end| end.ordinal <= frontier)
                || entry
                    .abandon
                    .is_some_and(|abandon| abandon.ordinal <= frontier);
            if terminated {
                facts.barrier_settled = true;
            } else {
                facts.barrier_in_flight_min = Some(
                    facts
                        .barrier_in_flight_min
                        .map_or(entry.begin_ordinal, |min| min.min(entry.begin_ordinal)),
                );
            }
        }
        let shape = shape_of_entry(entry);
        let identity = shape.identity;
        if identity.image == image {
            scan.identities.entry(identity).or_default().total += 1;
        }
        if entry.image != image {
            return;
        }
        let attribution =
            self.attribute_call_by(key, &shape, |claimant| self.live_for_image(image, claimant));
        let converts = unconverted && attribution == CallAttribution::Mine;
        let ours = converts || entry.converted_for == Some(key);
        if stamp.mode == SealScanMode::Seal && entry.begin_ordinal <= birth_cut && ours {
            facts.birth_mismatch = true;
            // A call that began at or below the predecessor's fallback
            // fence and had not returned by it (no END, ABANDON or
            // corroborated ordinary return at or below it) straddles
            // that close:
            // named apart from a plain mismatch, still never attributed.
            if let Some(fence) = self.inherited_fallback_fence(key)
                && entry.begin_ordinal <= fence
                && !entry.end.is_some_and(|end| end.ordinal <= fence)
                && !entry
                    .abandon
                    .is_some_and(|abandon| abandon.ordinal <= fence)
                && !entry.corroborated_return.is_some_and(|at| at <= fence)
            {
                facts.straddler_begin = Some(entry.begin_ordinal);
            }
            return;
        }
        if unconverted && within {
            match attribution {
                CallAttribution::Mine => {
                    let slot = scan.identities.entry(identity).or_default();
                    slot.mine += 1;
                    slot.mine_open += 1;
                    match self.contradiction_evidence(native) {
                        None => slot.evidence_perm = true,
                        Some(at) => slot.evidence_max = slot.evidence_max.max(at),
                    }
                    slot.candidate_end = entry
                        .end
                        .filter(|end| end.ordinal <= frontier)
                        .map(|end| end.end.payload_base().event);
                }
                CallAttribution::Sibling => {}
                CallAttribution::Unclaimed => {
                    let claimed = self.identity_claimed(&identity);
                    if claimed || admission_disposed_unclaimed(entry, audit) {
                        facts.note_unmatched(self.contradiction_evidence(native));
                    } else {
                        facts.attribution_pending = true;
                    }
                    if claimed
                        || entry.end.is_some()
                        || entry.abandon.is_some()
                        || entry.corroborated_return.is_some()
                    {
                        facts.terminal_blocked = true;
                    } else {
                        facts.terminal_waiting = true;
                    }
                }
            }
        }
        if converts && entry.begin_ordinal > birth_cut && within {
            facts.staged_history = true;
        }
        if within && ours {
            facts.history_through = true;
        }
        let bounded_lost = entry.abandon.is_some_and(|staged| {
            staged.ordinal <= frontier
                && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
        });
        if ours
            && within
            && bounded_lost
            && let Some(at) = entry.corroborated_return
            && at <= frontier
        {
            facts.pending_bound = Some(facts.pending_bound.map_or(at, |kept| kept.max(at)));
        }
        if ours && !(bounded_lost && entry.corroborated_return.is_some_and(|at| at <= frontier)) {
            facts.held = Some(
                facts
                    .held
                    .map_or(entry.begin_ordinal, |kept| kept.min(entry.begin_ordinal)),
            );
        }
        if ours
            && within
            && let Some(staged) = entry.abandon.as_ref().filter(|staged| {
                staged.ordinal <= frontier
                    && abandon_disposition(staged.abandon.reason())
                        == Some(AbandonDisposition::UnboundedInvalidation)
            })
        {
            if self.abandonment_disposes_here(entry) {
                scan.disposable.insert(native);
            } else {
                facts.dooming = true;
                facts.doom_capable |= !Self::abandon_proves_frame_dead(staged.abandon.reason());
            }
        }
        if ours
            && within
            && bounded_lost
            && entry.corroborated_return.is_none_or(|at| at > frontier)
        {
            facts.abandon_unready = true;
        }
    }

    /// One paid refused-begin visit: every seal predicate on this row.
    pub(super) fn visit_seal_refused(
        &self,
        scan: &mut SealScan,
        image: (u64, u64),
        refused: &RefusedBegin,
    ) {
        let stamp = scan.stamp;
        let (key, frontier, birth_cut) = (stamp.key, stamp.frontier, stamp.birth_cut);
        let facts = &mut scan.facts;
        let within = refused.cut <= frontier;
        if within && !self.image_keys.contains_key(&refused.image) {
            facts.barrier = true;
            facts.barrier_settled = true;
        }
        let shape = refused.shape();
        let identity = shape.identity;
        if identity.image == image {
            scan.identities.entry(identity).or_default().total += 1;
        }
        if refused.image != image {
            return;
        }
        let attribution =
            self.attribute_call_by(key, &shape, |claimant| self.live_for_image(image, claimant));
        let converts = attribution == CallAttribution::Mine;
        if stamp.mode == SealScanMode::Seal && refused.cut <= birth_cut && converts {
            facts.birth_mismatch = true;
            // A paid refused BEGIN at or below the predecessor's
            // fallback fence is classified like an open row, with its
            // only retained terminal evidence (a corroborated ordinary
            // return; a refused row keeps no END or ABANDON): a return
            // after the fence straddles exactly, a return at or below
            // it does not, and no return leaves it unknown, so the
            // count becomes a lower bound instead of an exact zero.
            if let Some(fence) = self.inherited_fallback_fence(key)
                && refused.cut <= fence
            {
                match refused.corroborated_return {
                    Some(at) if at > fence => facts.straddler_begin = Some(refused.cut),
                    Some(_) => {}
                    None => facts.straddlers_unscanned = true,
                }
            }
            return;
        }
        if within {
            facts.terminal_blocked = true;
            match attribution {
                CallAttribution::Mine => {
                    let slot = scan.identities.entry(identity).or_default();
                    slot.mine += 1;
                    // Capacity artifacts carry no native key: a multiset
                    // collision on one evidences unknown effects.
                    slot.evidence_perm = true;
                }
                CallAttribution::Sibling => {}
                CallAttribution::Unclaimed => {
                    if self.identity_claimed(&identity) {
                        facts.note_unmatched(None);
                    } else {
                        facts.attribution_pending = true;
                    }
                }
            }
        }
        if converts && within {
            facts.history_through = true;
            if refused.cut > birth_cut {
                facts.staged_history = true;
            }
            match refused.corroborated_return {
                Some(at) if at <= frontier => {
                    facts.pending_bound = Some(facts.pending_bound.map_or(at, |kept| kept.max(at)));
                }
                _ => facts.refused_unready = true,
            }
        }
    }

    /// One paid identity visit: claim coverage for attribution and the
    /// terminal wait, and the first invocation-claim validation failure
    /// in identity order.
    pub(super) fn visit_seal_identity(
        &self,
        facts: &mut SealScanFacts,
        key: JournalDomainKey,
        identity: &CallIdentity,
        slot: &IdentityFacts,
        audit: &JournalAuditReceipt,
    ) {
        let claims = self
            .claims
            .get(identity)
            .and_then(|claimants| claimants.get(&key));
        let have = claims.map_or(0, VecDeque::len);
        if slot.mine > 0 && (have as u64) < slot.mine {
            if slot.mine > 1 {
                facts.note_unmatched((!slot.evidence_perm).then_some(slot.evidence_max));
            } else {
                facts.claims_cover = false;
            }
        }
        if slot.mine_open > 0 && have < slot.mine_open {
            facts.terminal_uncovered = true;
        }
        if facts.validation.is_some() || slot.mine == 0 {
            return;
        }
        // Two staged BEGINs sharing one entry-time identity are an
        // ambiguity whatever their other words: one claim never covers
        // both.
        let Some(claim) = claims
            .filter(|_| slot.total == 1 && have == 1)
            .and_then(VecDeque::front)
        else {
            facts.validation = Some(ClaimValidation::Ambiguous(identity.image));
            return;
        };
        // Only the loss-audited ordered prefix may make this physical
        // return irreversible. Zero H0 watermarks exist solely in the
        // explicitly scripted algorithm audit factory.
        let covered = match audit.h3 {
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                staged_max >= claim.admission
                    && pending_floor.is_none_or(|floor| floor > claim.admission)
                    && (audit.h0_below == 0 || claim.admission < audit.h0_below)
            }
            _ => false,
        };
        // The END corroborates the claim's full return-time fingerprint
        // exactly; only the BEGIN side is enrichment-aware.
        let end_mismatch = slot.candidate_end.is_some_and(|end| {
            end.duration_ns == 0
                || end.ts_ns.checked_sub(end.duration_ns) != Some(identity.entry_ns)
                || end.ts_ns != claim.return_ns
                || !fingerprint_matches_event(&claim.returned, &end)
        });
        if !covered || end_mismatch {
            facts.validation = Some(ClaimValidation::H3Pending);
        }
    }

    /// Pay `owed` units of a decided seal's own table work toward its
    /// prepaid balance, one unit per row it will visit, resuming across
    /// polls. True once fully paid.
    pub(super) fn prepay_seal_decision(
        &self,
        scan: &mut SealScan,
        owed: usize,
        budget: &mut usize,
    ) -> bool {
        while scan.prepaid < owed {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            scan.prepaid += 1;
            #[cfg(test)]
            self.note_seal_scan_unit();
        }
        true
    }

    /// Clear pinned bootstrap cuts for one image's keys (reseed), in
    /// one call (tests only; the Births tail clears in bounded slices
    /// through [`Self::clear_bootstraps_slice`]).
    #[cfg(test)]
    pub(crate) fn clear_bootstraps_for_reseed(&mut self, cookie: u64, exec: u64) {
        let end = self.image_key_extent(cookie, exec);
        let _ = self.clear_bootstraps_slice(cookie, exec, 0, end, usize::MAX);
    }

    /// Journal keys one image lists now: the end of its reseed clear.
    /// The image's key list is append-only, so `[0, extent)` names
    /// exactly the keys present when the reseed began; keys appended
    /// later belong to births after it and keep their cuts. A probe
    /// (one lookup), never a walk.
    pub(crate) fn image_key_extent(&self, cookie: u64, exec: u64) -> usize {
        self.image_keys.get(&(cookie, exec)).map_or(0, Vec::len)
    }

    /// Clear pinned bootstrap cuts for the image's keys at list
    /// positions `[next, end)`, at most `limit` of them (reseed): a
    /// void-fenced image rebirthing above its fence replaces stale
    /// below-cut evidence with its fresh birth (which would otherwise
    /// mismatch its own pinned cut and stay degraded). Stream voids
    /// already cleared (no-op there); scoped voids keep pins for the
    /// audit, so the reseed clears them here instead. Returns the
    /// position to resume from (`end` once the image is done).
    pub(crate) fn clear_bootstraps_slice(
        &mut self,
        cookie: u64,
        exec: u64,
        next: usize,
        end: usize,
        limit: usize,
    ) -> usize {
        let stop = end.min(next.saturating_add(limit));
        let mut at = next;
        #[cfg(test)]
        let mut visited = 0usize;
        while at < stop {
            let Some(key) = self
                .image_keys
                .get(&(cookie, exec))
                .and_then(|keys| keys.get(at))
                .copied()
            else {
                // The list never shrinks; a missing row ends the
                // image rather than spinning on it.
                at = end;
                break;
            };
            at += 1;
            #[cfg(test)]
            {
                visited += 1;
            }
            if let Some(state) = self.keys.edit().get_mut(&key) {
                state.bootstraps.clear();
            }
            // A reseed starts a new episode: a straddler tallied
            // by the refused earlier birth belongs to that episode
            // and never reaches a later close.
            if let Some(marks) = self.death_marks.get_mut(&key) {
                marks.straddler = None;
                marks.straddlers_unscanned = false;
            }
        }
        #[cfg(test)]
        self.note_births_visits(visited);
        at
    }

    /// Whether staged wire truth no bound key can account for sits at
    /// or below a frontier: an open begin or refused begin whose image
    /// was never attested. Such entries barrier every seal past them.
    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    pub(super) fn has_unbound_staging(&self, frontier: u64) -> bool {
        self.open.values().any(|entry| {
            #[cfg(test)]
            self.barrier_row_visits
                .set(self.barrier_row_visits.get().saturating_add(1));
            entry.converted_ticket.is_none()
                && entry.begin_ordinal <= frontier
                && !self.image_keys.contains_key(&entry.image)
        }) || self.refused.iter().any(|refused| {
            #[cfg(test)]
            self.barrier_row_visits
                .set(self.barrier_row_visits.get().saturating_add(1));
            refused.cut <= frontier && !self.image_keys.contains_key(&refused.image)
        })
    }

    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    pub(super) fn awaits_future_terminal(
        &self,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
    ) -> bool {
        #[cfg(test)]
        self.awaits_terminal_checks
            .set(self.awaits_terminal_checks.get().saturating_add(1));
        if self.has_unbound_staging(frontier.0) {
            return false;
        }
        let key = bootstrap.proof().key;
        let live = self.live_keys_for_image((key.cookie, key.exec));
        if self
            .refused
            .iter()
            .any(|entry| entry.image == (key.cookie, key.exec) && entry.cut <= frontier.0)
        {
            return false;
        }
        let mut waiting = false;
        let mut needed = BTreeMap::<CallIdentity, usize>::new();
        for entry in self.open.values().filter(|entry| {
            entry.image == (key.cookie, key.exec)
                && entry.begin_ordinal <= frontier.0
                && entry.converted_ticket.is_none()
        }) {
            let shape = shape_of_entry(entry);
            match self.attribute_call(key, &shape, &live) {
                CallAttribution::Sibling => {}
                CallAttribution::Mine => {
                    *needed.entry(shape.identity).or_default() += 1;
                }
                CallAttribution::Unclaimed => {
                    if self.identity_claimed(&shape.identity)
                        || entry.end.is_some()
                        || entry.abandon.is_some()
                        || entry.corroborated_return.is_some()
                    {
                        return false;
                    }
                    waiting = true;
                }
            }
        }
        waiting
            && needed.into_iter().all(|(identity, count)| {
                self.claims
                    .get(&identity)
                    .and_then(|claimants| claimants.get(&key))
                    .is_some_and(|claims| claims.len() >= count)
            })
    }
}
