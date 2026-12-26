//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// Bound on remembered suppressed gaps (see `push_gap`).
pub(crate) const MAX_SUPPRESSED_GAP_MEMORY: usize = 4096;

pub(super) const COVERAGE_WITHOUT_MAPPING: &str = "usage coverage without mapping evidence";
pub(super) const PAIRS_UNCOUNTED_SUBJECT: &str = "usage coverage pair insert failure";
pub(super) const COVERAGE_UNADMITTED: &str = "coverage for an unadmitted module";

/// Bound on one module's admission reasons: ignored lower verdicts append
/// here (deduplicated) until the bound, never growing per pass.
pub(crate) const MAX_ADMISSION_REASONS: usize = 8;

/// Default retained-table bounds. Exhaustion drops the association and
/// records a gap — never an eviction that rewrites published history.
pub(crate) const DEFAULT_MAX_CALLERS: usize = 4096;
pub(crate) const DEFAULT_MAX_MODULES: usize = 4096;
pub(crate) const DEFAULT_MAX_EDGES: usize = 32768;
pub(crate) const DEFAULT_MAX_GAPS: usize = 8192;
/// Stop-time gap headroom above the bound: in-run gaps keep the full
/// `max_gaps`, and terminal gaps (staged after
/// [`CallerRegistry::enter_terminal_phase`]) may use up to `max_gaps +
/// TERMINAL_GAP_RESERVE` rows, so terminal disclosures staged last are
/// never crowded out by an in-run flood. Settled aggregate rows (one
/// per shed key, one per unrouted key, the exhaustion condition, one
/// per demoted module) disclose through this same reserve: past a
/// full reserve, named rows become counted suppressions, never
/// silent loss (the INFO row rides its own headroom below).
/// Measured terminal need is ~15 rows
/// (post-pass newcomers, short-lived count, pre-arm close, winding,
/// terminal commits, joint finish); 64 is 4x with headroom for future
/// terminal disclosures. A bounded raise of the stop-time retention
/// ceiling (LIM-1 allows raises, never lowerings).
pub(crate) const TERMINAL_GAP_RESERVE: usize = 64;
/// Terminal INFO aggregate headroom above the shared stop-time
/// reserve (spec §17.4): the cut row, one run-total row per nonzero
/// evidence cell, and the deferred-fold row ride these dedicated
/// slots, so other stop-time gaps sharing the 64-slot headroom can
/// never suppress them. At most six aggregates stage per run.
pub(crate) const TERMINAL_AGGREGATE_HEADROOM: usize = 6;
/// Hard ceiling for the `--max-gaps` CLI knob (CLI input guard only;
/// [`RegistryLimits::new`] still accepts any non-zero bound). This caps
/// the retained RECORD COUNT, not bytes: subjects keep full /proc paths
/// and reasons are short templates, so worst-case bytes scale with path
/// length (low tens of megabytes at typical short paths). 65_536 exceeds
/// any plausible ambient flood (measured ~1.5K) by 40x.
pub(crate) const MAX_MAX_GAPS: usize = 65_536;
/// Default bound on the retained attach-endpoint census: the sum of
/// admitted per-module endpoint counts. A retained-census bound, not an
/// attach bound — 4096 modules at up to 256 endpoints each.
pub(crate) const DEFAULT_MAX_ENDPOINTS: usize = 1_048_576;
/// Default bound on retained semantic states (one per edge, the S-track
/// shape). The budget exists now; capture stays withheld, so occupancy
/// is always zero and every semantic column renders unknown.
pub(crate) const DEFAULT_MAX_SEMANTIC_STATES: usize = 32768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegistryLimits {
    pub max_callers: usize,
    pub max_modules: usize,
    pub max_edges: usize,
    pub max_gaps: usize,
    pub max_endpoints: usize,
    pub max_semantic_states: usize,
}

impl RegistryLimits {
    pub(crate) fn new(
        max_callers: usize,
        max_modules: usize,
        max_edges: usize,
        max_gaps: usize,
        max_endpoints: usize,
        max_semantic_states: usize,
    ) -> Result<Self> {
        if max_callers == 0
            || max_modules == 0
            || max_edges == 0
            || max_gaps == 0
            || max_endpoints == 0
            || max_semantic_states == 0
        {
            bail!("caller registry limits must be non-zero");
        }
        Ok(Self {
            max_callers,
            max_modules,
            max_edges,
            max_gaps,
            max_endpoints,
            max_semantic_states,
        })
    }

    pub(crate) fn default_limits() -> Self {
        Self::new(
            DEFAULT_MAX_CALLERS,
            DEFAULT_MAX_MODULES,
            DEFAULT_MAX_EDGES,
            DEFAULT_MAX_GAPS,
            DEFAULT_MAX_ENDPOINTS,
            DEFAULT_MAX_SEMANTIC_STATES,
        )
        .expect("default registry limits are non-zero")
    }
}

/// Outcome of feeding one observed entry batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryOutcome {
    /// Recorded (count, recency, or saturation flag advanced).
    Recorded,
    /// The caller retired: counts are frozen, the batch was dropped.
    FrozenRetired,
    /// No mapping edge exists for the pair: entries never invent
    /// mappings, so the batch was dropped and a gap staged.
    UnknownEdge,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // H7 slice D: the semantic observation carries the 240 B validated object tail inline to its drop point; mutations stay allocation-free.
pub(super) enum Mutation {
    NoteInstance(AdmittedInstance),
    ObserveInstanceSemantic(AdmittedInstanceCall),
    InstanceSemanticLoss(InstanceSemanticLoss),
    RetireInstance(InstanceRetirement),
    NoteMapping {
        admitted: Admitted,
        info: ModuleInfo,
        evidence: MappingEvidence,
        at_ns: u64,
    },
    #[allow(dead_code)] // Privileged BPF usage-feed seam.
    ObserveEntries {
        caller: CallerId,
        module: ModuleKey,
        delta: u64,
        at_ns: u64,
    },
    #[allow(dead_code)] // Privileged BPF usage-feed seam.
    SetInFlight {
        caller: CallerId,
        module: ModuleKey,
        in_flight: bool,
    },
    ObserveSemantic {
        caller: CallerId,
        module: ModuleKey,
        call: SemanticCall,
    },
    NoteSemanticLoss {
        reason: String,
    },
    NoteRefreshLoss {
        reason: String,
    },
    /// The capture scope went unproven (lifecycle evidence or scope
    /// custody lost): bound-pair growth stages nothing more (pending
    /// first-sight installs still land, now `lossy`), so every counted
    /// column is a lower bound. The lifecycle/custody gap discloses
    /// the cause; this carries no second gap.
    NoteCountedLoss,
    /// The PID target exited cleanly: same staging as `NoteCountedLoss`,
    /// but the sole cause is the exit (no records dropped), so counted
    /// columns name it until a generic loss clears the claim.
    NoteCountedPidExit,
    /// The row's count is complete through `until_ns`: the start of the reading
    /// that was just added, or, at the end of the counting, of the last one.
    NoteCountedUntil {
        caller: CallerId,
        module: ModuleKey,
        until_ns: u64,
    },
    /// The library was seen mapped before its probes were all set.
    NoteProbesAtSight {
        caller: CallerId,
        module: ModuleKey,
        latest_ns: u64,
    },
    NoteWitness {
        caller: CallerId,
        module: ModuleKey,
        first_ns: u64,
    },
    NoteBoundWitness {
        caller: CallerId,
        modules: Vec<ModuleKey>,
        first_ns: u64,
    },
    NoteUnboundWitness {
        modules: Vec<ModuleKey>,
        first_ns: u64,
        reason: UnboundReason,
        entries: u64,
        /// The row's unidentified image, when the stager knows it.
        /// `None` never inserts (test-direct staging, and the
        /// `no_mapping_edge` path whose caller is known).
        image: Option<UnboundImage>,
    },
    /// Further calls of an image that a `NoteUnboundWitness` told of.
    NoteLaterUnidentifiedCalls {
        module: ModuleKey,
        cookie: DomainCookie,
        calls: u64,
    },
    NoteUnresolvedWitness,
    NoteUseBeforeAdmission {
        caller: CallerId,
        /// `None`: every edge of the caller.
        module: Option<ModuleKey>,
        /// `UseBeforeAdmission`, or `Loss` for a row lifecycle loss left
        /// unbound.
        reason: UnknownReason,
    },
    NoteWitnessCensus {
        census: BindingCensus,
    },
    NoteCoverage {
        caller: CallerId,
        module: ModuleKey,
        note: CoverageNote,
    },
    NoteCountedUse {
        /// The counter it was read from. Different ones add up.
        counter: Option<CounterKey>,
        caller: CallerId,
        module: ModuleKey,
        /// The pair's absolute saturating lower bound (never a delta:
        /// several reads stage before one commit, so only the maximum
        /// is sound) — or, when `base` is nonzero, growth past that
        /// accounted base. Growth stagings accumulate by covered
        /// segment, so restages never double-count and disjoint
        /// segments (a mid-publish rebase) never lose.
        count: u64,
        /// The pair's first record (`recorded_at_ns`) — or, for
        /// growth, the observing read (growth never inherits the
        /// pair's backdated first sight).
        first_ns: u64,
        /// The read that observed `count` (`rows_read_ns`): pass
        /// resolution, never a BPF timestamp.
        last_ns: u64,
        /// The accounted absolute the count rebases past (round 4,
        /// re-place): nonzero growth accumulates onto the edge instead
        /// of installing absolute. 0 installs absolute (first sight).
        base: u64,
    },
    NotePendingCount {
        counter: Option<CounterKey>,
        /// The coordinator's opaque handle, echoed in the decision.
        pending_id: u64,
        caller: CallerId,
        /// Its process, for the gap of a refused count.
        pid: Option<u32>,
        /// The candidate modules (the witness's): placement resolves at
        /// publication, alongside the witness, against the mappings this
        /// same publication commits.
        modules: Vec<ModuleKey>,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        /// The read that observed `base` (round 4, window anchor): a
        /// placement windows its coverage from there.
        since_ns: u64,
        /// The accounted absolute the count rebases past (0 for a
        /// first-sight pair): a nonzero base marks a re-resolved pair,
        /// whose rejection the publication discloses (F3-02) and whose
        /// placement accumulates by segment.
        base: u64,
    },
    NotePairsUncounted {
        reason: Arc<str>,
        at_ns: u64,
    },
    NoteHealthRegression {
        subject: &'static str,
        reason: Arc<str>,
        at_ns: u64,
        detected_ns: u64,
        /// The producer may watch again from `detected_ns` on (a health
        /// rise); false when it never does (a sticky demotion, C5.2 D4).
        restartable: bool,
    },
    EndWatches {
        reason: Arc<str>,
        at_ns: u64,
    },
    RetireCaller {
        caller: CallerId,
        reason: String,
        at_ns: u64,
    },
    NoteModuleAbsent {
        absent: ProvenAbsent,
        at_ns: u64,
    },
    NoteMemberUnscanned {
        caller: CallerId,
    },
    RecordGap {
        gap: RegistryGap,
        /// `terminal_phase` captured at stage time: a gap staged before
        /// the stop keeps the plain bound even when its publication lands
        /// after the phase flips, so a staged per-drain flood can never
        /// consume the stop-time headroom.
        terminal: bool,
        /// A terminal INFO aggregate (cut, run total, deferred fold):
        /// retained from the dedicated aggregate headroom above the
        /// shared stop-time reserve, never crowded out by it.
        aggregate: bool,
        /// How many occurrences this one staging records (at least
        /// one): the row's repeat count grows by exactly this many.
        repeats: u64,
    },
    /// One typed non-loss row, retained under the ordinary gap bound.
    RecordNote {
        gap: RegistryGap,
        kind: NoteKind,
        terminal: bool,
    },
    /// Reclassify one retained row (exact identity); a row that is not
    /// retained (never recorded, or suppressed) is left as it is.
    ClassifyGap {
        gap: RegistryGap,
        class: GapClass,
    },
    RecordKeyedGap {
        /// The module key, resolved to an ID at apply time — after the
        /// publication's mappings commit (F3-04).
        key: ModuleKey,
        caller: Option<CallerId>,
        pid: Option<u32>,
        subject: String,
        reason: String,
        budget: Option<BudgetRefusal>,
        /// `terminal_phase` captured at stage time (see `RecordGap`).
        terminal: bool,
    },
    RecordAggregatedUnrouted {
        /// One drain's shed calls for an aggregated per-drain
        /// unrouted subject: summed into the (subject, bindings)
        /// accumulator at apply time; the settle disclosure
        /// retains one row per key, never one row per drain.
        subject: String,
        total: u64,
        labels: Vec<(String, u64)>,
        bindings: usize,
    },
    RecordAggregatedExhaustion {
        /// One staging's holder-scan pool refusals: the deferred-scan
        /// count and that staging's largest attempted total,
        /// summed into the lane-wide accumulator at apply time; the
        /// settle disclosure retains one row, never one row per
        /// attempted total.
        deferrals: u64,
        max_attempted: u64,
        limit: u64,
    },
    /// Disclose every settled aggregate: drains the unrouted,
    /// exhaustion, demoted-placement and INFO-lane accumulators
    /// and retains one immutable row per entry. Staged once at
    /// settle (the coordinator Finish arm); a repeat finds empty
    /// accumulators and retains nothing.
    DiscloseSettledAggregates,
    RecordAggregatedShed {
        /// One stage's shed interests for an aggregated shed subject:
        /// summed into the (subject, class) accumulator at apply
        /// time, never one row per stage; the settle disclosure
        /// retains one immutable row per key. `None` files a loss
        /// (refusals); `Some(kind)` files a note (stale interests).
        subject: String,
        total: u64,
        note: Option<NoteKind>,
    },
}

/// A publication is applied but its original frame has not finished. This
/// refusal carries no evidence and permits neither replay nor acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JointPublicationPending;
