//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

mod settled_rows;

/// Subject of the row that names one process with unrouted calls.
pub(crate) const UNROUTED_CALLER_SUBJECT: &str = "calls without a proven provider load";

/// Subject of the row that names one process and the calls that are counted
/// for it, but whose key details are gone.
pub(crate) const CALLS_WITHOUT_DETAILS_SUBJECT: &str = "calls counted without key details";

/// Subject of the row that names one process and the calls that reached the
/// recorder of key operations, but none of its rows.
pub(crate) const CALLS_WITHOUT_ROW_SUBJECT: &str = "calls missing from the key operations";

/// Processes that get a row of their own for one cause. The calls of the
/// others share one row, so the rows of a stop always find room.
const MAX_LOST_CALL_ROWS_PER_CAUSE: usize = 64;

/// Why calls of a known process have no key details, or no row at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CallLoss {
    /// Which load of the provider they used was not proven.
    Unrouted,
    /// The state of the process could not be read in time for them.
    ReceiptCut,
    /// The birth of the process was given up, its checks ran out of time.
    BirthNotChecked,
    /// The provider instance was retired before they were applied.
    InstanceRetired,
    /// They waited for a proof that was refused.
    ProofFailed,
    /// The key history they belong to had ended before them.
    HistoryEnded,
    /// The commit that held them was given up.
    CommitGivenUp,
    /// Their provider instance was never taken in.
    InstanceRefused,
    /// Their record could not be matched to the process and its provider.
    RecordRefused,
    /// The function they called is not one that key operations can use.
    FunctionNotUsable,
    /// More calls came in one step than it takes.
    PastLimit,
}

impl CallLoss {
    pub(crate) const fn subject(self) -> &'static str {
        match self {
            Self::Unrouted => UNROUTED_CALLER_SUBJECT,
            Self::InstanceRefused
            | Self::RecordRefused
            | Self::FunctionNotUsable
            | Self::PastLimit => CALLS_WITHOUT_ROW_SUBJECT,
            Self::ReceiptCut
            | Self::BirthNotChecked
            | Self::InstanceRetired
            | Self::ProofFailed
            | Self::HistoryEnded
            | Self::CommitGivenUp => CALLS_WITHOUT_DETAILS_SUBJECT,
        }
    }

    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Unrouted => "no scan proved the provider load they used",
            Self::ReceiptCut => "the check of the process for them was cut short",
            Self::BirthNotChecked => {
                "the check of the process was cut short too often; its later calls have no key \
                 details either"
            }
            Self::InstanceRetired => "their provider instance was already retired",
            Self::ProofFailed => "the proof of their key history failed",
            Self::HistoryEnded => "the key history of their process had already ended",
            Self::CommitGivenUp => "the commit that held them was given up",
            Self::InstanceRefused => "the provider load they used could not be confirmed in time",
            Self::RecordRefused => "they could not be matched to the process and its provider",
            Self::FunctionNotUsable => {
                "the function they called could not be matched to a key operation"
            }
            Self::PastLimit => "more calls came at once than one step takes",
        }
    }
}

/// The lost calls of one cause: by process and provider, with the pid of the
/// process, the calls of the processes past the bound, and those of processes
/// that were not known.
#[derive(Default)]
pub(crate) struct LostCalls {
    named: BTreeMap<(CallerId, Option<ModuleId>), (Option<u32>, u64)>,
    further: u64,
    unknown: u64,
}

owned_state! {
    /// The run's retained gap rows and their aggregates.
    pub(crate) struct GapLog {
        gaps: Vec<RegistryGap>,
        /// Parallel to `gaps`: how many times each retained gap was recorded
        /// this run (>= 1).
        gap_repeats: Vec<u64>,
        /// Parallel to `gaps`: each retained row's verdict class.
        gap_classes: Vec<GapClass>,
        /// Distinct typed notes past the gap bound: counted apart from
        /// `gaps_suppressed`, because a suppressed note records no loss.
        notes_suppressed: u64,
        /// Retained gap -> its index in `gaps`: the run-wide dedupe key.
        gap_index: HashMap<RegistryGap, usize>,
        /// Distinct gaps already counted as suppressed (bounded by
        /// `MAX_SUPPRESSED_GAP_MEMORY`), so a suppressed gap that recurs every
        /// pass is counted once. Each fingerprint remembers whether it was
        /// suppressed as a loss: the memory is keyed by identity alone, so a
        /// repeat with the other class would count in neither counter, and
        /// debug builds assert no identity is ever suppressed as both a
        /// note and a loss (no such identity exists today).
        suppressed_seen: HashMap<u64, bool>,
        /// Randomly keyed, so a target cannot steer fingerprint collisions.
        suppressed_hasher: std::hash::RandomState,
        gaps_suppressed: u64,
        /// Run-wide EVENTS loss, or an unreadable loss counter, was
        /// recorded. Kept apart from `gaps`, which may refuse its row.
        events_lossy: bool,
        /// Settled-aggregate accumulators (shed disclosures by
        /// (subject, note-kind), unrouted sheds by (subject, bindings),
        /// the lane-wide exhaustion condition, demoted placements by
        /// (module, subject), the degraded INFO lane): filings, drains,
        /// placements and receipts sum here across the run and the
        /// settle disclosure retains one immutable row per entry.
        /// Nothing retains mid-run, so a published aggregate row is never
        /// rewritten. Bounded by distinct keys (three shed subjects, two
        /// unrouted subjects, one exhaustion condition, few modules, one
        /// lane condition).
        unrouted_aggregates: BTreeMap<(String, usize), UnroutedAggregate>,
        /// The calls of known processes that have no key details, each once
        /// (see [`CallerRegistry::count_lost_calls`]). Kept here from the
        /// moment of the loss, so no way out of a commit can leave them
        /// untold.
        lost_calls: BTreeMap<CallLoss, LostCalls>,
        /// Shed-disclosure aggregates by (subject, note-kind): repeated
        /// per-stage filings sum here across the run and the settle
        /// disclosure retains one immutable row per key instead of one
        /// row per stage against `--max-gaps`. Nothing retains mid-run,
        /// so a published aggregate row is never rewritten. Key order
        /// (BTreeMap) keeps the disclosure order deterministic.
        shed_aggregates: BTreeMap<(String, Option<NoteKind>), ShedAggregate>,
        /// Terminal INFO aggregates retained: counted separately from
        /// ordinary gaps, so either stage order preserves both budgets —
        /// early aggregates never consume the shared stop-time reserve a
        /// late ordinary diagnostic needs, and ordinary rows never consume
        /// the dedicated aggregate headroom.
        terminal_aggregate_retained: usize,
        /// The one lane-wide exhaustion aggregate, if any staging filed
        /// it yet.
        exhaustion_aggregate: Option<ExhaustionAggregate>,
        /// Aggregated demoted-placement markers by (module, subject):
        /// repeated placements sum here instead of one row per caller.
        /// Bounded by distinct (module, subject) pairs (few modules,
        /// one subject).
        demoted_placed_aggregates: BTreeMap<(ModuleKey, &'static str), DemotedPlacedAggregate>,
        /// The degraded INFO lane's settled state, if any receipt
        /// filed it yet.
        info_lane_pending: Option<InfoLanePending>,
        /// Terminal/stop-time phase: set once the lane stops. Gaps staged
        /// from now on carry the terminal flag and may use the headroom
        /// above the bound; gaps staged before it keep the plain bound
        /// even when their publication lands after the flip.
        terminal_phase: bool,
        /// Why an edge no producer covered reads unknown: `ScanOnly` until a
        /// native usage producer runs (Task 6 C5 sets `NotAttached`).
        uncovered_reason: UnknownReason,
    }
}

impl GapLog {
    pub(crate) fn new() -> Self {
        Self {
            gaps: Vec::new(),
            gap_repeats: Vec::new(),
            gap_classes: Vec::new(),
            notes_suppressed: 0,
            gap_index: HashMap::new(),
            suppressed_seen: HashMap::new(),
            suppressed_hasher: std::hash::RandomState::new(),
            gaps_suppressed: 0,
            unrouted_aggregates: BTreeMap::new(),
            lost_calls: BTreeMap::new(),
            shed_aggregates: BTreeMap::new(),
            terminal_aggregate_retained: 0,
            exhaustion_aggregate: None,
            demoted_placed_aggregates: BTreeMap::new(),
            info_lane_pending: None,
            terminal_phase: false,
            uncovered_reason: UnknownReason::ScanOnly,
            events_lossy: false,
        }
    }

    pub(crate) fn rows(&self) -> &[RegistryGap] {
        &self.gaps
    }

    pub(crate) fn events_lossy(&self) -> bool {
        self.events_lossy
    }

    pub(crate) fn holds(&self, gap: &RegistryGap) -> bool {
        self.gap_index.contains_key(gap)
    }

    /// Give a retained row its settled class.
    pub(crate) fn classify(&mut self, gap: &RegistryGap, class: GapClass) {
        if let Some(&index) = self.gap_index.get(gap) {
            self.gap_classes[index] = class;
        }
    }

    fn note_delays(&mut self, counted: impl Fn(CallerId) -> bool) {
        use crate::discovery::engine::inventory_coordinator::{
            ACTIVATION_REFUSED_SUBJECT, ActivationDelay,
        };
        for (gap, class) in self.gaps.iter().zip(&mut self.gap_classes) {
            if *class != GapClass::Loss || gap.subject != ACTIVATION_REFUSED_SUBJECT {
                continue;
            }
            let delay = ActivationDelay::ALL
                .into_iter()
                .find(|delay| delay.reason() == gap.reason);
            if let Some(delay) = delay
                && gap.caller.is_some_and(&counted)
            {
                *class = GapClass::Note(delay.note());
            }
        }
    }

    /// Why an edge without a watch or a feed is unknown.
    pub(crate) fn uncovered_reason(&self) -> UnknownReason {
        self.uncovered_reason.clone()
    }

    /// Add one new row. A retained row's identity never changes after.
    fn retain_row(&mut self, gap: RegistryGap, class: GapClass, terminal_aggregate: bool) {
        self.gap_index.insert(gap.clone(), self.gaps.len());
        self.gaps.push(gap);
        self.gap_repeats.push(1);
        self.gap_classes.push(class);
        if terminal_aggregate {
            self.terminal_aggregate_retained = self.terminal_aggregate_retained.saturating_add(1);
        }
    }
}

impl CallerRegistry {
    /// Stage one module-absence observation: a pass over the live caller
    /// did not show the module. Only a complete scan ends the edge; an
    /// incomplete one marks it uncertain.
    pub(crate) fn note_absent(&mut self, absent: ProvenAbsent, at_ns: u64) {
        self.intake
            .stage(Mutation::NoteModuleAbsent { absent, at_ns });
    }

    /// Scripted [`Self::note_absent`].
    #[cfg(test)]
    pub(crate) fn note_module_absent(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        complete_scan: bool,
        at_ns: u64,
    ) {
        self.note_absent(ProvenAbsent::for_test(caller, module, complete_scan), at_ns);
    }

    /// Stage one unscanned-member observation: the member was not scanned
    /// this pass (cap, loss), so its mapped edges become uncertain —
    /// neither confirmed nor refuted.
    pub(crate) fn note_member_unscanned(&mut self, caller: CallerId) {
        self.intake.stage(Mutation::NoteMemberUnscanned { caller });
    }

    pub(crate) fn record_gap(&mut self, gap: RegistryGap) {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::note(format!(
            "gap {}: {}",
            gap.subject, gap.reason
        ));
        let terminal = self.gap_log.terminal_phase;
        self.intake.stage(Mutation::RecordGap {
            gap,
            terminal,
            aggregate: false,
            repeats: 1,
        });
    }

    /// Stage `repeats` occurrences of one gap in one staging (at
    /// least one): a counted condition that occurred many times in
    /// a pass discloses its exact count as the row's repeats without
    /// staging once per occurrence.
    pub(crate) fn record_gap_repeated(&mut self, gap: RegistryGap, repeats: u64) {
        let terminal = self.gap_log.terminal_phase;
        self.intake.stage(Mutation::RecordGap {
            gap,
            terminal,
            aggregate: false,
            repeats: repeats.max(1),
        });
    }

    /// One note from inside the application of a staged mutation: it is
    /// part of that mutation, not a further staged one.
    pub(in crate::discovery::caller_registry) fn apply_note_now(
        &mut self,
        gap: RegistryGap,
        kind: NoteKind,
    ) {
        let terminal = self.gap_log.terminal_phase;
        self.push_gap_classified(gap, terminal, false, GapClass::Note(kind));
    }

    /// Stage one typed non-loss row: it shares the gap bound and the
    /// run-wide dedupe, but renders as a note and never counts toward
    /// PARTIAL.
    pub(crate) fn record_note(&mut self, gap: RegistryGap, kind: NoteKind) {
        let terminal = self.gap_log.terminal_phase;
        self.intake.stage(Mutation::RecordNote {
            gap,
            kind,
            terminal,
        });
    }

    /// Stage, at the end of a capture that records no keys, the notes for the
    /// programs that the kernel never confirmed and that lost no call by it.
    pub(crate) fn note_counted_delays(&mut self) {
        self.intake.stage(Mutation::NoteCountedDelays);
    }

    /// A call that was not matched to its program stands in the report by its
    /// own row: an unmatched witness row of a library as "unidentified use"
    /// with its number, one that several or no libraries claim as a gap. The
    /// delay is a note only when there is no such row: every library of the
    /// program has counted calls that are all of its calls, none of them has
    /// unmatched use, and no witness row of the run went without a library.
    /// In every other case p11scope cannot tell, and the row stays a gap.
    pub(super) fn apply_counted_delays(&mut self) {
        let all_placed = self.witness.all_placed();
        let records = &self.records;
        self.gap_log.note_delays(|caller| {
            let mut edges = records
                .edges()
                .filter(|edge| edge.caller == caller)
                .peekable();
            all_placed
                && edges.peek().is_some()
                && edges.all(|edge| {
                    edge.entry_count > 0
                        && edge.coverage.counted_every_call()
                        && (records.module(edge.module))
                            .is_some_and(|module| module.unbound_use.is_none())
                })
        });
    }

    /// Stage one reclassification of a retained row (exact identity),
    /// applied in staging order after the rows staged before it.
    pub(crate) fn classify_gap(&mut self, gap: RegistryGap, class: GapClass) {
        self.intake.stage(Mutation::ClassifyGap { gap, class });
    }

    /// Stage one terminal INFO aggregate (spec §17.4): the cut, a run
    /// total, or the deferred-fold disclosure. Aggregates carry
    /// explicit terminal retention — they retain from the dedicated
    /// [`TERMINAL_AGGREGATE_HEADROOM`] above the shared stop-time
    /// reserve even when staged before the phase flips (the retained
    /// cooperative lane stages its cut and Finish before
    /// `on_lane_stopped`), so other stop-time gaps can never suppress
    /// them; at most six stage per run.
    pub(crate) fn record_terminal_aggregate(&mut self, gap: RegistryGap) {
        self.intake.stage(Mutation::RecordGap {
            gap,
            terminal: true,
            aggregate: true,
            repeats: 1,
        });
    }

    /// Enter the terminal/stop-time phase: gaps staged from now on
    /// carry the terminal flag and may use the [`TERMINAL_GAP_RESERVE`]
    /// headroom above the bound. Idempotent; the lane enters it when
    /// stopping, before staging any terminal disclosure (stop request
    /// first; the lane stop re-enters for bare stops).
    pub(crate) fn enter_terminal_phase(&mut self) {
        self.gap_log.terminal_phase = true;
    }

    /// Staged (subject, reason) gap pairs awaiting the next commit, in
    /// stage order. For twins whose disclosure cannot commit yet (an
    /// unfinished publication stands in front of it).
    #[cfg(test)]
    pub(crate) fn staged_scope_gaps_for_test(&self) -> Vec<(String, String)> {
        self.intake
            .staged()
            .iter()
            .filter_map(|staged| match staged {
                Mutation::RecordGap { gap, .. } => Some((gap.subject.clone(), gap.reason.clone())),
                _ => None,
            })
            .collect()
    }

    /// Staged gaps awaiting the next commit, in stage order, with their
    /// caller attribution: for twins that pin whom a disclosure names.
    #[cfg(test)]
    pub(crate) fn staged_gaps_for_test(&self) -> Vec<RegistryGap> {
        self.intake
            .staged()
            .iter()
            .filter_map(|staged| match staged {
                Mutation::RecordGap { gap, .. } => Some(gap.clone()),
                _ => None,
            })
            .collect()
    }

    /// Staged aggregated-shed filings awaiting the next commit, in
    /// stage order, as (subject, total, note-kind): for twins that pin
    /// what a disclosure stages before it applies.
    #[cfg(test)]
    pub(crate) fn staged_aggregated_shed_for_test(&self) -> Vec<(String, u64, Option<NoteKind>)> {
        self.intake
            .staged()
            .iter()
            .filter_map(|staged| match staged {
                Mutation::RecordAggregatedShed {
                    subject,
                    total,
                    note,
                } => Some((subject.clone(), *total, *note)),
                _ => None,
            })
            .collect()
    }

    /// Staged mutation count awaiting the next commit: for twins that
    /// pin what a commit would apply at a phase boundary.
    #[cfg(test)]
    pub(crate) fn staged_len_for_test(&self) -> usize {
        self.intake.staged().len()
    }

    /// Staged mutations that can reach `invalidate_instance` on the
    /// next commit (registration, call, loss, retirement and
    /// caller/module absence paths): the void-entry proof twins pin
    /// this at zero while a staged disposal pends. Conservative: some
    /// counted arms invalidate only on refusal sub-paths.
    #[cfg(test)]
    pub(crate) fn staged_instance_invalidations_for_test(&self) -> usize {
        self.intake
            .staged()
            .iter()
            .filter(|staged| {
                // Exhaustive: every `Mutation` arm names its verdict, so
                // a new variant fails to compile here until the twin's
                // conservative set is re-examined.
                match staged {
                    Mutation::NoteInstance(_)
                    | Mutation::ObserveInstanceSemantic(_)
                    | Mutation::InstanceSemanticLoss(_)
                    | Mutation::RetireInstance(_)
                    | Mutation::RetireCaller { .. }
                    | Mutation::NoteModuleAbsent { .. }
                    | Mutation::NoteMemberUnscanned { .. } => true,
                    Mutation::NoteMapping { .. }
                    | Mutation::ObserveSemantic { .. }
                    | Mutation::NoteSemanticLoss { .. }
                    | Mutation::NoteRefreshLoss { .. }
                    | Mutation::NoteCountedLoss
                    | Mutation::NoteCountedPidExit
                    | Mutation::NoteCountedUntil { .. }
                    | Mutation::NoteProbesAtSight { .. }
                    | Mutation::NoteBoundWitness { .. }
                    | Mutation::NoteUnboundWitness { .. }
                    | Mutation::NoteLaterUnidentifiedCalls { .. }
                    | Mutation::TakeBackUnidentifiedUse { .. }
                    | Mutation::NoteUnresolvedWitness
                    | Mutation::NoteUseBeforeAdmission { .. }
                    | Mutation::NoteWitnessCensus { .. }
                    | Mutation::NoteCoverage { .. }
                    | Mutation::NoteCountedUse { .. }
                    | Mutation::NotePendingCount { .. }
                    | Mutation::NotePairsUncounted { .. }
                    | Mutation::NoteHealthRegression { .. }
                    | Mutation::EndWatches { .. }
                    | Mutation::RecordGap { .. }
                    | Mutation::RecordKeyedGap { .. }
                    | Mutation::RecordNote { .. }
                    | Mutation::ClassifyGap { .. }
                    | Mutation::RecordAggregatedUnrouted { .. }
                    | Mutation::RecordAggregatedExhaustion { .. }
                    | Mutation::DiscloseSettledAggregates
                    | Mutation::NoteCountedDelays
                    | Mutation::RecordAggregatedShed { .. } => false,
                }
            })
            .count()
    }

    /// Staged pending counts awaiting the next commit, in stage order,
    /// as (pending id, rebased count, base): for twins that pin what a
    /// refresh stages past a revived base.
    #[cfg(test)]
    pub(crate) fn staged_pending_counts_for_test(&self) -> Vec<(u64, u64, u64)> {
        self.intake
            .staged()
            .iter()
            .filter_map(|staged| match staged {
                Mutation::NotePendingCount {
                    pending_id,
                    count,
                    base,
                    ..
                } => Some((*pending_id, *count, *base)),
                _ => None,
            })
            .collect()
    }

    /// Stage one gap for the module `key` names, resolving the ID at
    /// publication (F3-04): `record_gap` resolves eagerly against the
    /// committed snapshot, which misses a first-discovered module whose
    /// mapping stages in this same publication (receipts process
    /// pre-commit — scan → extend → commit) and would report its gap
    /// run-wide. This resolves at apply, after the publication's
    /// mappings commit; a module that never commits stays unattributed
    /// (genuinely unclaimable).
    pub(crate) fn record_gap_for_key(
        &mut self,
        caller: Option<CallerId>,
        key: ModuleKey,
        pid: Option<u32>,
        subject: String,
        reason: String,
        budget: Option<BudgetRefusal>,
    ) {
        let terminal = self.gap_log.terminal_phase;
        self.intake.stage(Mutation::RecordKeyedGap {
            key,
            caller,
            pid,
            subject,
            reason,
            budget,
            terminal,
        });
    }
}

impl CallerRegistry {
    /// Publish one gap generated while applying: it carries the live
    /// phase (staged gaps carry their flag captured at stage time).
    pub(super) fn push_gap(&mut self, gap: RegistryGap) {
        let terminal = self.gap_log.terminal_phase;
        self.push_gap_as(gap, terminal, false);
    }

    /// Publish one gap once per run. Identity is every published field
    /// (caller, module, pid, subject, reason, budget); gaps carry no
    /// time or pass-specific field, so none is excluded. A repeat of a
    /// retained gap bumps its `repeats` and consumes no `--max-gaps`
    /// budget; only a distinct gap past the bound is suppressed, and each
    /// distinct suppressed gap counts once. Suppressed gaps are
    /// remembered up to `MAX_SUPPRESSED_GAP_MEMORY` as 64-bit keyed-hash
    /// fingerprints of the identity fields (a collision, odds about
    /// 2^-40 at the bound, would under-count one gap); past that, a
    /// recurrence of an unremembered suppressed gap counts again (the
    /// counter then over-counts, never under-counts). In-run gaps keep
    /// the full `max_gaps` bound; terminal gaps (staged after
    /// `enter_terminal_phase`) may use [`TERMINAL_GAP_RESERVE`] headroom
    /// rows above it, so a per-drain flood can never crowd out the
    /// stop-time disclosures. Terminal INFO aggregates use a separate
    /// [`TERMINAL_AGGREGATE_HEADROOM`] count above the shared reserve,
    /// so either stage order preserves both budgets.
    pub(super) fn push_gap_as(&mut self, gap: RegistryGap, terminal: bool, aggregate: bool) {
        self.push_gap_classified(gap, terminal, aggregate, GapClass::Loss);
    }

    /// [`Self::push_gap_as`] for `repeats` occurrences staged at once:
    /// a retained row's repeat count grows by exactly `repeats`; a
    /// suppressed identity counts once, like any suppressed row.
    pub(super) fn push_gap_repeated(
        &mut self,
        gap: RegistryGap,
        terminal: bool,
        aggregate: bool,
        repeats: u64,
    ) {
        if repeats <= 1 {
            self.push_gap_as(gap, terminal, aggregate);
            return;
        }
        self.push_gap_as(gap.clone(), terminal, aggregate);
        if let Some(&index) = self.gap_log.gap_index.get(&gap) {
            self.gap_log.gap_repeats[index] =
                self.gap_log.gap_repeats[index].saturating_add(repeats - 1);
        }
    }

    /// [`Self::push_gap_as`] with the row's verdict class. A repeat
    /// re-raises the class: a loss recording of a row that resolved to a
    /// note (or a note recording of a cleared row) returns it to the
    /// incoming class, so a recurring condition is never hidden by an
    /// earlier resolution. A note never lowers a loss row. A distinct
    /// note past the bound counts in `notes_suppressed`, never in
    /// `gaps_suppressed`.
    pub(super) fn push_gap_classified(
        &mut self,
        gap: RegistryGap,
        terminal: bool,
        aggregate: bool,
        class: GapClass,
    ) {
        // Before the row can be refused: the fact outlives it.
        self.gap_log.events_lossy |= gap.subject == module_init::NATIVE_EVENTS_LOST
            || gap.subject == module_init::NATIVE_EVENTS_LOSS_UNKNOWN;
        if let Some(&index) = self.gap_log.gap_index.get(&gap) {
            self.gap_log.gap_repeats[index] = self.gap_log.gap_repeats[index].saturating_add(1);
            let held = self.gap_log.gap_classes[index];
            self.gap_log.gap_classes[index] = match (held, class) {
                (_, GapClass::Loss) => GapClass::Loss,
                (GapClass::Cleared, note) => note,
                // A later pass reached the withdrawn verdict again.
                (
                    GapClass::Note(NoteKind::CoverageSuperseded),
                    note @ GapClass::Note(NoteKind::AttributionComplete),
                ) => note,
                (held, _) => held,
            };
            return;
        }
        // Separate budgets: aggregates use only the dedicated
        // headroom count, ordinary rows use only the ordinary count
        // (total rows minus aggregates). Either stage order preserves
        // both: early aggregates never shrink the shared reserve, and
        // a filled shared reserve never shrinks the aggregate slots.
        let ordinary_retained = self
            .gap_log
            .gaps
            .len()
            .saturating_sub(self.gap_log.terminal_aggregate_retained);
        let retain = if aggregate && terminal {
            self.gap_log.terminal_aggregate_retained < TERMINAL_AGGREGATE_HEADROOM
        } else if terminal {
            ordinary_retained
                < self
                    .records
                    .limits()
                    .max_gaps
                    .saturating_add(TERMINAL_GAP_RESERVE)
        } else {
            ordinary_retained < self.records.limits().max_gaps
        };
        if !retain {
            let fingerprint = self.gap_log.suppressed_hasher.hash_one(&gap);
            let is_loss = class == GapClass::Loss;
            if let Some(&was_loss) = self.gap_log.suppressed_seen.get(&fingerprint) {
                debug_assert_eq!(
                    was_loss, is_loss,
                    "a gap identity suppressed as both a note and a loss counts in neither \
                     counter: {gap:?}"
                );
                return;
            }
            if is_loss {
                self.gap_log.gaps_suppressed = self.gap_log.gaps_suppressed.saturating_add(1);
            } else {
                self.gap_log.notes_suppressed = self.gap_log.notes_suppressed.saturating_add(1);
            }
            if self.gap_log.suppressed_seen.len() < MAX_SUPPRESSED_GAP_MEMORY {
                self.gap_log.suppressed_seen.insert(fingerprint, is_loss);
            }
            return;
        }
        self.gap_log.retain_row(gap, class, aggregate && terminal);
    }
}

impl CallerRegistry {
    pub(crate) fn gaps(&self) -> &[RegistryGap] {
        &self.gap_log.gaps
    }

    /// Per-gap record counts, parallel to [`Self::gaps`]; each is >= 1.
    pub(crate) fn gap_repeats(&self) -> &[u64] {
        &self.gap_log.gap_repeats
    }

    pub(crate) fn gaps_suppressed(&self) -> u64 {
        self.gap_log.gaps_suppressed
    }

    /// Per-row verdict classes, parallel to [`Self::gaps`].
    pub(crate) fn gap_classes(&self) -> &[GapClass] {
        &self.gap_log.gap_classes
    }

    /// Distinct typed notes dropped past the gap bound (no loss).
    pub(crate) fn notes_suppressed(&self) -> u64 {
        self.gap_log.notes_suppressed
    }
}

impl CallerRegistry {
    /// Why edges no producer covered read unknown. The scan lane leaves
    /// `ScanOnly`; the native lane (Task 6 C5) sets `NotAttached`. This
    /// only names the reason — it never makes a zero read observed.
    pub(crate) fn set_uncovered_reason(&mut self, reason: UnknownReason) {
        self.gap_log.uncovered_reason = reason;
    }
}
