//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// Subject of the row that names one process with unrouted calls.
pub(crate) const UNROUTED_CALLER_SUBJECT: &str = "calls without a proven provider load";

/// Subject of the row that names one process and the calls that are counted
/// for it, but whose key details are gone.
pub(crate) const CALLS_WITHOUT_DETAILS_SUBJECT: &str = "calls counted without key details";

/// Processes that get a row of their own for one cause. The calls of the
/// others share one row, so the rows of a stop always find room.
const MAX_LOST_CALL_ROWS_PER_CAUSE: usize = 64;

/// Why calls of a known process have no key details.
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
}

impl CallLoss {
    pub(crate) const fn subject(self) -> &'static str {
        match self {
            Self::Unrouted => UNROUTED_CALLER_SUBJECT,
            _ => CALLS_WITHOUT_DETAILS_SUBJECT,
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
        }
    }
}

/// The lost calls of one cause: by process and provider, with the pid of the
/// process, and the calls of the processes past the bound.
#[derive(Default)]
pub(crate) struct LostCalls {
    named: BTreeMap<(CallerId, Option<ModuleId>), (Option<u32>, u64)>,
    further: u64,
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
        /// Aggregated unproven-seed exclusions by (module, subject):
        /// repeated weak-evidence single-call exclusions sum here instead
        /// of one row per caller. Bounded by distinct (module, subject)
        /// pairs (few modules, one subject).
        unproven_seed_excluded_aggregates: BTreeMap<(ModuleKey, &'static str), UnprovenSeedAggregate>,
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
            unproven_seed_excluded_aggregates: BTreeMap::new(),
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

    /// Stage one drain's shed calls for an aggregated per-drain
    /// unrouted subject (`semantic calls unrouted` or `semantic
    /// calls unrouted from other callers`). Drains sharing
    /// (subject, bindings) sum into the accumulator at apply time
    /// (nothing retains mid-run); the settle disclosure retains
    /// one counted row per key. The row is lane-wide (caller,
    /// module, pid and budget are always none for these subjects).
    /// Totals and per-label counts saturate; the formatted reason
    /// keeps the exact single-drain template so oracles parsing
    /// `{total} calls shed without a route ({labels}) ...` read
    /// the sum.
    pub(crate) fn record_aggregated_unrouted(
        &mut self,
        subject: String,
        total: u64,
        labels: Vec<(String, u64)>,
        bindings: usize,
    ) {
        self.intake.stage(Mutation::RecordAggregatedUnrouted {
            subject,
            total,
            labels,
            bindings,
        });
    }

    /// THE account of calls of a known process that have no key details:
    /// one row for each cause, process and provider, written when the run
    /// ends. A call belongs here once, under the first cause. A call on its
    /// way to its provider instance carries that cause itself
    /// ([`instance_input::AdmittedInstanceCall::lose_details`]) and is
    /// counted when it is applied; calls that already wait at an instance
    /// carry none and are counted when their queue is given up.
    pub(crate) fn count_lost_calls(
        &mut self,
        caller: CallerId,
        module: Option<ModuleId>,
        calls: u64,
        why: CallLoss,
    ) {
        if calls == 0 {
            return;
        }
        let lost = self.gap_log.lost_calls.entry(why).or_default();
        let key = (caller, module);
        let total =
            if lost.named.len() < MAX_LOST_CALL_ROWS_PER_CAUSE || lost.named.contains_key(&key) {
                &mut lost.named.entry(key).or_insert((None, 0)).1
            } else {
                &mut lost.further
            };
        *total = total.saturating_add(calls);
    }

    /// The account above as it stands: caller, calls and why, without the
    /// unrouted ones.
    #[cfg(test)]
    pub(crate) fn calls_without_details_for_test(&self) -> Vec<(CallerId, u64, &'static str)> {
        let lost = self.gap_log.lost_calls.iter();
        lost.filter(|(why, _)| **why != CallLoss::Unrouted)
            .flat_map(|(why, lost)| {
                let rows = lost.named.iter();
                rows.map(|((caller, _), (_, calls))| (*caller, *calls, why.reason()))
            })
            .collect()
    }

    /// Fill in the pids of the rows above before they are written.
    pub(crate) fn name_lost_calls(&mut self, pid_of: impl Fn(CallerId) -> Option<u32>) {
        for lost in self.gap_log.lost_calls.values_mut() {
            for ((caller, _), (pid, _)) in &mut lost.named {
                *pid = pid.or_else(|| pid_of(*caller));
            }
        }
    }

    /// The caller's record goes: its rows above keep the pid.
    pub(crate) fn keep_pid_of_folded_caller(&mut self, caller: CallerId, pid: u32) {
        for lost in self.gap_log.lost_calls.values_mut() {
            for (_, (named, _)) in lost
                .named
                .range_mut((caller, None)..)
                .take_while(|((of, _), _)| *of == caller)
            {
                *named = Some(pid);
            }
        }
    }

    /// Stage one staging's holder-scan pool refusals for the
    /// lane-wide exhaustion aggregate: stagings sharing the condition
    /// sum into the accumulator at apply time (nothing retains
    /// mid-run); the settle disclosure retains one counted row,
    /// never one row per attempted total. The row keeps repeats 1
    /// (consumers multiply count by repeats, so a summed row must
    /// not count stagings there); the deferred-scan count and the
    /// largest attempted total ride the reason and the budget
    /// payload.
    pub(crate) fn record_aggregated_exhaustion(
        &mut self,
        deferrals: u64,
        max_attempted: u64,
        limit: u64,
    ) {
        self.intake.stage(Mutation::RecordAggregatedExhaustion {
            deferrals,
            max_attempted,
            limit,
        });
    }

    /// Note one degraded-INFO-lane receipt: the first reported
    /// startup cause wins and downgraded endpoints sum into the
    /// lane pending state; the settle disclosure retains one row.
    /// Counts alone open the entry, so a count-only receipt never
    /// drops its count for want of a cause yet. Plain accumulator
    /// fields (no rows touched), so receipts note directly instead
    /// of staging.
    pub(crate) fn note_info_lane_receipt(&mut self, cause: Option<String>, downgraded: u64) {
        if self.gap_log.info_lane_pending.is_none() && (cause.is_some() || downgraded > 0) {
            self.gap_log.info_lane_pending = Some(InfoLanePending {
                cause: None,
                downgraded: 0,
            });
        }
        if let Some(pending) = self.gap_log.info_lane_pending.as_mut() {
            if pending.cause.is_none() {
                pending.cause = cause;
            }
            pending.downgraded = pending.downgraded.saturating_add(downgraded);
        }
    }

    /// Typed pending-aggregate loss count for live presentation:
    /// accumulator entries awaiting settle disclosure (shed loss
    /// keys, unrouted keys, the exhaustion condition, demoted keys,
    /// unproven-seed keys, the INFO lane). Coverage reads this
    /// instead of waiting for
    /// rows, so a mid-run view with known-but-undisclosed loss
    /// reports partial without publishing a mutable gap identity.
    /// Shed note keys never count here: notes are not loss.
    pub(crate) fn pending_aggregate_loss(&self) -> u64 {
        #[cfg(test)]
        self.note_registry_visits(self.gap_log.shed_aggregates.len());
        self.gap_log
            .shed_aggregates
            .keys()
            .filter(|(_, note)| note.is_none())
            .count() as u64
            + self.gap_log.unrouted_aggregates.len() as u64
            + self
                .gap_log
                .lost_calls
                .iter()
                // The unrouted total above has these already.
                .filter(|(why, _)| **why != CallLoss::Unrouted)
                .map(|(_, lost)| lost.named.len() as u64 + u64::from(lost.further != 0))
                .sum::<u64>()
            + u64::from(self.gap_log.exhaustion_aggregate.is_some())
            + self.gap_log.demoted_placed_aggregates.len() as u64
            + self.gap_log.unproven_seed_excluded_aggregates.len() as u64
            + u64::from(self.gap_log.info_lane_pending.is_some())
    }

    /// Whether shed note filings await settle disclosure: notes are
    /// not loss, so they never count toward
    /// [`pending_aggregate_loss`](Self::pending_aggregate_loss), but
    /// a note-only run must still stage the disclosure or the note
    /// row would never retain.
    pub(super) fn shed_notes_pending(&self) -> bool {
        #[cfg(test)]
        self.note_registry_visits(self.gap_log.shed_aggregates.len());
        self.gap_log
            .shed_aggregates
            .keys()
            .any(|(_, note)| note.is_some())
    }

    /// Stage the settle disclosure: the ONE emitter for every
    /// aggregated gap (shed, unrouted, exhaustion,
    /// demoted-placement, unproven-seed, INFO lane). Applying it
    /// drains the
    /// accumulators and retains one immutable row per entry with its
    /// final count. Returns whether anything staged (callers commit
    /// only then; the budgeted retain can still suppress under a
    /// filled reserve, counted like any terminal row); a repeat
    /// finds empty accumulators and stages nothing. A note-only shed
    /// still stages: the note row must retain too.
    pub(crate) fn stage_settled_aggregates(&mut self) -> bool {
        if self.pending_aggregate_loss() == 0 && !self.shed_notes_pending() {
            return false;
        }
        self.intake.stage(Mutation::DiscloseSettledAggregates);
        true
    }

    /// Test-only: unrouted accumulator keys awaiting settle
    /// disclosure. Reconciliation twins add these to retained rows
    /// so mid-run sheds prove disclosed-or-pending without
    /// disturbing the accumulators.
    #[cfg(test)]
    pub(crate) fn unrouted_pending_entries_for_test(&self) -> usize {
        self.gap_log.unrouted_aggregates.len()
    }

    /// Test-only fail-closed gate: every retained-row reader of
    /// aggregate unrouted sheds calls this before scanning rows. It
    /// panics while accumulators hold undisclosed counts, so an
    /// early (pre-settle) row read — presence or absence — fails
    /// loudly instead of silently seeing zero. Mid-run readers use
    /// explicit pending counts instead and never call this.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_no_pending_unrouted_for_test(&self) {
        assert!(
            self.unrouted_pending_entries_for_test() == 0,
            "unsettled unrouted aggregates: settle before reading rows in tests"
        );
    }

    /// Test-only settled row view: every retained gap, panicking
    /// while unrouted accumulators hold undisclosed counts. Test
    /// oracles (exact presence/absence/population/no-change over
    /// retained rows) read through this, never raw [`Self::gaps`],
    /// so post-settle accumulation is caught at scan time rather
    /// than trusted from an earlier settle. Intentional mid-run
    /// diagnostics keep raw `gaps()` with an explicit pending
    /// account and a sweep allowlist entry naming why.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn settled_gaps_for_test(&self) -> &[RegistryGap] {
        self.assert_no_pending_unrouted_for_test();
        self.gaps()
    }

    /// Stage one stage's shed interests for an aggregated shed
    /// subject: stages sharing a (subject, class) key sum into the
    /// accumulator at apply time (nothing retains mid-run), never one
    /// row per stage; the settle disclosure retains one counted row
    /// per key. `None` files the loss row (refusals); `Some(kind)`
    /// files the note row (stale interests). The row keeps repeats 1
    /// (consumers multiply count by repeats, so a summed row must not
    /// count stagings there); the summed total rides the reason.
    pub(crate) fn record_aggregated_shed(
        &mut self,
        subject: String,
        total: u64,
        note: Option<NoteKind>,
    ) {
        self.intake.stage(Mutation::RecordAggregatedShed {
            subject,
            total,
            note,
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
                    | Mutation::ObserveEntries { .. }
                    | Mutation::SetInFlight { .. }
                    | Mutation::ObserveSemantic { .. }
                    | Mutation::NoteSemanticLoss { .. }
                    | Mutation::NoteRefreshLoss { .. }
                    | Mutation::NoteCountedLoss
                    | Mutation::NoteCountedPidExit
                    | Mutation::NoteCountedUntil { .. }
                    | Mutation::NoteWitness { .. }
                    | Mutation::NoteBoundWitness { .. }
                    | Mutation::NoteUnprovenSeedExcluded { .. }
                    | Mutation::NoteUnboundWitness { .. }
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

    /// Sum one drain's shed calls into the (subject, bindings)
    /// unrouted accumulator. Nothing retains mid-run; the settle
    /// disclosure retains one immutable row per key.
    pub(super) fn push_aggregated_unrouted(
        &mut self,
        subject: String,
        total: u64,
        labels: Vec<(String, u64)>,
        bindings: usize,
    ) {
        let aggregate = self
            .gap_log
            .unrouted_aggregates
            .entry((subject, bindings))
            .or_insert_with(|| UnroutedAggregate {
                total: 0,
                labels: BTreeMap::new(),
            });
        aggregate.total = aggregate.total.saturating_add(total);
        for (label, count) in labels {
            let entry = aggregate.labels.entry(label).or_insert(0);
            *entry = entry.saturating_add(count);
        }
    }

    /// Sum one staging's pool refusals into the lane-wide
    /// exhaustion accumulator: sums deferred scans and keeps the
    /// largest attempted total and limit. Nothing retains
    /// mid-run; the settle disclosure retains one immutable row.
    pub(super) fn push_aggregated_exhaustion(
        &mut self,
        deferrals: u64,
        max_attempted: u64,
        limit: u64,
    ) {
        let aggregate = self
            .gap_log
            .exhaustion_aggregate
            .get_or_insert(ExhaustionAggregate {
                deferrals: 0,
                max_attempted: 0,
                limit: 0,
            });
        aggregate.deferrals = aggregate.deferrals.saturating_add(deferrals);
        aggregate.max_attempted = aggregate.max_attempted.max(max_attempted);
        aggregate.limit = aggregate.limit.max(limit);
    }

    /// THE emitter for every aggregated gap: drains the shed,
    /// unrouted, exhaustion, demoted-placement, unproven-seed and
    /// INFO-lane accumulators and retains one immutable row per
    /// entry with its
    /// final count, in fixed key order. Rows are terminal (stop-time
    /// reserve); the INFO row keeps the dedicated aggregate
    /// headroom it has always used. Draining makes a repeat
    /// disclosure a silent no-op.
    pub(super) fn disclose_settled_aggregates(&mut self) {
        #[cfg(test)]
        self.note_registry_visits(self.gap_log.shed_aggregates.len());
        for ((subject, note), aggregate) in std::mem::take(&mut self.gap_log.shed_aggregates) {
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.clone(),
                reason: aggregated_shed_reason(&subject, aggregate.total),
                budget: None,
                units: None,
            };
            let class = match note {
                Some(kind) => GapClass::Note(kind),
                None => GapClass::Loss,
            };
            self.push_gap_classified(gap, true, false, class);
        }
        #[cfg(test)]
        self.note_registry_visits(self.gap_log.unrouted_aggregates.len());
        for ((subject, bindings), aggregate) in
            std::mem::take(&mut self.gap_log.unrouted_aggregates)
        {
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.clone(),
                reason: aggregated_unrouted_reason(
                    &subject,
                    aggregate.total,
                    &aggregate.labels,
                    bindings,
                ),
                budget: None,
                units: None,
            };
            self.push_gap_as(gap, true, false);
        }
        for (why, lost) in std::mem::take(&mut self.gap_log.lost_calls) {
            let named = lost.named.into_iter();
            let rows = named
                .map(|((caller, module), (pid, calls))| (Some(caller), module, pid, calls, ""))
                .chain((lost.further != 0).then_some((
                    None,
                    None,
                    None,
                    lost.further,
                    " of further processes",
                )));
            for (caller, module, pid, calls, whose) in rows {
                let gap = RegistryGap {
                    caller,
                    module,
                    pid,
                    subject: why.subject().into(),
                    reason: format!("{calls} calls{whose}: {}", why.reason()),
                    budget: None,
                    units: None,
                };
                self.push_gap_as(gap, true, false);
            }
        }
        if let Some(aggregate) = self.gap_log.exhaustion_aggregate.take() {
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: String::from(HOLDER_SCAN_POOL_EXHAUSTED_SUBJECT),
                reason: aggregated_exhaustion_reason(aggregate.deferrals, aggregate.max_attempted),
                budget: Some(BudgetRefusal {
                    resource: "holder_scan_units",
                    limit: aggregate.limit as usize,
                    requested: aggregate.max_attempted as usize,
                }),
                units: None,
            };
            self.push_gap_as(gap, true, false);
        }
        #[cfg(test)]
        self.note_registry_visits(self.gap_log.demoted_placed_aggregates.len());
        for ((key, subject), aggregate) in
            std::mem::take(&mut self.gap_log.demoted_placed_aggregates)
        {
            let gap = RegistryGap {
                caller: None,
                module: aggregate.module,
                pid: None,
                subject: subject.to_string(),
                reason: with_key(
                    demoted_placed_reason(aggregate.placements),
                    aggregate.module,
                    &key,
                ),
                budget: None,
                units: None,
            };
            self.push_gap_as(gap, true, false);
        }
        #[cfg(test)]
        self.note_registry_visits(self.gap_log.unproven_seed_excluded_aggregates.len());
        for ((key, subject), aggregate) in
            std::mem::take(&mut self.gap_log.unproven_seed_excluded_aggregates)
        {
            // A module-less aggregate (single candidate, never
            // acquired an ID) renders the candidate wording, never
            // the "this module's count" template; the key suffix
            // still names the exact candidate.
            let reason = if aggregate.module.is_none() {
                unproven_seed_excluded_ambiguous_reason(aggregate.exclusions, 1)
            } else {
                unproven_seed_excluded_reason(aggregate.exclusions)
            };
            let gap = RegistryGap {
                caller: None,
                module: aggregate.module,
                pid: None,
                subject: subject.to_string(),
                reason: with_key(reason, aggregate.module, &key),
                budget: None,
                units: None,
            };
            self.push_gap_as(gap, true, false);
        }
        if let Some(pending) = self.gap_log.info_lane_pending.take() {
            // Counts alone open the entry, so a cause may never have
            // arrived: mark that narrow case explicitly rather than
            // dropping the counts or inventing a cause.
            let cause = pending.cause.as_deref().unwrap_or("cause not reported");
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: String::from("provider info"),
                reason: format!(
                    "provider info unavailable: {cause}; {} info endpoint(s) kept usage entries only",
                    pending.downgraded
                ),
                budget: None,
                units: None,
            };
            self.push_gap_as(gap, true, true);
        }
    }

    /// Sum one stage's shed interests into the (subject, class)
    /// accumulator. Nothing retains mid-run; the settle disclosure
    /// retains one immutable row per key. The row keeps `repeats` 1
    /// (consumers multiply count by repeats, so a summed row must
    /// not count stagings there); the summed total rides the reason.
    /// A suppressed aggregate counts once per (subject, class) at
    /// disclosure, never once per merged filing, in its own counter
    /// (losses in `gaps_suppressed`, notes in `notes_suppressed`).
    pub(super) fn push_aggregated_shed(
        &mut self,
        subject: String,
        total: u64,
        note: Option<NoteKind>,
    ) {
        let aggregate = self
            .gap_log
            .shed_aggregates
            .entry((subject, note))
            .or_insert_with(|| ShedAggregate { total: 0 });
        aggregate.total = aggregate.total.saturating_add(total);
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
    /// Merge one demoted placement into the (module, subject) counted
    /// row: the first placement retains one module-level row, later
    /// placements rewrite it in place with the new placement count.
    /// The row keeps `repeats` 1 (consumers multiply count by
    /// repeats, so a summed row must not count placements there). A
    /// suppressed aggregate counts once per (module, subject), never
    /// once per merged placement.
    /// Count one demoted placement into the (module, subject)
    /// accumulator, keeping the module resolved at the first
    /// placement. Nothing retains mid-run; the settle disclosure
    /// retains one immutable row per key.
    pub(super) fn push_demoted_placed(&mut self, key: &ModuleKey, module: Option<ModuleId>) {
        let aggregate = self
            .gap_log
            .demoted_placed_aggregates
            .entry((key.clone(), DEMOTED_COUNT_PLACED))
            .or_insert(DemotedPlacedAggregate {
                placements: 0,
                module: None,
            });
        aggregate.placements = aggregate.placements.saturating_add(1);
        if aggregate.module.is_none() {
            aggregate.module = module;
        }
    }

    /// Count one unproven-seed exclusion into the (module, subject)
    /// accumulator, keeping the module resolved at the first
    /// exclusion. Nothing retains mid-run; the settle disclosure
    /// retains one immutable row per key. Crate-visible: the bind
    /// site lives in the coordinator, not the registry.
    pub(crate) fn push_unproven_seed_excluded(
        &mut self,
        key: &ModuleKey,
        module: Option<ModuleId>,
    ) {
        let aggregate = self
            .gap_log
            .unproven_seed_excluded_aggregates
            .entry((key.clone(), UNPROVEN_SETUP_SEED_EXCLUDED))
            .or_insert(UnprovenSeedAggregate {
                exclusions: 0,
                module: None,
            });
        aggregate.exclusions = aggregate.exclusions.saturating_add(1);
        if aggregate.module.is_none() {
            aggregate.module = module;
        }
    }
}

impl CallerRegistry {
    /// Why edges no producer covered read unknown. The scan lane leaves
    /// `ScanOnly`; the native lane (Task 6 C5) sets `NotAttached`. This
    /// only names the reason — it never makes a zero read observed.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 native lane.
    pub(crate) fn set_uncovered_reason(&mut self, reason: UnknownReason) {
        self.gap_log.uncovered_reason = reason;
    }
}
