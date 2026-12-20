//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

impl CallerRegistry {
    /// Record a caller's first positively observed call instant for the
    /// demand-admission shield: only demand admission sets this, once
    /// the caller binds on its first call. Re-recording keeps the
    /// earliest instant (first wins); the shield compares, never clears.
    pub(crate) fn shield_caller(&mut self, caller: CallerId, first_call_ns: u64) {
        self.demand_shield
            .entry(caller)
            .and_modify(|kept| *kept = (*kept).min(first_call_ns))
            .or_insert(first_call_ns);
    }

    /// Stage one module-absence observation: a pass over the live caller
    /// did not show the module. Only a complete scan ends the edge; an
    /// incomplete one marks it uncertain. `catalog_start_ns` is the
    /// collection launch instant behind this observation, if measured:
    /// a launch strictly before the caller's shielded first call cannot
    /// prove the absence (the scan may predate the mapping), so the
    /// note is skipped, not downgraded. `None` keeps old behavior.
    pub(crate) fn note_module_absent(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        complete_scan: bool,
        at_ns: u64,
        catalog_start_ns: Option<u64>,
    ) {
        if let (Some(start), Some(first)) =
            (catalog_start_ns, self.demand_shield.get(&caller).copied())
        {
            if start < first {
                return;
            }
        }
        self.staged.push(Mutation::NoteModuleAbsent {
            caller,
            module,
            complete_scan,
            at_ns,
        });
    }

    /// Stage one unscanned-member observation: the member was not scanned
    /// this pass (cap, loss), so its mapped edges become uncertain —
    /// neither confirmed nor refuted.
    pub(crate) fn note_member_unscanned(&mut self, caller: CallerId) {
        self.staged.push(Mutation::NoteMemberUnscanned { caller });
    }

    pub(crate) fn record_gap(&mut self, gap: RegistryGap) {
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordGap {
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
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordGap {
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
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordNote {
            gap,
            kind,
            terminal,
        });
    }

    /// Stage one reclassification of a retained row (exact identity),
    /// applied in staging order after the rows staged before it.
    pub(crate) fn classify_gap(&mut self, gap: RegistryGap, class: GapClass) {
        self.staged.push(Mutation::ClassifyGap { gap, class });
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
        self.staged.push(Mutation::RecordGap {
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
        self.staged.push(Mutation::RecordAggregatedUnrouted {
            subject,
            total,
            labels,
            bindings,
        });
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
        self.staged.push(Mutation::RecordAggregatedExhaustion {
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
        if self.info_lane_pending.is_none() && (cause.is_some() || downgraded > 0) {
            self.info_lane_pending = Some(InfoLanePending {
                cause: None,
                downgraded: 0,
            });
        }
        if let Some(pending) = self.info_lane_pending.as_mut() {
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
        self.note_registry_visits(self.shed_aggregates.len());
        self.shed_aggregates
            .keys()
            .filter(|(_, note)| note.is_none())
            .count() as u64
            + self.unrouted_aggregates.len() as u64
            + u64::from(self.exhaustion_aggregate.is_some())
            + self.demoted_placed_aggregates.len() as u64
            + self.unproven_seed_excluded_aggregates.len() as u64
            + u64::from(self.info_lane_pending.is_some())
    }

    /// Whether shed note filings await settle disclosure: notes are
    /// not loss, so they never count toward
    /// [`pending_aggregate_loss`](Self::pending_aggregate_loss), but
    /// a note-only run must still stage the disclosure or the note
    /// row would never retain.
    pub(super) fn shed_notes_pending(&self) -> bool {
        #[cfg(test)]
        self.note_registry_visits(self.shed_aggregates.len());
        self.shed_aggregates.keys().any(|(_, note)| note.is_some())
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
        self.staged.push(Mutation::DiscloseSettledAggregates);
        true
    }

    /// Test-only: unrouted accumulator keys awaiting settle
    /// disclosure. Reconciliation twins add these to retained rows
    /// so mid-run sheds prove disclosed-or-pending without
    /// disturbing the accumulators.
    #[cfg(test)]
    pub(crate) fn unrouted_pending_entries_for_test(&self) -> usize {
        self.unrouted_aggregates.len()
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
        self.staged.push(Mutation::RecordAggregatedShed {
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
        self.terminal_phase = true;
    }

    /// Staged (subject, reason) gap pairs awaiting the next commit, in
    /// stage order. For twins whose disclosure cannot commit yet (an
    /// unfinished publication stands in front of it).
    #[cfg(test)]
    pub(crate) fn staged_scope_gaps_for_test(&self) -> Vec<(String, String)> {
        self.staged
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
        self.staged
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
        self.staged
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
        self.staged.len()
    }

    /// Staged mutations that can reach `invalidate_instance` on the
    /// next commit (registration, call, loss, retirement and
    /// caller/module absence paths): the void-entry proof twins pin
    /// this at zero while a staged disposal pends. Conservative: some
    /// counted arms invalidate only on refusal sub-paths.
    #[cfg(test)]
    pub(crate) fn staged_instance_invalidations_for_test(&self) -> usize {
        self.staged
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
        self.staged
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
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordKeyedGap {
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
        self.note_registry_visits(self.shed_aggregates.len());
        for ((subject, note), aggregate) in std::mem::take(&mut self.shed_aggregates) {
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
        self.note_registry_visits(self.unrouted_aggregates.len());
        for ((subject, bindings), aggregate) in std::mem::take(&mut self.unrouted_aggregates) {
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
        if let Some(aggregate) = self.exhaustion_aggregate.take() {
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
        self.note_registry_visits(self.demoted_placed_aggregates.len());
        for ((key, subject), aggregate) in std::mem::take(&mut self.demoted_placed_aggregates) {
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
        self.note_registry_visits(self.unproven_seed_excluded_aggregates.len());
        for ((key, subject), aggregate) in
            std::mem::take(&mut self.unproven_seed_excluded_aggregates)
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
        if let Some(pending) = self.info_lane_pending.take() {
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
            .shed_aggregates
            .entry((subject, note))
            .or_insert_with(|| ShedAggregate { total: 0 });
        aggregate.total = aggregate.total.saturating_add(total);
    }
}
