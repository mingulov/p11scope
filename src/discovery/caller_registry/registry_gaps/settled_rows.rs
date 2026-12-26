//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/registry_gaps.rs
//! The gap rows that are summed during the run and written at its end.

use super::*;

impl CallerRegistry {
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
        if why.subject() == CALLS_WITHOUT_ROW_SUBJECT {
            self.note_calls_told_in_gaps(calls);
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

    /// Calls that got no row, of processes that are not known: one row for
    /// each cause has them all.
    pub(crate) fn count_lost_calls_of_unknown(&mut self, calls: u64, why: CallLoss) {
        if calls != 0 {
            self.note_calls_told_in_gaps(calls);
            let unknown = &mut self.gap_log.lost_calls.entry(why).or_default().unknown;
            *unknown = unknown.saturating_add(calls);
        }
    }

    /// The account above as it stands: caller, calls and why, only of the
    /// calls that have a row.
    #[cfg(test)]
    pub(crate) fn calls_without_details_for_test(&self) -> Vec<(CallerId, u64, &'static str)> {
        let lost = self.gap_log.lost_calls.iter();
        lost.filter(|(why, _)| why.subject() == CALLS_WITHOUT_DETAILS_SUBJECT)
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
                .map(|(_, lost)| {
                    lost.named.len() as u64
                        + u64::from(lost.further != 0)
                        + u64::from(lost.unknown != 0)
                })
                .sum::<u64>()
            + u64::from(self.gap_log.exhaustion_aggregate.is_some())
            + self.gap_log.demoted_placed_aggregates.len() as u64
            + u64::from(self.gap_log.info_lane_pending.is_some())
    }

    /// Whether shed note filings await settle disclosure: notes are
    /// not loss, so they never count toward
    /// [`pending_aggregate_loss`](Self::pending_aggregate_loss), but
    /// a note-only run must still stage the disclosure or the note
    /// row would never retain.
    pub(in crate::discovery::caller_registry) fn shed_notes_pending(&self) -> bool {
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
        if self.pending_aggregate_loss() == 0
            && !self.shed_notes_pending()
            && self.calls_untold() <= 0
        {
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

    /// Sum one drain's shed calls into the (subject, bindings)
    /// unrouted accumulator. Nothing retains mid-run; the settle
    /// disclosure retains one immutable row per key.
    pub(in crate::discovery::caller_registry) fn push_aggregated_unrouted(
        &mut self,
        subject: String,
        total: u64,
        labels: Vec<(String, u64)>,
        bindings: usize,
    ) {
        self.note_calls_told_in_gaps(total);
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
    pub(in crate::discovery::caller_registry) fn push_aggregated_exhaustion(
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
    pub(in crate::discovery::caller_registry) fn disclose_settled_aggregates(&mut self) {
        // Everything staged before this step is applied, so what is still
        // untold stays so.
        self.tell_untold_calls();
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
                )))
                .chain((lost.unknown != 0).then_some((
                    None,
                    None,
                    None,
                    lost.unknown,
                    " of unknown processes",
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
    pub(in crate::discovery::caller_registry) fn push_aggregated_shed(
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
    pub(in crate::discovery::caller_registry) fn push_demoted_placed(
        &mut self,
        key: &ModuleKey,
        module: Option<ModuleId>,
    ) {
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
}
