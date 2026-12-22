//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/telemetry.rs

use super::*;

impl Engine {
    /// Cached classification count, for the prune tests.
    #[cfg(test)]
    pub(crate) fn pid_class_cache_len_for_test(&self) -> usize {
        self.pid_class.pid_class_cache.len()
    }

    /// Publishes a gap the owned pause could not cover. It is a coverage gap,
    /// not a lost record: the causal timing still measures it.
    pub(crate) fn note_owned_pause_gap(&mut self, reason: &str) {
        self.mark_partial("owned pause", reason);
    }

    /// Publishes the run first-map stop's unavailability: descendants
    /// mapped without stopping for provider attach. The row names the
    /// missing protection, never a guessed call count.
    pub(crate) fn note_member_stop_unavailable(&mut self) {
        self.mark_partial(
            crate::render::MEMBER_STOP_SKIP_SUBJECT,
            crate::render::MEMBER_STOP_UNAVAILABLE_REASON,
        );
    }

    /// Publishes a run-tree coverage gap: the command's descendants a
    /// degraded or ended run did not follow. A measured survivor count
    /// lands beside the skip; degradations and unread memberships
    /// measure nothing and leave the zero behind.
    pub(crate) fn note_run_tree_gap(&mut self, reason: &str, handed_back: Option<u64>) {
        if let Some(measured) = handed_back {
            self.run_tree_handed_back = measured;
        }
        self.mark_partial("run process tree", reason);
    }

    /// Whether the running live frame must stop taking on work items (H-1):
    /// its work budget is spent, or the operator asked the capture to stop.
    /// Always false outside a live frame.
    pub(in crate::discovery::engine) fn frame_work_exhausted(&self) -> bool {
        let Some(deadline) = self.frame.frame_deadline_ns else {
            return false;
        };
        // Collected Finish is already admission-gated. An operator stop must
        // not strand its owned prefix; its explicit action/time bounds still
        // apply, while ordinary frames retain the cancellation check.
        self.cancel_flag.as_ref().is_some_and(|flag| {
            self.graph.collected_finish_actions.is_none()
                && flag.load(std::sync::atomic::Ordering::Relaxed)
        }) || crate::attach::monotonic_ns().is_some_and(|now| now >= deadline)
    }

    /// A pause cycle for `pid` did not confirm: nothing about its views can
    /// be called pause-protected.
    pub(crate) fn note_unprotected_owned(&mut self, pid: u32) {
        let views: Vec<_> = self
            .views
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        self.loader.unpaused_loader_views.extend(views);
    }

    /// Books whether a publishing record (a loader hit or an export return)
    /// was held by a pause stop: only a record this pause-owned batch was
    /// handed is. Every other one — an ordinary frame, a carried-over or a
    /// nested-collected record — ran while the child was running.
    pub(in crate::discovery::engine) fn note_record_protection(
        &mut self,
        record: &DiscoveryRecord,
    ) {
        if !matches!(
            record.kind,
            DISCOVERY_KIND_LOADER
                | DISCOVERY_KIND_FUNCTION_LIST_RETURN
                | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
                | DISCOVERY_KIND_INTERFACE_RETURN
        ) {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let held = self.frame.held_records.contains(&held_record_key(record));
        let views: Vec<_> = self
            .views
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        for view in views {
            if !held {
                self.loader.unpaused_loader_views.insert(view);
            } else if record.kind == DISCOVERY_KIND_LOADER {
                self.loader.paused_loader_views.insert(view);
            }
        }
    }

    /// Books a terminal-drain record as never pause-held. Terminal batches
    /// are collected at detach/Finish, never handed to a pause stop, so no
    /// stale pause proof from an earlier held batch may exonerate them. This
    /// deliberately does not consult `held_records`: even inside a
    /// pause-owned batch the terminal records arrived via the installed
    /// batch, not via the held handoff.
    pub(in crate::discovery::engine) fn note_terminal_record_unheld(
        &mut self,
        record: &DiscoveryRecord,
    ) {
        if !matches!(
            record.kind,
            DISCOVERY_KIND_LOADER
                | DISCOVERY_KIND_FUNCTION_LIST_RETURN
                | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
                | DISCOVERY_KIND_INTERFACE_RETURN
        ) {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let views: Vec<_> = self
            .views
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        self.loader.unpaused_loader_views.extend(views);
    }

    pub(crate) fn discovery_deferrals(&self) -> u64 {
        self.frame.frame_deferrals
    }

    /// The one immutable public view of capture facts (plan Task 8 Step 2).
    /// Every field is boundary-safe: no pins, views, files, timing keys, or
    /// loader/pause identity crosses it. Most fields are the projected
    /// discovery evidence and finite aggregates and stay fixed once accepted,
    /// but `table_entries`, `slots`, and `active_slots` are read live off the
    /// engine's own `plan`, not sourced from `self.discovery` — and unlike
    /// the other two, `active_slots` is not capture-lifetime history: it is
    /// the plan's current active set and can shrink or reach zero while the
    /// rest of this snapshot stays exactly what the capture accepted (see
    /// `AttachPlan::active_slot_count`).
    /// Stashes the session's ring readings (kernel submitted totals,
    /// userspace consumed totals, ring positions) for the per-ring
    /// cross-check. The capture loop calls this from the live drains
    /// before it reads [`Self::capture_facts`]; until the first note
    /// every reading is unknown. Produced totals replace monotonically:
    /// a regressing read retains the entire prior triple and files the
    /// live cross-check stale, like the counters.
    pub(crate) fn note_ring_reading(
        &mut self,
        produced: ProducedSnapshot,
        consumed: crate::ring_accounting::RingConsumed,
        positions: crate::ring_accounting::RingPositions,
    ) {
        if !self.stash_ring_reading(produced, consumed, positions) {
            self.mark_partial(
                "live ring accounting",
                "a produced counter decreased; the prior ring reading was retained",
            );
        }
    }

    /// A live produced-counter read failed: the stash keeps the prior
    /// triple, and the live cross-check is filed stale instead of
    /// silently keeping the old numbers.
    pub(crate) fn note_ring_reading_failed(&mut self) {
        self.mark_partial(
            "live ring accounting",
            "the produced-counter read failed; the prior ring reading was retained",
        );
    }

    /// Stashes the terminal ring reading and reports whether the
    /// produced snapshot was accepted. A regressing terminal read keeps
    /// the entire prior triple — rejected produced is never mixed with
    /// new consumed or positions — and the seal files the stale
    /// cross-check instead of certifying it.
    pub(crate) fn note_terminal_ring_reading(
        &mut self,
        produced: ProducedSnapshot,
        consumed: crate::ring_accounting::RingConsumed,
        positions: crate::ring_accounting::RingPositions,
    ) -> bool {
        self.stash_ring_reading(produced, consumed, positions)
    }

    pub(crate) fn multi_rebuild_gaps(&self) -> u64 {
        self.multi_rebuild_gaps
    }

    /// One record's exit on the order ledger, through the same function
    /// the dispatch tap calls. Shared by the vec-level preseed and the
    /// single-record retain paths, so every acquisition boundary seeds
    /// through one predicate.
    pub(in crate::discovery::engine) fn note_exit_order_record(
        &mut self,
        record: &DiscoveryRecord,
    ) {
        if matches!(
            record.kind,
            DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
        ) {
            self.record_all_leader_exit((record.pid_tgid >> 32) as u32, record.hook_ts_ns);
        }
    }

    #[track_caller]
    pub(in crate::discovery::engine) fn mark_partial(&mut self, subject: &str, reason: &str) {
        let skipped = Skipped {
            subject: subject.into(),
            reason: reason.into(),
        };
        attribution::note(&skipped);
        skip_dedup::object_skips_upsert(&mut self.counters.object_skips, skipped);
        // The batch-tail merge folds `object_skips` into the published
        // history: any marker (even a dedup hit after a real mutation, like
        // a repeated eviction message) dirties the publication inputs.
        self.note_facts_mutated();
    }

    /// Whether newcomer isolation must stop before trial `index`: the
    /// pass's deep-scan time budget is spent.
    pub(in crate::discovery::engine) fn isolation_budget_spent(
        &self,
        index: usize,
        tick_now: &mut TickClock<'_>,
    ) -> bool {
        #[cfg(test)]
        if let Some(budget) = self.newcomer.isolation_trial_budget_for_test {
            return index >= budget;
        }
        let _ = index;
        self.scheduler.tick_expired(tick_now())
    }
}
