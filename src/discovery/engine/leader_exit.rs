//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// The exit-order ring-drain proof: an unforgeable token minted only
/// by `Engine::discovery_ring_proof` when every I2 clause holds. The
/// constructor is private to this module and the only consumer is
/// `retire_exit_order_entries`, so retiring without a proof does not
/// compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DiscoveryRingProof(());

/// The ring-drain proof outcome for one frame start: `Proven`, or the
/// exact clause that refused. Tests decide from it by equality. The
/// mint checks the clauses in I2's listing order and the first failure
/// wins: a staged-but-unapplied item violates both (c) and (d), and
/// the staged twin requires the `Staged` refusal, so (c) precedes (d).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExitOrderRingProof {
    /// The ring drained empty, nothing is staged, and every take was
    /// counted: retirement may run.
    Proven,
    /// I2(a): the session has no DISCOVERY consumer.
    NoConsumer,
    /// I2(b): no read has observed the ring empty yet.
    NeverDrained,
    /// I2(b): items were dequeued after the last empty read.
    ConsumedSinceDrain,
    /// I2(c): the staged FIFO still holds items.
    Staged,
    /// I2(d): more items left the ring than entered the Engine (an
    /// undelivered take, e.g. a drop path the intake audit missed).
    Undelivered { consumed: u64, received: u64 },
    /// I2(d): the Engine counted more items than left the ring. An
    /// accounting fault; fails closed like every other refusal.
    OverDelivered { consumed: u64, received: u64 },
}

/// Per-variant tally of ring-drain proof outcomes. Tests read exact
/// counts where the pose is deterministic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExitOrderRingProofTally {
    pub(crate) proven: u64,
    pub(crate) no_consumer: u64,
    pub(crate) never_drained: u64,
    pub(crate) consumed_since_drain: u64,
    pub(crate) staged: u64,
    pub(crate) undelivered: u64,
    pub(crate) over_delivered: u64,
}

/// The overflow row's reason: the bounded exit-order ledger dropped
/// an exit it could not insert, so pid-reuse order proofs past the
/// bound are unavailable. Shared by the product filing and the
/// exit-churn cell's zero-overflow assert.
pub(crate) const EXIT_ORDER_LEDGER_OVERFLOW_REASON: &str = "the bounded exit-order ledger overflowed; pid-reuse order proofs past the bound are unavailable";

impl ExitOrderRingProofTally {
    fn record(&mut self, outcome: ExitOrderRingProof) {
        let slot = match outcome {
            ExitOrderRingProof::Proven => &mut self.proven,
            ExitOrderRingProof::NoConsumer => &mut self.no_consumer,
            ExitOrderRingProof::NeverDrained => &mut self.never_drained,
            ExitOrderRingProof::ConsumedSinceDrain => &mut self.consumed_since_drain,
            ExitOrderRingProof::Staged => &mut self.staged,
            ExitOrderRingProof::Undelivered { .. } => &mut self.undelivered,
            ExitOrderRingProof::OverDelivered { .. } => &mut self.over_delivered,
        };
        *slot = slot.saturating_add(1);
    }
}

impl Engine {
    /// 6.14 Option A exit-time split, present only when armed. Like
    /// the gap counter it never moves calls or attribution; unlike
    /// it, the split is `None` (key omitted) unless armed.
    pub(crate) fn gap_exit_mappings(&self) -> Option<render::GapExitMappings> {
        // 7.10b: the exit-mapping split publishes with the gap
        // consumer only, and only where its own map armed (metrics
        // never arms it: instance hooks never attach there, so the
        // key stays absent instead of reading zeros). Gating on the
        // master enable leaked a zero split under exact-PID scope,
        // which has no gap subpopulation; the PID consumer publishes
        // its own key.
        (self.extensive.gap_active() && self.exit_map.enabled()).then_some(
            render::GapExitMappings {
                mapped: self.exit_map.mapped,
                unknown: self.exit_map.unknown,
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn exit_mapping_reasons_for_test(&self) -> &[ExitMappingReason] {
        &self.exit_map.reasons
    }

    /// The exit-churn cell's readback: the last ring-drain proof
    /// outcome.
    #[cfg(test)]
    pub(crate) fn exit_order_ring_proof_last_for_test(&self) -> ExitOrderRingProof {
        self.exit_order_ring_proof_last
    }

    /// The exit-churn cell's readback: the per-variant tally of
    /// ring-drain proof outcomes.
    #[cfg(test)]
    pub(crate) fn exit_order_ring_proof_tally_for_test(&self) -> ExitOrderRingProofTally {
        self.exit_order_ring_proof_tally
    }

    /// The exit-churn cell's readback: cumulative leader exits
    /// inserted into the exit-order ledger.
    #[cfg(test)]
    pub(crate) fn exit_order_recorded_total_for_test(&self) -> u64 {
        self.exit_order_recorded_total
    }

    /// Records one leader exit in the complete order ledger: every
    /// ring exit lands here exactly once (set semantics dedupe
    /// redeliveries), before matched/unmatched attribution splits it.
    /// A hook-unknown exit proves no ordering and is skipped. This tap
    /// never retires: retirement runs only at a frame start behind a
    /// ring-drain proof (`retire_exit_order_at_ring_proof`), so a full
    /// ledger drops with one honest PARTIAL and reuse proofs past the
    /// bound are unavailable: affected refusals defer instead of
    /// filing loss.
    pub(super) fn record_all_leader_exit(&mut self, pid: u32, hook_ts_ns: u64) {
        // Scan-only machinery: the ledger's sole consumer is the
        // refresh pid-reuse order proof, and no scan runs in
        // module-only mode, so the ledger is never fed there (no
        // entry, no overflow row). Gated at this single owner so the
        // dispatch tap, the preseed and the retain/install paths
        // cannot diverge. Exit taps (`note_exit_tap`) are lifecycle
        // transport, not this ledger, and are unaffected.
        if self.module_only_active() {
            return;
        }
        if hook_ts_ns == 0 {
            return;
        }
        if self.all_leader_exit_events.contains(&(pid, hook_ts_ns)) {
            return;
        }
        if self.all_leader_exit_events.len() >= MAX_SCAN_PIDS {
            // No tap-side retirement: only a frame start behind a
            // ring-drain proof may retire, so a full ledger here is
            // an honest overflow, filed once.
            if !self.exit_order_overflow {
                self.exit_order_overflow = true;
                // Filed under the consuming subsystem (not ingress
                // tracking): the degradation is unavailable reuse
                // proofs at refresh refusal, beside the R2 rows.
                self.mark_partial("live discovery refresh", EXIT_ORDER_LEDGER_OVERFLOW_REASON);
            }
            return;
        }
        self.all_leader_exit_events.insert((pid, hook_ts_ns));
        #[cfg(test)]
        {
            self.exit_order_recorded_total = self.exit_order_recorded_total.saturating_add(1);
        }
    }

    /// Pins the pids of the retiring frame's just-received vector
    /// across the sweep: the vector is neither pending nor terminal
    /// yet, so the predicate below cannot see it. Refcounted per pid;
    /// the sole production caller (`retire_exit_order_at_ring_proof`)
    /// pins and unpins within one call, so no depth tag is needed.
    pub(super) fn pin_exit_order_records(&mut self, pids: &[u32]) {
        for pid in pids {
            self.exit_order_pin_counts
                .entry(*pid)
                .and_modify(|count| *count = count.saturating_add(1))
                .or_insert(1);
        }
    }

    /// Releases one in-hand pin per pid occurrence. Saturates with a
    /// debug assertion: a pairing bug must fail loud in tests, while
    /// production never underflows a count (survivors wedge toward the
    /// honest PARTIAL, never a hole).
    pub(super) fn unpin_exit_order_records(&mut self, pids: &[u32]) {
        for pid in pids {
            if let Some(count) = self.exit_order_pin_counts.get_mut(pid) {
                debug_assert!(
                    *count > 0,
                    "exit-order pin underflow for pid {pid}: more unpins than pins"
                );
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.exit_order_pin_counts.remove(pid);
                }
            } else {
                debug_assert!(
                    false,
                    "exit-order pin underflow for pid {pid}: unpinned without ever pinning"
                );
            }
        }
    }

    /// Mints the exit-order ring-drain proof for this frame start:
    /// `Some` only when the session has a DISCOVERY consumer, the last
    /// empty read saw the ring truly empty with nothing dequeued since,
    /// the staged FIFO is empty, and every take off the ring was
    /// counted by the Engine. The outcome (proven or the exact
    /// refusal) is stored and tallied whether or not it mints.
    fn discovery_ring_proof(&mut self, session: &dyn EngineSession) -> Option<DiscoveryRingProof> {
        let received = self.discovery_received;
        let outcome = match session.discovery_ring_state() {
            None => ExitOrderRingProof::NoConsumer,
            Some(state) => match state.drained_at {
                None => ExitOrderRingProof::NeverDrained,
                Some(drained_at) if drained_at != state.consumed => {
                    ExitOrderRingProof::ConsumedSinceDrain
                }
                // (c) precedes (d): a staged-but-unapplied item
                // violates both, and the staged twin requires the
                // `Staged` refusal (see the `ExitOrderRingProof` docs).
                Some(_) if state.staged != 0 => ExitOrderRingProof::Staged,
                Some(_) if state.consumed > received => ExitOrderRingProof::Undelivered {
                    consumed: state.consumed,
                    received,
                },
                Some(_) if state.consumed < received => ExitOrderRingProof::OverDelivered {
                    consumed: state.consumed,
                    received,
                },
                Some(_) => ExitOrderRingProof::Proven,
            },
        };
        self.exit_order_ring_proof_last = outcome;
        self.exit_order_ring_proof_tally.record(outcome);
        if matches!(outcome, ExitOrderRingProof::Proven) {
            Some(DiscoveryRingProof(()))
        } else {
            None
        }
    }

    /// Retires exit-order entries at a frame start, behind a
    /// ring-drain proof. Below the retire floor there is nothing to
    /// amortise, so no proof is even minted. With a proof in hand the
    /// frame's own just-received vector pins its pids across the sweep
    /// (it is neither pending nor terminal yet, so the predicate below
    /// cannot see it), then unpins: pin and unpin pair within this
    /// call. A refused proof retires nothing. Memory only: no `/proc`,
    /// no syscall.
    pub(super) fn retire_exit_order_at_ring_proof(
        &mut self,
        session: &mut dyn EngineSession,
        in_hand: &[QueuedDiscoveryRecord],
    ) {
        if self.all_leader_exit_events.len() < EXIT_ORDER_RETIRE_FLOOR {
            return;
        }
        let Some(proof) = self.discovery_ring_proof(session) else {
            return;
        };
        let pids: Vec<u32> = in_hand
            .iter()
            .map(|queued| (queued.record.pid_tgid >> 32) as u32)
            .collect();
        self.pin_exit_order_records(&pids);
        self.retire_exit_order_entries(proof);
        self.unpin_exit_order_records(&pids);
    }

    /// Retire scan-only exit-order entries no future reuse proof can
    /// query: entries for pids named by no undecided record. An entry
    /// retires only when its pid is pinned by no in-hand vector and
    /// named by no record parked in `pending_discovery_records` or
    /// `terminal_batch` — the ledger's sole reader consults it with an
    /// in-hand record's hook, so a pid no live record names can grow no
    /// new waiter. Views, queue slots and bare liveness pin nothing: on
    /// a busy host views alone can cover the ledger, which would wedge
    /// every reuse proof into deferral. Derived from in-memory state
    /// only: no `/proc` probe runs here, however full the ledger is.
    /// Takes the ring-drain proof, so only a proven frame start can
    /// call it. Returns the number of entries retired.
    fn retire_exit_order_entries(&mut self, _proof: DiscoveryRingProof) -> usize {
        let mut pinned: BTreeSet<u32> = self.exit_order_pin_counts.keys().copied().collect();
        pinned.extend(
            self.pending_discovery_records
                .iter()
                .map(|queued| (queued.record.pid_tgid >> 32) as u32),
        );
        if let Some(batch) = self.terminal_batch.as_ref() {
            pinned.extend(
                batch
                    .records
                    .iter()
                    .map(|queued| (queued.record.pid_tgid >> 32) as u32),
            );
        }
        let before = self.all_leader_exit_events.len();
        self.all_leader_exit_events
            .retain(|(pid, _)| pinned.contains(pid));
        before - self.all_leader_exit_events.len()
    }

    /// hg#2: seed the exit-order ledger from every leader exit in hand
    /// before records dispatch. The exit tap in
    /// `dispatch_lifecycle_record` records each exit as it dispatches;
    /// a refusal judged before a same-batch exit dispatches — always,
    /// for deferred viewless exits — would otherwise miss it and defer
    /// dead work as unfinished with no reconciliation. The batch's own
    /// exits are order facts whether or not they have dispatched yet,
    /// so refusals (and relief) see them through the same function the
    /// tap calls; dispatch re-records idempotently (overflow files the
    /// same deduped row, only earlier in the batch).
    pub(super) fn preseed_exit_order_ledger(&mut self, queued: &[QueuedDiscoveryRecord]) {
        // No pin across these taps: taps never retire (retirement runs
        // only at frame starts behind a ring-drain proof).
        for queued in queued.iter() {
            self.note_exit_order_record(&queued.record);
        }
    }

    pub(super) fn record_unmatched_cgroup_leader_exit(
        &mut self,
        record: &DiscoveryRecord,
        hooks_refused: bool,
    ) {
        if !self.admits_generations() {
            return;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        // Kernel threads never count: an exit tied to a proved
        // kthread generation leaves the ledger untouched (no gap, no
        // hint, no stash drop — a reused pid's user generation owns
        // its entries now). Only walk-observed state judges here: a
        // live /proc read would classify whatever generation holds
        // the pid now, not the dead one this record is for.
        // Fail-closed: unknown pids, and exits past the proved
        // generation's interval, count on.
        if self.is_proved_kthread_exit(pid, record.hook_ts_ns) {
            return;
        }
        if self
            .admitted_cgroup_views
            .values()
            .any(|admission| admission.covers(record.hook_ts_ns, pid))
        {
            // Covered but viewless: a scan/apply retired the view
            // before this ring exit arrived. The admitted generation
            // is dead, so its pending exe identity and exec timing
            // die with it — otherwise a reused PID consumes the dead
            // image with no loss and no PARTIAL.
            self.extensive.drop_stash_for_pid(pid);
            self.exit_map.drop_exec_for_pid(pid);
            return;
        }
        let key = (pid, record.hook_ts_ns);
        if self.unmatched_leader_exit_events.contains(&key) {
            // A redelivered exit starts no new generation; drop like
            // the first delivery did, toward `unknown` rather than a
            // stale image.
            self.extensive.drop_stash_for_pid(pid);
            self.exit_map.drop_exec_for_pid(pid);
            return;
        }
        if self.unmatched_leader_exit_events.len() >= MAX_SCAN_PIDS {
            if !self.cgroup_ingress_overflow {
                self.cgroup_ingress_overflow = true;
                self.pid_descendant_gaps = self.pid_descendant_gaps.saturating_add(1);
                let subject = self.ingress_subject();
                self.mark_partial(
                    subject,
                    "the bounded unmatched-exit ledger overflowed; the gap count is a lower bound",
                );
            }
            // Uncounted but still dead: the overflow sentinel must
            // not leave this PID's entries for a reused generation.
            self.extensive.drop_stash_for_pid(pid);
            self.exit_map.drop_exec_for_pid(pid);
            return;
        }
        self.unmatched_leader_exit_events.insert(key);
        // One gap per process generation: an exit whose marked or pruned
        // generation already counted (by its exit, the end-of-run sweep or
        // its fail-closed prune) stays single-counted; the ledger still
        // records the exit.
        if !self.match_newcomer_exit(pid, record.hook_ts_ns) {
            self.pid_descendant_gaps = self.pid_descendant_gaps.saturating_add(1);
        }
        // 6.14 Option B: exactly one static hint per novel unmatched
        // exit in extensive mode. The gap count above never depends
        // on the hint outcome.
        self.extensive.classify_gap(record);
        // 6.14 Option A: exactly one mapping verdict per novel
        // unmatched kind-7 exit. Kind 6 never classifies; unarmed
        // captures record nothing.
        if record.kind == DISCOVERY_KIND_LEADER_EXIT_MAPPINGS {
            self.exit_map.classify(record, hooks_refused);
        }
        // The novel exit consumed the stash above; the exec timing
        // behind the late-watch rule dies here, after the kind-7
        // verdict read it, so a reused PID never reads timely on the
        // dead EXEC.
        self.exit_map.drop_exec_for_pid(pid);
    }

    pub(super) fn coalesce_pre_admission_exits(
        &mut self,
        records: &mut Vec<QueuedDiscoveryRecord>,
        admitted: &BTreeSet<ProcessViewId>,
    ) {
        records.retain(|queued| {
            let record = &queued.record;
            let pid = (record.pid_tgid >> 32) as u32;
            let coalesced = matches!(
                record.kind,
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            ) && admitted.iter().any(|view| {
                    self.admitted_cgroup_views
                        .get(view)
                        .is_some_and(|admission| {
                            admission.pid == pid && record.hook_ts_ns <= admission.admitted_ns
                        })
                });
            if coalesced {
                if self.unmatched_leader_exit_events.len() < MAX_SCAN_PIDS {
                    self.unmatched_leader_exit_events
                        .insert((pid, record.hook_ts_ns));
                    self.consumed_leader_exit_events
                        .insert((pid, record.hook_ts_ns));
                } else {
                    self.cgroup_ingress_overflow = true;
                    let subject = self.ingress_subject();
                    self.mark_partial(
                        subject,
                        "the bounded unmatched-exit ledger overflowed; the gap count is a lower bound",
                    );
                }
            }
            !coalesced
        });
    }

    /// Whether a recorded leader exit proves the generation behind a
    /// viewless record ended: some complete-ledger exit for `pid` at or
    /// after the record's hook. Same clock (both BPF ktime) and same
    /// pid domain (both ring-attributed), so the ordering is sound; a
    /// live pid beside such an exit is a successor, never the record's
    /// owner. The complete ledger (not the gap-attribution subset)
    /// keeps matched exits proving order after attribution.
    pub(super) fn recorded_exit_at_or_after(&self, pid: u32, hook_ts_ns: u64) -> bool {
        self.all_leader_exit_events
            .range((pid, hook_ts_ns)..=(pid, u64::MAX))
            .next()
            .is_some()
    }

    /// Judge the failed-drain record at capture end. It announces a *retry* —
    /// "the exact terminal batch remains tombstoned for retry" — which is true
    /// only while the journal that owes it is still pending. Once the journal
    /// clears, nothing remains tombstoned: either the retry dispatched the
    /// exact batch, or it was cleaned without replay and published that loss
    /// under its own reason. Judged by capture end, like §4.12 corroboration
    /// and the empty-scan rule; a journal still pending keeps the record, and
    /// the timing proof this loss already invalidated is not given back.
    pub(crate) fn settle_terminal_drain(&mut self) {
        self.note_graph_inputs_mutated();
        self.pending_loader_arm_scans.clear();
        self.settle_all_pending_loader_scans(
            "a deferred loader memory scan was unresolved at capture cancellation or shutdown",
        );
        record_object_skips(
            &mut self.plan,
            &self.counters.object_skips,
            &mut self.capture_facts.visible_history_mut().scan_gap_tombstones,
        );
        // After every settle step that files skips; the steps below only
        // withdraw other records, file the fixed late-attach row, or close
        // coverage, so the proof below judges the final filed state.
        self.settle_healed_pin_omissions();
        let pending_views = self.pending_leader_exit_views.clone();
        // Terminal re-poll: mid-capture settlement samples the retained
        // pidfd once, so a group torn down across the sample counts
        // eagerly as a link loss. At capture end the same pidfd answers
        // definitively. An assessment resolves as an ordinary whole-group
        // exit only when the group provably fully exited AND no record from
        // the group carries a stamp at or after its leader-exit hook: a
        // later record proves a member ran userspace while the pid-bound
        // links were dead (a leader that left by pthread_exit), so that
        // loss stays. A counted view removed earlier is judged from the
        // exit proof taken at its removal. Still-live, unanswerable,
        // unknown-order and unproven removed views keep the fail-closed
        // count. Bounded: at most two timeout-0 polls per retained view,
        // at finish only.
        self.prune_exited_pending_leader_exit_views();
        finalize_pending_leader_exit_views(
            &mut self.pending_leader_exit_views,
            &mut self.counted_leader_exit_views,
            &mut self.task_uprobe_link_losses,
        );
        self.withdraw_exited_counted_leader_exit_losses();
        self.withdraw_completed_quantum_deferrals();
        self.withdraw_landed_loader_context_gaps();
        self.pending_leader_exit_order.clear();
        for view in pending_views {
            self.close_owned_selection_for_view(view);
        }
        if self.terminal_journal.is_some() {
            return;
        }
        let announced = Skipped {
            subject: TERMINAL_DRAIN_SUBJECT.into(),
            reason: TERMINAL_DRAIN_RETRY_REASON.into(),
        };
        self.counters.object_skips.retain(|skip| *skip != announced);
        self.plan.skipped.retain(|skip| *skip != announced);
    }

    /// Drops terminal pending assessments whose retained generation
    /// provably fully exited with no member observed after the leader
    /// exit: an ordinary whole-group exit discovered at capture end, not a
    /// lost link. The fail-closed terminalizer then counts the rest.
    pub(super) fn prune_exited_pending_leader_exit_views(&mut self) {
        let exited: Vec<ProcessViewId> = self
            .pending_leader_exit_views
            .iter()
            .copied()
            .filter(|view| self.leader_exit_withdrawable(*view))
            .collect();
        for view in exited {
            self.pending_leader_exit_views.remove(&view);
            self.pending_leader_exit_order.remove(&view);
        }
    }

    /// Withdraws eagerly counted link losses whose retained generation
    /// provably fully exited by capture end with no member observed after
    /// the leader exit, so the teardown sample was a transient. This
    /// includes views counted by the unanswerable-assessment write-off: a
    /// later proven exit is the same basis as a mid-capture whole-group
    /// exit. The counted set and the counter move together, so a withdrawn
    /// view frees exactly one count and can never double-withdraw.
    pub(super) fn withdraw_exited_counted_leader_exit_losses(&mut self) {
        let exited: Vec<ProcessViewId> = self
            .counted_leader_exit_views
            .iter()
            .copied()
            .filter(|view| {
                self.leader_exit_withdrawable(*view) || self.removed_leader_exit_withdrawable(*view)
            })
            .collect();
        for view in exited {
            if self.counted_leader_exit_views.remove(&view) {
                self.task_uprobe_link_losses = self.task_uprobe_link_losses.saturating_sub(1);
                self.leader_exit_hook_ns.remove(&view);
            }
        }
        self.exited_removed_leader_exit_views.clear();
        // Each released proof stands for exactly one count its own process
        // added before its id was freed.
        let released = std::mem::take(&mut self.released_leader_exit_proofs);
        for (pid, exit_ns) in released {
            if self.leader_exit_withdrawal_allowed() && self.group_quiet_since(pid, exit_ns) {
                self.task_uprobe_link_losses = self.task_uprobe_link_losses.saturating_sub(1);
            }
        }
    }

    /// Whether any leader-exit loss may be withdrawn at all. Only when the
    /// static probes cover every process (system or cgroup scope, and every
    /// session attached process-wide) can a surviving thread leave a record
    /// the gate sees; and only when no discovery record was lost, malformed,
    /// truncated or left unprocessed can "no later record" mean anything.
    pub(super) fn leader_exit_withdrawal_allowed(&self) -> bool {
        matches!(self.scope, Scope::System | Scope::Cgroup { .. })
            && self.static_probes_process_wide == Some(true)
            && self.counter_snapshot.ring_loss == 0
            && self.counter_snapshot.export_state_failures == 0
            && self.counter_snapshot.export_bounded_read_failures == 0
            && self.counter_snapshot.abi_refusals == 0
            && self.malformed_discovery == 0
            && self.discovery_truncated == 0
            && self.pending_discovery_records.is_empty()
            && self.terminal_batch.is_none()
            && self.terminal_journal.is_none()
    }

    /// No record from `pid`'s thread group is stamped at or after `exit_ns`.
    pub(super) fn group_quiet_since(&self, pid: u32, exit_ns: u64) -> bool {
        self.group_last_record_ns
            .get(&pid)
            .is_none_or(|last| *last < exit_ns)
    }

    /// The removed-view twin of `leader_exit_withdrawable`: the group was
    /// proven fully exited when its view was dropped, and no record from
    /// its pid is stamped at or after the exit hook since.
    pub(super) fn removed_leader_exit_withdrawable(&self, view: ProcessViewId) -> bool {
        self.leader_exit_withdrawal_allowed()
            && self
                .exited_removed_leader_exit_views
                .get(&view)
                .is_some_and(|(pid, exit_ns)| self.group_quiet_since(*pid, *exit_ns))
    }

    /// True only when withdrawal is allowed, the view is still retained,
    /// its leader-exit hook time is known, no record from its thread group
    /// is stamped at or after that time, and its original generation
    /// provably exited (retained pidfd poll). Missing views, unknown order,
    /// post-exit activity and poll errors stay fail-closed.
    pub(super) fn leader_exit_withdrawable(&self, view: ProcessViewId) -> bool {
        if !self.leader_exit_withdrawal_allowed() {
            return false;
        }
        let Some(Some(exit_ns)) = self.leader_exit_hook_ns.get(&view).copied() else {
            return false;
        };
        self.views
            .iter()
            .find(|candidate| candidate.id() == view)
            .is_some_and(|retained| {
                self.group_quiet_since(retained.pid(), exit_ns)
                    && retained.original_exited() == Ok(true)
            })
    }

    /// Settle any pending leader-exit assessment for views about to be retired.
    ///
    /// The assessment is answered from the view's own pidfd, so once the view
    /// is dropped nothing can resolve it and `settle_terminal_drain` counts it
    /// as a link loss. A process whose whole thread group exited is the
    /// ordinary end of a capture, not a lost link, and retirement is the last
    /// point at which that can still be told apart from a leader that exited
    /// while its group kept running. Both answers are recorded here; only the
    /// unanswerable one used to reach capture end.
    pub(super) fn settle_leader_exits_at_removal(
        &mut self,
        removed: impl IntoIterator<Item = ProcessViewId>,
    ) {
        for view in removed {
            if self.counted_leader_exit_views.contains(&view) {
                self.note_counted_leader_exit_removal(view);
            }
            if !self.pending_leader_exit_views.contains(&view) {
                continue;
            }
            let original_exited = self
                .views
                .iter()
                .find(|candidate| candidate.id() == view)
                .map_or_else(
                    || Err("retained process view is no longer available".to_string()),
                    ProcessView::original_exited,
                );
            settle_leader_exit_view(
                &mut self.pending_leader_exit_views,
                &mut self.counted_leader_exit_views,
                &mut self.task_uprobe_link_losses,
                view,
                original_exited,
            );
            if !self.pending_leader_exit_views.contains(&view) {
                self.pending_leader_exit_order.remove(&view);
            }
        }
    }

    /// Keeps observation stamps only for retained pids and for the pids
    /// of removed exited views still awaiting capture-end judgment.
    pub(super) fn prune_group_last_records(&mut self, retained_pids: &BTreeSet<u32>) {
        let awaiting: BTreeSet<u32> = self
            .exited_removed_leader_exit_views
            .values()
            .map(|(pid, _)| *pid)
            .chain(self.released_leader_exit_proofs.iter().map(|(pid, _)| *pid))
            .collect();
        self.group_last_record_ns
            .retain(|pid, _| retained_pids.contains(pid) || awaiting.contains(pid));
    }

    /// Folds one dispatching session's probe scope into the sticky
    /// capture-wide answer read by `leader_exit_withdrawal_allowed`.
    pub(super) fn note_session_probe_scope(&mut self, session: &dyn EngineSession) {
        let wide = session.static_probes_process_wide();
        self.static_probes_process_wide =
            Some(self.static_probes_process_wide.unwrap_or(true) && wide);
    }

    /// The id returns to the free list, so the next process on it must not
    /// inherit this generation's leader-exit state. A still-pending
    /// assessment is written off now, as capture end would; a counted view
    /// leaves the id-keyed set with its count kept, and its removal proof,
    /// if any, moves to the id-free list judged at capture end.
    pub(super) fn detach_leader_exit_state_for_reuse(&mut self, id: ProcessViewId) {
        if self.pending_leader_exit_views.remove(&id) && self.counted_leader_exit_views.insert(id) {
            self.task_uprobe_link_losses = self.task_uprobe_link_losses.saturating_add(1);
        }
        let proof = self.exited_removed_leader_exit_views.remove(&id);
        if self.counted_leader_exit_views.remove(&id)
            && let Some(proof) = proof
            && self.released_leader_exit_proofs.len() < self.max_scan_pids
        {
            self.released_leader_exit_proofs.push(proof);
        }
    }

    /// A counted view is about to be dropped. When withdrawal is possible,
    /// its group provably fully exited and its exit hook time is known,
    /// keep just enough to judge the loss at capture end; records stamped
    /// later from the same pid (even after removal) still keep it.
    pub(super) fn note_counted_leader_exit_removal(&mut self, view: ProcessViewId) {
        if !matches!(self.scope, Scope::System | Scope::Cgroup { .. }) {
            return;
        }
        let Some(Some(exit_ns)) = self.leader_exit_hook_ns.get(&view).copied() else {
            return;
        };
        if let Some(retained) = self.views.iter().find(|candidate| candidate.id() == view)
            && retained.original_exited() == Ok(true)
        {
            self.exited_removed_leader_exit_views
                .insert(view, (retained.pid(), exit_ns));
        }
    }

    pub(super) fn queue_leader_exit_assessment(
        &mut self,
        view: ProcessViewId,
        hook_ts_ns: Option<u64>,
    ) {
        let known = hook_ts_ns.filter(|timestamp| *timestamp != 0);
        let newly_pending = self.pending_leader_exit_views.insert(view);
        if newly_pending {
            // A new assessment dirties the current lap and restarts the
            // clean-pass count (R-26 N1).
            self.collected_assessment_lap.dirty = true;
            self.collected_assessment_lap.clean = 0;
        }
        let earliest = self.leader_exit_hook_ns.entry(view).or_insert(known);
        *earliest = match (*earliest, known) {
            (Some(previous), Some(next)) => Some(previous.min(next)),
            _ => None,
        };
        let order = self
            .pending_leader_exit_order
            .entry(view)
            .or_insert(if newly_pending { known } else { None });
        *order = match (*order, known) {
            (Some(previous), Some(next)) => Some(previous.max(next)),
            _ => None,
        };
    }

    /// Consume only the next-frame scheduling hint, never admission authority.
    pub(crate) fn take_immediate_exec_recovery_frame(&mut self) -> bool {
        std::mem::take(&mut self.immediate_exec_recovery_frame)
    }

    /// Keep recovery work owed by a later matched EXEC. This only retains an
    /// existing request; it grants no continuity or attachment authority. The
    /// ordinary next tick still scans, admits and validates every mutation.
    pub(super) fn pid_exec_after_leader_exit(
        &self,
        view: ProcessViewId,
        pid: u32,
        exit_hook_ts_ns: Option<u64>,
    ) -> bool {
        matches!(self.scope, Scope::Pid(named) if named == pid)
            && self.refresh_queue.get(&pid).is_some_and(|request| {
                request.owner == Some(view)
                    && self.exec_rearm_views.get(&view) == Some(&Some(request.serial))
                    && request.exec_binding.is_some()
                    && request
                        .exec_hook_ts_ns
                        .zip(exit_hook_ts_ns)
                        .is_some_and(|(exec, exit)| exit != 0 && exit < exec)
            })
    }

    pub(super) fn settle_leader_exit_assessments(
        &mut self,
        assessments: &BTreeSet<ProcessViewId>,
        pending_views: &mut PendingViewRetirements,
        additions_allowed: &mut bool,
        closure: &mut PauseClosure,
    ) {
        for view in assessments {
            self.settle_leader_exit_assessment(*view, pending_views, additions_allowed, closure);
        }
    }

    pub(super) fn settle_leader_exit_assessment(
        &mut self,
        view: ProcessViewId,
        pending_views: &mut PendingViewRetirements,
        additions_allowed: &mut bool,
        closure: &mut PauseClosure,
    ) {
        let exit_hook_ts_ns = self.pending_leader_exit_order.get(&view).copied().flatten();
        let result = self
            .views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map_or_else(
                || Err("retained process view is no longer available".to_string()),
                ProcessView::original_exited,
            );
        let assessment = settle_leader_exit_view(
            &mut self.pending_leader_exit_views,
            &mut self.counted_leader_exit_views,
            &mut self.task_uprobe_link_losses,
            view,
            result,
        );
        if !self.pending_leader_exit_views.contains(&view) {
            self.pending_leader_exit_order.remove(&view);
        }
        match assessment {
            LeaderExitAssessment::AlreadySettled => {}
            LeaderExitAssessment::Pending => {
                *additions_allowed = false;
                closure.fail();
            }
            LeaderExitAssessment::WholeGroupExit => {
                self.queue_retirement(view, RetirementCause::ExpectedRemoval, pending_views);
            }
            LeaderExitAssessment::LinkLoss => {
                *additions_allowed = false;
                closure.fail();
                self.invalidate_causal_timing();
                self.close_owned_selection_for_view(view);
                if let Some(pid) = self
                    .views
                    .iter()
                    .find(|candidate| candidate.id() == view)
                    .map(ProcessView::pid)
                {
                    if self.pid_exec_after_leader_exit(view, pid, exit_hook_ts_ns) {
                        // Keep this batch closed: protected old-context
                        // records still use its admission flag. Only the
                        // next ordinary frame may service the exact EXEC.
                        self.immediate_exec_recovery_frame = true;
                    } else {
                        self.clear_refresh_for_view(view, pid);
                    }
                    // No rescan will settle this view's pending poll, and
                    // the link loss is counted separately — forget the
                    // poll rather than publishing it twice (F1).
                    self.polled_pids.remove(&pid);
                }
            }
        }
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn unmatched_finish_exit_for_test(&self, pid: u32, at: u64) -> bool {
        self.unmatched_leader_exit_events.contains(&(pid, at))
    }
}

/// 6.14 Option A exit-time verdict for one novel unmatched kind-7
/// exit: `Mapped` (the kernel named a watched-provider slot with no
/// disqualifying refusal) or one `unknown` reason. Publication
/// collapses every non-`Mapped` reason into the single `unknown`
/// count; the reasons exist so each arm stays testable and no
/// negative ("did not map") can be smuggled through an unnamed
/// path. There is deliberately no negative variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitMappingReason {
    Mapped,
    UnknownSharedMm,
    UnknownHooksRefused,
    UnknownLateWatch,
    UnknownLocalFault,
    UnknownEmpty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LeaderExitAssessment {
    AlreadySettled,
    Pending,
    WholeGroupExit,
    LinkLoss,
}

pub(super) fn settle_leader_exit_view(
    pending: &mut BTreeSet<ProcessViewId>,
    counted: &mut BTreeSet<ProcessViewId>,
    losses: &mut u64,
    view: ProcessViewId,
    original_exited: Result<bool, String>,
) -> LeaderExitAssessment {
    if !pending.contains(&view) {
        return LeaderExitAssessment::AlreadySettled;
    }
    match original_exited {
        Ok(true) => {
            pending.remove(&view);
            LeaderExitAssessment::WholeGroupExit
        }
        Ok(false) => {
            pending.remove(&view);
            if counted.insert(view) {
                *losses = losses.saturating_add(1);
            }
            LeaderExitAssessment::LinkLoss
        }
        Err(_) => LeaderExitAssessment::Pending,
    }
}

pub(super) fn finalize_pending_leader_exit_views(
    pending: &mut BTreeSet<ProcessViewId>,
    counted: &mut BTreeSet<ProcessViewId>,
    losses: &mut u64,
) {
    for view in std::mem::take(pending) {
        if counted.insert(view) {
            *losses = losses.saturating_add(1);
        }
    }
}
