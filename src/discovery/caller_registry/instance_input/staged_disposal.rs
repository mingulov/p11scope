//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;

owned_state! {
    /// Staged history waiting to be disposed of.
    pub(crate) struct StagedDisposalState {
        /// Feeds that staged calls since the last publish (per-quantum
        /// touched set for scoped watchdog recovery): a running re-arm
        /// disposes exactly these feeds' staged queues and records them
        /// as the stuck session, keeping every other feed bit-identical.
        /// Bounded by the retained instance cap; cleared at each publish
        /// and consumed (taken) by the re-arm. A latch blocks the next
        /// demand until re-arm or hold, so no stale read is possible.
        quantum_touched_feeds: std::collections::BTreeSet<RegistryInstanceId>,
        /// Calls of this quantum that were assigned to a process and then
        /// lost their details. Named, one row per process, when the quantum
        /// is published or given up. Bounded like the touched set.
        quantum_lost_calls: std::collections::BTreeMap<RegistryInstanceId, LostCalls>,
        /// Clean passes published since the last stuck-session abandon
        /// (the reseed health gate): every running re-arm discard trips
        /// it to zero, each publish-complete ticks it up, saturating at
        /// the health window. A reseed arms only at the cap; first-time
        /// arms never consult it. Starts healthy: a capture with no
        /// abandon yet has nothing to wait out.
        passes_since_session_abandon: u32,
        /// Resumable stranded staged disposal across retained feeds, held
        /// while the void machine defers collection and gap disclosure.
        staged_disposal: Option<StagedDisposalCursor>,
        /// Test-only disposal feed-visit counter: every budgeted
        /// next-feed lookup in [`Self::poll_staged_disposal`]. Incremented
        /// at the actual lookup so per-poll `reads <= spent` assertions
        /// observe real reads.
        #[cfg(test)]
        test_disposal_reads: std::cell::Cell<usize>,
    }
}

/// Calls of one process at one provider that are counted, but whose key
/// details are gone.
#[derive(Clone, Copy)]
pub(crate) struct LostCalls {
    pub(crate) caller: CallerId,
    pub(crate) module: ModuleId,
    pub(crate) calls: u64,
}

impl StagedDisposalState {
    pub(crate) fn new() -> Self {
        Self {
            quantum_touched_feeds: std::collections::BTreeSet::new(),
            quantum_lost_calls: std::collections::BTreeMap::new(),
            passes_since_session_abandon: crate::semantics_key_use::RESEED_HEALTH_CLEAN_PASSES,
            staged_disposal: None,
            #[cfg(test)]
            test_disposal_reads: std::cell::Cell::new(0),
        }
    }

    /// Whether a disposal is partly done and owns the instance table.
    pub(crate) fn is_draining(&self) -> bool {
        self.staged_disposal.is_some()
    }

    /// The session gave up on a stuck feed: reseeds wait for a full run
    /// of clean passes again.
    pub(crate) fn session_abandoned(&mut self) {
        self.passes_since_session_abandon = 0;
    }

    pub(crate) fn session_healthy(&self) -> bool {
        self.passes_since_session_abandon >= crate::semantics_key_use::RESEED_HEALTH_CLEAN_PASSES
    }
}

impl CallerRegistry {
    /// Note the no-progress watchdog trip on every retained feed:
    /// staged calls no seal will now settle count once as
    /// `watchdog_no_progress` at publication. Idempotent per feed.
    pub(crate) fn note_joint_watchdog_trip(&mut self) {
        #[cfg(test)]
        self.note_instance_visits(self.instance_state.semantics.len());
        // The trip pends whenever it takes staging out (any
        // mode), while only a Joint feed leaves Joint mode: kindle
        // the flush on staged depth, count the mode exit separately.
        let mut kindled: Vec<RegistryInstanceId> = Vec::new();
        for (id, record) in self.instance_state.semantics.iter_mut() {
            let had_staged = record.feed.staged_len() > 0;
            let was_joint = record.feed.note_watchdog_trip();
            if was_joint {
                self.joint_feed.feed_closed();
            }
            if was_joint || had_staged {
                kindled.push(*id);
            }
        }
        for id in kindled {
            self.note_release_pending(id);
        }
    }

    /// Dispose stranded staged Joint calls on every retained feed
    /// (running-rearm and idle-void recovery only): an applied
    /// abandon — or an idle ingest-break void — strands
    /// staged-but-unreduced calls whose history the void fenced, and
    /// the recovery's fallback verification would trip over them. In
    /// the running-rearm case those calls come from the abandoned
    /// quantum (or earlier calls still awaiting a seal); in the idle
    /// case they are calls still awaiting a seal across a finished
    /// frame, for example calls held behind a still-running
    /// same-process call, and are dropped here before the next
    /// collect. Joint feeds dispose through the
    /// counted preservation helper (their observed completions stand
    /// as unknown-key rows beside the `record_lost` count, as on the
    /// loss path); any other feed's leftovers dispose as counted
    /// history. Feed modes are untouched.
    /// Note one feed's staging for the current quantum (watchdog
    /// touched set): called exactly when a head lands on the feed, so
    /// the set names precisely the feeds holding this quantum's
    /// staged history. Fallback replays and direct reductions stage
    /// nothing and touch nothing.
    pub(super) fn note_quantum_touch(&mut self, id: RegistryInstanceId) {
        self.disposal.quantum_touched_feeds.insert(id);
    }

    /// Calls this quantum assigned that still wait for their key details,
    /// and the processes that made them.
    pub(crate) fn waiting_calls(&self) -> (usize, usize) {
        let mut callers = BTreeSet::new();
        let mut calls = 0usize;
        for id in &self.disposal.quantum_touched_feeds {
            let depth = self
                .instance_state
                .semantics
                .get(id)
                .map_or(0, |record| record.feed.staged_len());
            if depth > 0 {
                calls = calls.saturating_add(depth);
                callers.extend(self.instance_state.records.get(id).map(|row| row.caller));
            }
        }
        (calls, callers.len())
    }

    /// Calls assigned to `id` whose key details are gone.
    pub(super) fn note_lost_calls(&mut self, id: RegistryInstanceId, calls: u64) {
        let Some(record) = self.instance_state.records.get(&id) else {
            return;
        };
        let lost = self
            .disposal
            .quantum_lost_calls
            .entry(id)
            .or_insert(LostCalls {
                caller: record.caller,
                module: record.module,
                calls: 0,
            });
        lost.calls = lost.calls.saturating_add(calls);
    }

    /// The calls that lost their details since the last publish, per
    /// process and provider, for the row that names them.
    pub(crate) fn take_lost_calls(&mut self) -> impl Iterator<Item = LostCalls> + use<> {
        std::mem::take(&mut self.disposal.quantum_lost_calls).into_values()
    }

    /// Take and clear the per-quantum touched set (running re-arm
    /// only): the abandoned quantum's staged feeds, which the scoped
    /// recovery disposes and records as the stuck session.
    pub(crate) fn take_quantum_touched_feeds(&mut self) -> BTreeSet<RegistryInstanceId> {
        std::mem::take(&mut self.disposal.quantum_touched_feeds)
    }

    /// Clear the per-quantum touched set at publish-complete: a
    /// published quantum is sealed history, never abandoned, so its
    /// feeds leave the stuck-session candidate set. Publishing a
    /// clean pass also ticks the reseed health gate up toward its
    /// window (saturating: healthy stays healthy).
    pub(crate) fn reset_quantum_touched_feeds(&mut self) {
        #[cfg(test)]
        self.note_registry_visits(self.disposal.quantum_touched_feeds.len());
        self.disposal.quantum_touched_feeds.clear();
        self.disposal.passes_since_session_abandon = self
            .disposal
            .passes_since_session_abandon
            .saturating_add(1)
            .min(crate::semantics_key_use::RESEED_HEALTH_CLEAN_PASSES);
    }

    /// Discard the touched feeds' stranded staged calls as watchdog
    /// stuck-session loss (scoped running-rearm recovery only): every
    /// feed that staged this quantum's heads drops its whole queue by
    /// pure disposal (custody released exactly, no reduction, no
    /// preservation, no replay); every other feed is untouched. Each
    /// feed contributes its depth as disposed history. Returns the
    /// stuck feed ids (nonempty at discard, for the scoped void's
    /// domain/image derivation), the discarded staged-call total and
    /// the number of feeds that held any (the named loss the re-arm
    /// gap counts).
    pub(crate) fn discard_quantum_touched_staged(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> (Vec<RegistryInstanceId>, u64, u64) {
        let touched: Vec<RegistryInstanceId> =
            self.take_quantum_touched_feeds().into_iter().collect();
        self.discard_stuck_feeds(ledger, &touched)
    }

    /// Discard exactly the proven-stuck feeds' stranded staged calls
    /// as watchdog stuck-session loss (scoped running-rearm recovery
    /// with frame provenance only): each named feed drops its whole
    /// queue by pure disposal (custody released exactly, no
    /// reduction, no preservation, no replay). Touched-but-healthy
    /// feeds keep their queues (fresh and carried) for retry; the
    /// per-quantum touched set still clears, so carried heads resume
    /// untracked like any held history. Each discarded feed
    /// contributes its depth as disposed history. Returns the stuck
    /// feed ids (nonempty at discard, for the scoped void's
    /// domain/image derivation), the discarded staged-call total and
    /// the number of feeds that held any (the named loss the re-arm
    /// gap counts).
    pub(crate) fn discard_proven_stuck_staged(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        stuck_ids: &[RegistryInstanceId],
    ) -> (Vec<RegistryInstanceId>, u64, u64) {
        let _ = self.take_quantum_touched_feeds();
        self.discard_stuck_feeds(ledger, stuck_ids)
    }

    /// Drop whole staged queues for exactly the named feeds by pure
    /// disposal, counting each feed's depth as disposed history.
    /// Feeds with no row or an empty queue contribute nothing. The
    /// discard itself trips the reseed health gate even then: a
    /// running re-arm abandon is stuckness evidence however little
    /// it discards (the live abandon before the lethal reseed
    /// discarded nothing), so reseeds wait out the window.
    pub(super) fn discard_stuck_feeds(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        ids: &[RegistryInstanceId],
    ) -> (Vec<RegistryInstanceId>, u64, u64) {
        self.disposal.session_abandoned();
        let mut stuck = Vec::new();
        let mut calls = 0u64;
        let mut feeds = 0u64;
        for id in ids {
            let Some(record) = self.instance_state.semantics.get_mut(id) else {
                continue;
            };
            let depth = record.feed.staged_len();
            if depth == 0 {
                continue;
            }
            if record.feed.mode() == FeedMode::Joint {
                let discarded = record.feed.discard_staged_as_stuck_loss(Some(&mut *ledger));
                debug_assert_eq!(discarded, depth);
            } else {
                record.feed.drop_abandoned_staged(ledger);
            }
            debug_assert_eq!(record.feed.staged_len(), 0);
            // The discard drained staging on a possibly-ended feed:
            // reseed arms may have opened while the tick visit lags.
            self.note_feed_changed(*id);
            self.note_lost_calls(*id, depth as u64);
            calls = calls.saturating_add(depth as u64);
            feeds = feeds.saturating_add(1);
            stuck.push(*id);
        }
        (stuck, calls, feeds)
    }

    /// Identity of stuck-session feeds for the scoped void: caller
    /// plus the journal domain-key parts (domain tag, image
    /// cookie/exec, router) as primitives, since the journal builds
    /// its private keys. Feeds whose instance row is gone contribute
    /// nothing (their history went with the row).
    pub(crate) fn stuck_session_identities(
        &self,
        ids: &[RegistryInstanceId],
    ) -> Vec<(u32, u64, (u64, u64), u64)> {
        ids.iter()
            .filter_map(|id| {
                let record = self.instance_state.records.get(id)?;
                let key = &record.key;
                Some((
                    record.caller.0,
                    key.domain.journal_tag(),
                    (key.image.task_cookie, key.image.exec_id),
                    key.router.get(),
                ))
            })
            .collect()
    }

    /// Start the resumable stranded staged disposal: walk retained
    /// feeds live by identity order; the machine drives
    /// `poll_staged_disposal` until it completes before collecting
    /// above the fence. A started disposal keeps its exact per-feed
    /// reduction state until it finishes; feeds added later wait for
    /// the next void. Empty registries hold no disposal. The
    /// association fallback's table prepares here, once, outside any
    /// leaf credit: no credited poll pays table-construction work.
    /// A pool-full prepare fails silently and the disposal's mints
    /// refuse Full without a table (honest refusals, never
    /// misbehavior). Marks the fallback's disposal ownership, so
    /// synchronous charges and releases fail fast in debug while the
    /// budgeted cursors own the table.
    pub(crate) fn start_staged_disposal(&mut self) {
        if self.disposal.staged_disposal.is_some() {
            return;
        }
        if self.instance_state.semantics.is_empty() {
            return;
        }
        let _ = self.joint_reduce.assoc_fallback.prepare_capacity();
        self.disposal.staged_disposal = Some(StagedDisposalCursor {
            done_upto: None,
            current: None,
        });
        self.joint_reduce
            .assoc_fallback
            .set_staged_disposal_in_flight(true);
    }

    /// Whether a stranded staged disposal still owns work: while set,
    /// no instance fold may run (its synchronous fallback mutations
    /// would break the disposal's budgeted cursors, and its record
    /// removal would drop the cursor's preserved reducer). The fold
    /// defers with a counted gap and retries after the disposal.
    pub(crate) fn staged_disposal_pending(&self) -> bool {
        self.disposal.staged_disposal.is_some()
    }

    /// Test-only pose of a pending staged disposal: one Joint
    /// instance with two staged heads over `ledger`, disposal
    /// started. The exit-hold twins pose through the coordinator
    /// wrapper, which passes the joint ledger the hold's drain
    /// polls with. Returns the posed instance for fold assertions.
    #[cfg(test)]
    pub(crate) fn pose_joint_staged_disposal_for_test(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> RegistryInstanceId {
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let caller = CallerId(7);
        let module_key = ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        };
        let _module = self.scripted_module_edge(module_key.clone(), caller);
        let key = InstanceKey::scripted(
            domain,
            ImageIdentity {
                task_cookie: 100,
                exec_id: 1,
            },
            InstanceId::from_raw(0),
            module_key,
        );
        self.note_instance(AdmittedInstance::scripted(key, caller));
        self.publish();
        let id = self
            .instances()
            .next()
            .expect("the posed registration retains its instance")
            .id;
        let record = self
            .instance_state
            .semantics
            .get_mut(&id)
            .expect("retained semantics");
        record.feed = JointStaging::select_joint_for_test();
        for position in 1..=2u64 {
            let session = 6000 + position;
            let facts = SemanticCall {
                function: "C_SignInit".into(),
                session,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 100 * position,
                ..SemanticCall::default()
            };
            let origin = EffectOrigin {
                function: "C_SignInit".into(),
                session,
                ts_ns: 100 * position,
            };
            record
                .feed
                .stage(facts, origin, position, ledger)
                .expect("the posed heads stage");
        }
        self.start_staged_disposal();
        assert!(
            self.staged_disposal_pending(),
            "the pose leaves a disposal pending"
        );
        self.note_feed_changed(id);
        id
    }

    /// Test-only read of the disposal feed-visit counter.
    #[cfg(test)]
    pub(crate) fn test_disposal_reads_for_test(&self) -> usize {
        self.disposal.test_disposal_reads.get()
    }

    /// Test-only reset of the disposal feed-visit counter.
    #[cfg(test)]
    pub(crate) fn reset_test_disposal_reads_for_test(&self) {
        self.disposal.test_disposal_reads.set(0);
    }

    /// Drive stranded staged disposal through the shared pre-debit
    /// gate (one leaf per feed visit, staged head, chain read,
    /// machine pop + terminal, payload drop, or open unbind).
    /// Returns whether disposal completed and the units spent (never
    /// above `budget`). Completion clears the cursor; without a
    /// started disposal it completes at once with no work.
    pub(crate) fn poll_staged_disposal(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
        budget: usize,
    ) -> (bool, usize) {
        use crate::semantics_objects::journal::LeafBudget;
        if budget == 0 {
            if self.disposal.staged_disposal.is_none() {
                return (true, 0);
            }
            return (false, 0);
        }
        let Some(mut cursor) = self.disposal.staged_disposal.take() else {
            return (true, 0);
        };
        let mut gate = LeafBudget::new(budget);
        loop {
            if gate.remaining() == 0 {
                self.disposal.staged_disposal = Some(cursor);
                let spent = gate.spent();
                debug_assert!(spent <= budget);
                return (false, spent);
            }
            if let Some((id, current)) = cursor.current.as_mut() {
                let id = *id;
                if !gate.try_charge() {
                    self.disposal.staged_disposal = Some(cursor);
                    let spent = gate.spent();
                    debug_assert!(spent <= budget);
                    return (false, spent);
                }
                #[cfg(test)]
                self.disposal
                    .test_disposal_reads
                    .set(self.disposal.test_disposal_reads.get() + 1);
                let Some(record) = self.instance_state.semantics.get_mut(&id) else {
                    // The instance under disposal was removed (folded)
                    // while its cursor — with its preserved reducer of
                    // already-disposed completions — was in flight. Those
                    // unknown-key rows vanish with the cursor; count the
                    // loss as a named gap, never silently. Unreachable
                    // while folds defer (see `take_instance_for_fold`),
                    // kept as defense-in-depth for future removal paths.
                    self.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: STAGED_DISPOSAL_INSTANCE_LOST_SUBJECT.into(),
                        reason: STAGED_DISPOSAL_INSTANCE_LOST_REASON.into(),
                        budget: None,
                        units: None,
                    });
                    cursor.current = None;
                    cursor.done_upto = Some(id);
                    continue;
                };
                let is_joint = record.feed.mode() == FeedMode::Joint;
                let feed = &mut record.feed;
                let feed_done = if is_joint {
                    current.poll(
                        feed,
                        ledger,
                        Some(&mut self.joint_reduce.assoc_fallback),
                        &mut self.joint_reduce.joint_keyuse,
                        &mut gate,
                    )
                } else {
                    // Pure feeds keep no preservation reducers; the
                    // fallback stays untouched and the shared key-use
                    // reducer sees no preserved summaries. Pass the live
                    // key-use handle through (unused on this path) to
                    // keep one poll shape.
                    current.poll(
                        feed,
                        ledger,
                        None,
                        &mut self.joint_reduce.joint_keyuse,
                        &mut gate,
                    )
                };
                if !feed_done {
                    self.disposal.staged_disposal = Some(cursor);
                    let spent = gate.spent();
                    debug_assert!(spent <= budget);
                    return (false, spent);
                }
                cursor.current = None;
                cursor.done_upto = Some(id);
                // The feed's disposal completed: its staging
                // drained, which may have kindled reseed
                // eligibility while its tick visit lags behind.
                self.note_feed_changed(id);
                continue;
            }
            if !gate.try_charge() {
                self.disposal.staged_disposal = Some(cursor);
                let spent = gate.spent();
                debug_assert!(spent <= budget);
                return (false, spent);
            }
            #[cfg(test)]
            self.disposal
                .test_disposal_reads
                .set(self.disposal.test_disposal_reads.get() + 1);
            // The ordered selection and the record borrow are one
            // visit: the mutable range yields the next record's
            // staged length and mode directly under the granted unit
            // (length and mode are field reads on the held record,
            // not further keyed lookups), so no second lookup runs
            // uncharged.
            let next = {
                use std::ops::Bound::{Excluded, Unbounded};
                let map = &mut self.instance_state.semantics;
                match cursor.done_upto {
                    None => map
                        .iter_mut()
                        .next()
                        .map(|(id, record)| (*id, record.feed.staged_len(), record.feed.mode())),
                    Some(done) => map
                        .range_mut((Excluded(done), Unbounded))
                        .next()
                        .map(|(id, record)| (*id, record.feed.staged_len(), record.feed.mode())),
                }
            };
            let Some((next_id, staged_len, mode)) = next else {
                self.joint_reduce
                    .assoc_fallback
                    .set_staged_disposal_in_flight(false);
                let spent = gate.spent();
                debug_assert!(spent <= budget);
                return (true, spent);
            };
            if staged_len == 0 {
                cursor.done_upto = Some(next_id);
                continue;
            }
            let is_joint = mode == FeedMode::Joint;
            cursor.current = Some((
                next_id,
                crate::semantics_key_use::FeedDisposalCursor::new(next_id, is_joint),
            ));
            continue;
        }
    }

    /// Abandon a pending stranded staged disposal for exit: the exit
    /// hold's bounded drain could not finish it. The undisposed
    /// calls' completions are lost with a counted named gap, never
    /// silently; the table ownership clears so terminal commits and
    /// folds proceed. A quiet no-op without a disposal.
    pub(crate) fn abandon_staged_disposal(&mut self) {
        if self.disposal.staged_disposal.take().is_none() {
            return;
        }
        self.joint_reduce
            .assoc_fallback
            .set_staged_disposal_in_flight(false);
        self.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: STAGED_DISPOSAL_ABANDONED_SUBJECT.into(),
            reason: STAGED_DISPOSAL_ABANDONED_REASON.into(),
            budget: None,
            units: None,
        });
    }
}
