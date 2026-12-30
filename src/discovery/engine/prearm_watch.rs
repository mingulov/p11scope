//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs
//! Owner of the pre-arm input's health and witness.

use super::*;

mod prearm_identity;
mod prearm_refresh;

owned_state! {
    pub(in crate::discovery::engine) struct EnginePrearmState {
        prearm: crate::prearm_module::PrearmState,
        /// Pre-arm witness verdicts (WU-13 P-C phase 2): None until a non-run
        /// start_session finalizes the witness; run sessions and failed
        /// startups leave it None (inert builder).
        prearm_witness: Option<BTreeMap<PinnedObjectId, WitnessProof>>,
        /// Live pre-arm witness between `discover_plan` and `start_session`
        /// (WU-13 P-C phase 2, §6.2): started before the scope-start stamp,
        /// finalized after attach. None without `--prearm-module`, when
        /// startup is unavailable, or once finalized.
        prearm_witness_live: Option<
            crate::attach::prearm_witness::StartupWitness<crate::attach::prearm_witness::LiveBackend>,
        >,
    }
}

impl EnginePrearmState {
    /// The pre-arm watches. The watch state decides its own transitions.
    pub(in crate::discovery::engine) fn watches(&self) -> &crate::prearm_module::PrearmState {
        &self.prearm
    }

    /// The capture's scope started at this instant.
    pub(in crate::discovery::engine) fn set_scope_start_ns(&mut self, scope_start_ns: Option<u64>) {
        self.prearm.set_scope_start_ns(scope_start_ns);
    }

    /// The module objects of the initial build: a module absent here at
    /// assembly was discovered late.
    pub(in crate::discovery::engine) fn record_initial_modules(
        &mut self,
        modules: impl IntoIterator<Item = (crate::plan::ModuleId, PinnedObjectId)>,
    ) {
        self.prearm.record_initial_modules(modules);
    }

    /// The objects the first scan itself found mapped.
    pub(in crate::discovery::engine) fn record_mapped_at_start(
        &mut self,
        objects: impl IntoIterator<Item = PinnedObjectId>,
    ) {
        self.prearm.record_mapped_at_start(objects);
    }

    /// The plan is built again before the session starts.
    pub(in crate::discovery::engine) fn restart(&mut self) {
        self.prearm.restart();
    }

    /// A plan was built: each pre-armed module in it gets its watch.
    pub(in crate::discovery::engine) fn create_watches(
        &mut self,
        modules: &[plan::ModuleSummary],
        declared: &BTreeMap<PinnedObjectId, BTreeSet<crate::plan::AttachKey>>,
        pinned: &PinnedObjects,
    ) {
        self.prearm.create_watches(modules, declared, pinned);
    }

    /// The ended `--pid` original's retirement deactivated a declared slot:
    /// its attach instant stays a fact.
    pub(in crate::discovery::engine) fn note_ended_pid_deactivation(
        &mut self,
        key: crate::plan::AttachKey,
        stamp: u64,
    ) {
        self.prearm.note_ended_pid_deactivation(key, stamp);
    }

    /// The finished witness has a verdict on `object`.
    pub(in crate::discovery::engine) fn has_verdict(&self, object: PinnedObjectId) -> bool {
        self.prearm_witness
            .as_ref()
            .is_some_and(|witness| witness.contains_key(&object))
    }

    /// The live witness started before the scope-start stamp.
    pub(in crate::discovery::engine) fn install_witness(
        &mut self,
        witness: Option<
            crate::attach::prearm_witness::StartupWitness<
                crate::attach::prearm_witness::LiveBackend,
            >,
        >,
    ) {
        self.prearm_witness_live = witness;
    }

    /// The session start failed: no verdict, and no live witness survives.
    pub(in crate::discovery::engine) fn drop_live_witness(&mut self) {
        self.prearm_witness_live = None;
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            prearm: crate::prearm_module::PrearmState::empty(),
            prearm_witness: None,
            prearm_witness_live: None,
        }
    }
}

impl Engine {
    /// Ends every pre-arm watch's tracking for an explicit cause, exactly
    /// once per watch, and re-renders the discovery records.
    pub(crate) fn end_prearm_watches_at(
        &mut self,
        cause: crate::render::PrearmWatchEnd,
        now: Option<u64>,
    ) {
        if self.prearm_watch.prearm.is_empty() {
            return;
        }
        self.prearm_watch.prearm.end_all(cause, now);
        self.retire_prematurely_ended_watch_slots();
        self.rerender_prearm_watches();
    }

    /// Closes the capture for every pre-arm watch (packet 6.13, R2-D1-4/5/7):
    /// final link evaluation, idle qualification over the closed interval
    /// (armed + clean terminal observation/scope/link health + no observed
    /// use), the end for `cause`, and the evidence-assembly merge of attach
    /// keys from real session stamps. `used` names modules with observed
    /// calls, or is absent when the terminal read cannot prove no use.
    /// `attach_failures` are the session's `(slot, reason)` failures
    /// for per-module health; `kernel`/`malformed_records` are the terminal
    /// call-observation health the run path sampled beside the reports.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_prearm_capture(
        &mut self,
        session: &impl EngineSession,
        cause: crate::render::PrearmWatchEnd,
        used: Option<&BTreeSet<plan::ModuleId>>,
        attach_failures: &[(u32, String)],
        now: Option<u64>,
        kernel: &crate::metrics::KernelEvidence,
        malformed_records: u64,
        hold: Option<crate::discovery::pause::PauseGateHold>,
        owned_run: bool,
        release_ns: Option<u64>,
    ) {
        // Shut down learning before assembly: the drain joins first so
        // no send is in flight, everything it sent stages now, and a
        // lost tail files loudly instead of vanishing silently.
        self.shutdown_file_learning();
        // Generic attach/window assembly is independent of the optional
        // pre-arm watch transitions below: a capture without pre-arm
        // watches still gets its late-discovery windows assembled.
        let mut lost_paths = Vec::new();
        if !self.prearm_watch.prearm.is_empty() {
            // F2: terminal health is computed before any link verification,
            // so a final link-only snapshot cannot advance the proven-clean
            // bound when the counters already show loss. Identity is
            // rechecked first for the same reason: a watched object whose
            // held-fd recheck fails has unproven identity, which gates its
            // bound, its idle claim and its end cause.
            let (identity, lost) = self.recheck_prearm_identity();
            lost_paths = lost;
            let link_gap = self.intake.physical_gap().open
                || self.intake.physical_gap().unknown
                || self.intake.physical_gap().episodes > 0
                || self.leader_exit.link_losses() > 0
                || self.losses.multi_rebuild_gaps() > 0;
            let objects: BTreeMap<plan::ModuleId, PinnedObjectId> = self
                .publish
                .plan()
                .modules
                .iter()
                .map(|module| (module.id, module.object))
                .collect();
            let mut module_of: BTreeMap<PinnedObjectId, plan::ModuleId> = BTreeMap::new();
            for (id, object) in &objects {
                module_of.insert(*object, *id);
            }
            let global_health = crate::prearm_module::PrearmHealth {
                discovery_ring_loss: self.publish.counters().ring_loss,
                discovery_state_failures: self.publish.counters().export_state_failures,
                discovery_read_failures: self.publish.counters().export_bounded_read_failures,
                discovery_truncated: self.intake.truncated(),
                malformed_discovery: self.intake.malformed(),
                discovery_abi_refusals: self.publish.counters().abi_refusals,
                kernel: *kernel,
                use_counts_known: used.is_some(),
                malformed_records,
                link_gap,
                own_attach_failures: false,
                identity_unproven: false,
            };
            let health_by_object = self.prearm_health_by_object(
                &global_health,
                attach_failures,
                &module_of,
                &identity,
            );
            let gate: BTreeMap<PinnedObjectId, bool> = health_by_object
                .iter()
                .map(|(object, health)| (*object, crate::prearm_module::idle_health_clean(health)))
                .collect();
            let global_clean = crate::prearm_module::idle_health_clean(&global_health);
            self.refresh_prearm_liveness_gated(session, now, &gate, global_clean, &identity);
            for (object, watch) in self.prearm_watch.prearm.watches_mut() {
                // Use the same gate for verification and truncation.
                let health = health_by_object
                    .get(object)
                    .copied()
                    .unwrap_or(global_health);
                let clean = crate::prearm_module::idle_health_clean(&health);
                if let Some(module) = module_of.get(object) {
                    watch.evaluate_idle(used.is_some_and(|ids| ids.contains(module)), clean);
                }
                if !clean && watch.render().state == crate::render::PrearmWatchState::Armed {
                    watch.end(crate::prearm_module::prearm_loss_cause(&health), now);
                }
            }
            self.prearm_watch.prearm.end_all(cause, now);
            // F3: a change detected after the stop must not extend the
            // published bound past it.
            self.prearm_watch.prearm.clamp_all_to_stop(now);
            self.rerender_prearm_watches();
        }
        let stamps: BTreeMap<u32, u64> = self
            .publish
            .plan()
            .slots
            .iter()
            .filter_map(|slot| {
                session
                    .slot_attached_at(slot.index)
                    .map(|stamp| (slot.index, stamp))
            })
            .collect();
        // R2-D1-6 proofs behind explicitly empty windows: the pause-gate
        // producer for owned `run` holds; later producers extend this map.
        let mut proofs = BTreeMap::new();
        proofs.extend(Self::pause_gate_exactness_proofs(
            self.prearm_watch.prearm.watches(),
            self.publish.plan(),
            &stamps,
            hold,
            owned_run,
            release_ns,
        ));
        // Owned `run` sessions never see ordering proofs, even with a
        // planted verdict: the witness is dropped at finalize (§3 guard),
        // and the call site withholds the verdict independently.
        let verdict = if owned_run {
            &None
        } else {
            &self.prearm_watch.prearm_witness
        };
        proofs.extend(Self::ordering_evidence_exactness_proofs(
            self.prearm_watch.prearm.watches(),
            self.publish.plan(),
            &stamps,
            verdict,
            self.prearm_watch.prearm.scope_start_ns(),
            self.publish.pinned(),
        ));
        let first_stamps: BTreeMap<plan::AttachKey, (Option<u64>, u64)> = self
            .publish
            .plan()
            .slots
            .iter()
            .filter_map(|slot| {
                let key = plan::AttachKey::of(slot);
                session.key_first_attach(key).map(|first| (key, first))
            })
            .collect();
        self.publish.write_attach_windows(
            &self.prearm_watch.prearm,
            &stamps,
            &first_stamps,
            &proofs,
        );
        let learned = self.learn.staged_pairs();
        let seen = super::publish::SeenUse {
            begins_ns: session.attach_mono_ns(),
            went_on: self.learn.used_early(),
            never_hooked: self.learn.never_hooked(),
            learned: &learned,
            programs_are_held: owned_run && !self.owned_run.members_not_held(),
        };
        let hooked_at = |object, keys: &[plan::AttachKey]| {
            let own = keys.iter().filter_map(|key| session.key_first_attach(*key));
            own.map(|(_, at)| at)
                .chain(session.last_point_of(object))
                .max()
        };
        self.publish
            .judge_early_use(&self.prearm_watch.prearm, &seen, hooked_at);
        module_only::file_unproven_module_only_gaps(self);
        self.file_lost_named_paths(&lost_paths);
        self.publish_terminal_learned_records();
        if !self.prearm_watch.prearm.is_empty() {
            // Retire after assembly: deactivation unresolves declared keys,
            // and the stamps are historical facts the assembly must still read.
            self.retire_prematurely_ended_watch_slots();
        }
    }

    /// Records the capture's scope start (the `run` path overrides the
    /// discover-entry instant with its pre-spawn instant).
    pub(crate) fn set_scope_start_ns(&mut self, scope_start_ns: Option<u64>) {
        self.prearm_watch.prearm.set_scope_start_ns(scope_start_ns);
    }

    /// Current link facts for one watch's declared set: a key counts as
    /// linked only through an active plan slot with a live session link.
    pub(in crate::discovery::engine) fn declared_links(
        &self,
        id: PinnedObjectId,
        session: &impl EngineSession,
    ) -> Vec<crate::prearm_module::DeclaredLink> {
        self.prearm_watch
            .prearm
            .get(id)
            .map(|watch| {
                watch
                    .declared()
                    .iter()
                    .map(|key| {
                        let index = self.publish.plan().slot_index_for_key(*key);
                        let active =
                            index.is_some_and(|index| self.publish.plan().is_active(index));
                        let linked =
                            active && index.is_some_and(|index| session.has_slot_link(index));
                        let stamped_at = if active {
                            index.and_then(|index| session.slot_attached_at(index))
                        } else {
                            None
                        };
                        crate::prearm_module::DeclaredLink {
                            key: *key,
                            linked,
                            stamped_at,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Deactivates the plan slots of prematurely ended watches
    /// (`object_changed`, `health_loss`, `scope_uncertain`, `attached`):
    /// no probe for them attaches after their `until_ns`, and the ordinary
    /// `is_active` machinery agrees. Natural closes (`scope_end`, `stop`)
    /// end the capture itself, so their slots stay untouched.
    pub(in crate::discovery::engine) fn retire_prematurely_ended_watch_slots(&mut self) {
        use crate::render::PrearmWatchEnd::*;
        let premature: BTreeSet<plan::AttachKey> = self
            .prearm_watch
            .prearm
            .watches()
            .values()
            .filter(|watch| {
                matches!(
                    watch.ended_by(),
                    Some(ObjectChanged) | Some(HealthLoss) | Some(ScopeUncertain) | Some(Attached)
                )
            })
            .flat_map(|watch| watch.declared().iter().copied())
            .collect();
        let indices: Vec<u32> = premature
            .iter()
            .filter_map(|key| self.publish.plan().slot_index_for_key(*key))
            .collect();
        self.publish.end_watched_slots(indices);
    }
}
