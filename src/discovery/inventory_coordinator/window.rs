//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use crate::discovery::inventory_attach_set::EndpointId;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The run's lifecycle-ring high-water so far, for the stage-timings
    /// pass lines. `None` until a native drain stages (the scan lane).
    pub(crate) fn lifecycle_high_water_bytes(&self) -> Option<u64> {
        self.lifecycle_high_water_bytes
    }

    /// Test-only scripted maps-domain answers by path (strict when
    /// set).
    #[cfg(test)]
    pub(crate) fn set_scripted_maps_identities(
        &mut self,
        answers: std::collections::HashMap<String, (u64, u64)>,
    ) {
        self.exe_resolver.set_scripted_maps_identities(answers);
    }

    /// Terminal pre-arm close: final link evaluation, a last held-fd refresh
    /// (a change detected here ends its watch with the exact bracket),
    /// health truncation at the last proven-clean bound, then every watch
    /// ends for `cause` exactly once, clamped to the frozen first stop. The
    /// frozen boundary (`end_capture_coverage` or `freeze_prearm_stop`) wins
    /// over the passed instant, so the published interval excludes the blind
    /// tail past the detach. A `None` boundary means the stop instant is
    /// unknown: coverage ends stay unknown. The run loop stages this before
    /// its final commit; the final view reads the rows directly.
    pub(crate) fn finish_prearm_watches(
        &mut self,
        cause: crate::render::PrearmWatchEnd,
        now: Option<u64>,
    ) {
        if self.prearm_state.is_empty() {
            return;
        }
        // The frozen first-stop boundary wins over any later read.
        let stop = self.prearm_stop.unwrap_or(now);
        let unknown_stop = stop.is_none();
        // Health state before any link verification: a final link-only
        // snapshot must not advance the proven-clean bound when the
        // counters already show loss. The sticky first loss counts too: a
        // mid-run counter rise or unreadable health truncates even when a
        // later sweep reads clean.
        let (health_dirty, loss_cause) = match self.capture.as_ref() {
            Some(capture) if capture.unproven.is_some() => {
                (true, crate::render::PrearmWatchEnd::ScopeUncertain)
            }
            Some(capture)
                if capture.prearm_first_loss.as_ref().is_some_and(|loss| {
                    loss.cause == crate::render::PrearmWatchEnd::ScopeUncertain
                }) =>
            {
                (true, crate::render::PrearmWatchEnd::ScopeUncertain)
            }
            Some(capture)
                if capture.health_unproven.is_some()
                    || capture.pairs_unproven.is_some()
                    || capture.pairs_uncounted.is_some()
                    || capture.prearm_first_loss.is_some() =>
            {
                (true, crate::render::PrearmWatchEnd::HealthLoss)
            }
            _ => (false, cause),
        };
        // Final link evaluation: unarmed watches arm from the landed
        // stamps; armed watches verify their links stay up. A dirty
        // terminal verifies presence without advancing the bound.
        let links_by_object = self.prearm_links_by_object();
        for (object, links) in &links_by_object {
            if let Some(watch) = self.prearm_state.get_mut(*object) {
                watch.evaluate_arm(links);
                watch.verify_links(links, if health_dirty { None } else { stop });
            }
        }
        let _ = self.refresh_prearm_object_changes_inner(unknown_stop);
        // A health-dirty armed watch truncates at the last proven-clean
        // bound instead of riding to the natural end. When a mid-run loss
        // latched the sticky first loss, the bound is the earlier of that
        // first loss (`min(clean_before, baseline)`) and the terminal clean
        // read, so a later clean sweep cannot extend past the loss. The
        // bound never falls below the arm instant: no clean proof after
        // arming caps the claim to the arm itself, never to an end before
        // its start.
        if health_dirty {
            let (clean, first_loss) = self
                .capture
                .as_ref()
                .map(|capture| (capture.last_clean_ns, capture.prearm_first_loss))
                .unwrap_or((None, None));
            let ids: Vec<crate::discovery::identity::PinnedObjectId> =
                self.prearm_state.watches().keys().copied().collect();
            for id in ids {
                let armed_since = self.prearm_state.get(id).and_then(|watch| {
                    (watch.render().state == crate::render::PrearmWatchState::Armed)
                        .then(|| watch.render().since_ns)
                        .flatten()
                });
                let Some(since) = armed_since else {
                    continue;
                };
                let first_bound = first_loss.map(|loss| {
                    let base = loss
                        .clean_before_ns
                        .map_or(loss.baseline_ns, |clean| clean.min(loss.baseline_ns));
                    base.max(since)
                });
                let current_bound = clean.map(|proven| proven.max(since));
                let bound = match (first_bound, current_bound) {
                    (Some(first), Some(current)) => Some(first.min(current)),
                    (Some(first), None) => Some(first),
                    (None, Some(current)) => Some(current),
                    (None, None) => None,
                };
                if let Some(watch) = self.prearm_state.get_mut(id) {
                    watch.cap_verified_to(bound);
                    watch.end(loss_cause, stop);
                }
            }
        }
        self.prearm_state.end_all(cause, stop);
        self.prearm_state.clamp_all_to_stop(stop);
    }

    /// Mark that this run will attempt the no-manifest scan seal,
    /// so absorb keeps the per-pass mint sources (and their pins)
    /// the attempt consumes. Called by the driver when it arms
    /// its deferred scan seal, before the first pass.
    pub(crate) fn note_scan_mint_requested(&mut self) {
        self.scan_mint_requested = true;
    }

    /// Whether absorb stashes scan-mint sources for this run (every
    /// production run whose scan seal is armed).
    pub(crate) fn scan_mint_requested(&self) -> bool {
        self.scan_mint_requested
    }

    /// The no-manifest scan mint (DEMO-4), over the same retained
    /// engine facts as [`Self::prepare_semantic_subset`].
    pub(crate) fn prepare_scan_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        // Cloned, never consumed: one lane start mints twice
        // (attach + convert subsets must agree), and a refused
        // start retries on a later pass whose absorb refills the
        // stash with fresher tables anyway.
        let sources = self.scan_mint_sources.clone();
        match self.scan_mint_admission.clone() {
            Some(admitted) => {
                let (preparation, displaced) = self.semantic_inputs.prepare_scan_admitting(
                    &mut self.engine,
                    sources,
                    &admitted,
                );
                self.reclaim_displaced_pins(displaced);
                let minted: BTreeSet<_> = preparation
                    .subset
                    .as_ref()
                    .map(|subset| {
                        subset
                            .required()
                            .keys()
                            .filter_map(|id| subset.pins().content_key(*id))
                            .collect()
                    })
                    .unwrap_or_default();
                self.scan_mint_missing = admitted.difference(&minted).cloned().collect();
                preparation
            }
            None => {
                let (preparation, displaced) = self
                    .semantic_inputs
                    .prepare_scan_start(&mut self.engine, sources);
                self.reclaim_displaced_pins(displaced);
                preparation
            }
        }
    }

    /// Pins a start mint split off own opened files: they close on the
    /// reclaim worker, never on the main loop.
    pub(super) fn reclaim_displaced_pins(
        &mut self,
        displaced: Option<crate::discovery::identity::DisplacedPins>,
    ) {
        if let Some(displaced) = displaced.filter(|displaced| !displaced.is_empty()) {
            self.pass_reclaim.hand_off(displaced);
        }
    }

    /// The unrestricted scan mint the scan seal's settle peeks at: every
    /// complete provider in the current scan, whatever the admission.
    pub(crate) fn peek_scan_semantic_subset(&mut self) -> semantics::SubsetPreparation {
        let sources = self.scan_mint_sources.clone();
        self.semantic_inputs.prepare_scan(&mut self.engine, sources)
    }

    /// This pass's attach-decision notes, for the verbose per-pass
    /// lines. Replaced by every absorb.
    pub(crate) fn attach_decisions(&self) -> &DecisionLog {
        &self.last_pass_decisions
    }

    /// Stages decision notes without an absorb, so the progress
    /// renderer test can pin the verbose lines directly.
    #[cfg(test)]
    pub(crate) fn stage_decisions_for_test(&mut self, decisions: DecisionLog) {
        self.last_pass_decisions = decisions;
    }

    /// Take queued reseed images for fresh births, clearing the queue
    /// (tests only: the Births tail pops bounded work items).
    #[cfg(test)]
    pub(crate) fn drain_joint_reseed_queue(&mut self) -> Vec<p11scope_ebpf_common::ImageIdentity> {
        self.registry.drain_joint_reseed_queue()
    }

    /// Queue reseed images for live Joint feeds after a voided
    /// collect. Returns how many images were queued.
    pub(crate) fn queue_reseed_for_joint_feeds(&mut self) -> usize {
        self.registry.queue_reseed_for_joint_feeds()
    }

    /// Queue reseed images for feeds waiting on a rebirth. Returns
    /// how many images were queued.
    pub(crate) fn queue_reseed_for_awaiting_feeds(&mut self) -> usize {
        self.registry.queue_reseed_for_awaiting_feeds()
    }

    /// Tick one quantum off every queued feed's stuck-degrade
    /// cooldown. Returns popped tick-queue entries.
    pub(crate) fn tick_reseed_cooldowns(&mut self) -> usize {
        self.registry.tick_reseed_cooldowns()
    }

    /// Borrow the canonical capture owner without changing its model or
    /// ledger. Collected refresh checks original raw custody through this
    /// same ledger while independently reserving provider storage.
    pub(crate) fn joint_capture(
        &self,
    ) -> &crate::semantics_objects::journal::joint_driver::JointCaptureOwner {
        &self.joint_capture
    }

    /// Borrow the canonical capture owner for raw custody and publication,
    /// preserving its model history and reservation ledger.
    #[cfg_attr(not(test), allow(dead_code))] // Staged collection port; ordinary Joint is inactive.
    pub(crate) fn joint_capture_mut(
        &mut self,
    ) -> &mut crate::semantics_objects::journal::joint_driver::JointCaptureOwner {
        &mut self.joint_capture
    }

    /// Deliver one H8 seal to an instance's Joint feed through the
    /// capture owner's ledger: the test-side seal tick, borrowing the
    /// registry and the owner disjointly exactly like publication.
    /// Production has no grants until the joint seal tick lands.
    #[cfg(test)]
    pub(crate) fn deliver_joint_seal_through_owner(
        &mut self,
        id: crate::discovery::caller_registry::instance_input::RegistryInstanceId,
        seal: &crate::semantics_objects::journal::SealSuccess,
        model: &crate::semantics_objects::ObjectSemantics,
    ) -> crate::semantics_key_use::SealApplyOutcome {
        let ledger = self.joint_capture.ledger_mut();
        self.registry
            .deliver_joint_algorithm_seal_for_test(id, seal, model, ledger)
    }

    /// Test quiescence for FD-census tests: the reclaim worker drops
    /// handed values asynchronously, so a census right after a pass
    /// races it. Drive the custody and wait until every handed value
    /// has dropped. False on timeout (a stuck worker). Production
    /// never waits.
    #[cfg(test)]
    pub(crate) fn wait_reclaim_idle(&mut self, timeout: std::time::Duration) -> bool {
        self.pass_reclaim.wait_reclaim_idle(timeout)
    }

    /// Enter the terminal/stop-time gap phase: gaps staged from now on
    /// carry the terminal flag and may use the headroom above the bound.
    /// The lane enters it when stopping (stop request, plus the lane stop
    /// for bare stops), before staging any terminal disclosure.
    pub(crate) fn enter_terminal_phase(&mut self) {
        self.terminal_phase_entered = true;
        self.registry.enter_terminal_phase();
    }

    /// Folds up to one credit of stashed stop-backlog ids, skipping ids
    /// a receipt already folded (their original attribution stands,
    /// even if membership changed since). True while ids remain: the
    /// cooperative stop resumes on its next step, the blocking stop
    /// loops, and both finish before `end_capture_coverage` consumes
    /// the folds. Each id costs one indexed folded-probe plus one
    /// indexed owner lookup, fanning out to every module currently
    /// claiming it.
    pub(crate) fn drain_stop_backlog(&mut self) -> bool {
        for _ in 0..STOP_BACKLOG_IDS_PER_DRAIN {
            let Some(id) = self.stop_backlog_pending.pop() else {
                break;
            };
            if !self.folded_deferral_ids.contains(&id) {
                fold_deferred_id(
                    &mut self.deferral_folds,
                    &mut self.folded_deferral_ids,
                    &self.attach_set,
                    id,
                );
            }
        }
        !self.stop_backlog_pending.is_empty()
    }

    /// Whether `caller` (at `pid`) is the capture's scope incarnation.
    /// Binds the first matching caller.
    pub(super) fn capture_scope_verdict(&mut self, caller: CallerId, pid: u32) -> ScopeVerdict {
        let Some(capture) = self.capture.as_mut() else {
            return ScopeVerdict::Outside;
        };
        let scope = match capture.scope {
            CaptureScopeCoverage::System => return ScopeVerdict::Inside,
            CaptureScopeCoverage::Cgroup => return ScopeVerdict::Cgroup,
            CaptureScopeCoverage::Pid(scope) => scope,
        };
        if scope.pid != pid {
            return ScopeVerdict::Outside;
        }
        let start_time = self
            .adapter
            .record(caller)
            .and_then(|record| record.start_time);
        match (scope.start_time, start_time) {
            (Some(expected), Some(actual)) if expected != actual => return ScopeVerdict::Outside,
            (Some(_), Some(_)) => {}
            _ => return ScopeVerdict::Unproven,
        }
        match capture.bound {
            None => {
                capture.bound = Some(caller);
                ScopeVerdict::Inside
            }
            Some(bound) if bound == caller => ScopeVerdict::Inside,
            // Same incarnation, later image: an exec the entries may not
            // follow (custody reports it too).
            Some(_) => ScopeVerdict::LaterImage,
        }
    }

    /// Refuse one scan pass after `stop` (H6 slice 2): no pass number is
    /// consumed and nothing is scanned, reconciled, or projected.
    pub(super) fn stopped_pass_report(&mut self, what: &str) -> PassReport {
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "scan refused after stop".into(),
            reason: format!(
                "the coordinator stopped; {what} starts no new scan, attach, \
                 successor admission, or retry"
            ),
            budget: None,
            units: None,
        });
        PassReport {
            pass: self.passes,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        }
    }

    /// Share only the attach set's bounded, original held-file proofs with
    /// the next collection. Scan-pinned callers need not own an Engine view.
    pub(super) fn collector_budget(
        &self,
        budget: crate::discovery::scan::CaptureWorkBudget,
        semantic_capture_live: bool,
    ) -> crate::discovery::scan::CaptureWorkBudget {
        let objects: BTreeSet<_> = self
            .attach_set
            .endpoints()
            .map(|entry| entry.object)
            .collect();
        let targets: Vec<_> = objects
            .into_iter()
            .filter_map(|object| self.attach_set.target(object))
            .collect();
        // Any live native owner may watch these retained files. This negative
        // snapshot includes changed/unproved targets that the positive mapped
        // identity cache deliberately refuses; it grants no proof authority.
        let exclusions = if self.capture.is_some() || semantic_capture_live {
            crate::discovery::kernel_identity::KernelAnchorExclusions::from_targets(
                targets.iter().copied(),
            )
        } else {
            crate::discovery::kernel_identity::KernelAnchorExclusions::default()
        };
        let mut out = budget
            .with_retained_mapped_identities(
                crate::discovery::identity::RetainedMappedIdentities::from_targets(targets),
            )
            .with_kernel_anchor_exclusions(exclusions);
        // The collector budget is a fresh copy, but it scans for this
        // run: it inherits the run's `--exclude-module` inputs so
        // inventory-native passes skip and record excluded files.
        out.set_excludes(self.engine.budget.excludes().to_vec());
        out
    }

    /// The pass's collection as an owned job (Task 6 C5.7): it reads
    /// `/proc` only, over its own copies of the run's fixed hints and hooks,
    /// and hands back its catalog. It borrows nothing of the coordinator, so
    /// it can run on a worker thread while the caller keeps servicing the
    /// native capture; every registry and binder mutation stays with
    /// `apply_catalog` on the caller's thread.
    pub(crate) fn collector(
        &self,
        scope: InventoryScope,
        max_scan_pids: Option<usize>,
        progress: crate::scope::inventory_cgroup::CollectionProgress,
    ) -> impl FnOnce() -> Result<crate::inspect_system::Catalog> + Send + 'static {
        // The catalog lowers its admission under the Inventory policy and
        // budget the attach set enforces, never the Detailed slot ceiling
        // `inspect` reports.
        let cgroup_requires_transaction = matches!(self.engine.scope, Scope::Cgroup { .. });
        let policy = crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget());
        let hints = self.engine.module_hints.clone();
        let hooks = self.engine.hooks.clone();
        let manifests = self.count_manifests.clone();
        let (prior_objects, prior_bytes) = self.prearm_prior;
        let mut budget =
            self.collector_budget(crate::discovery::scan::CaptureWorkBudget::default(), false);
        budget.set_progress(progress);
        let tiers = self.tiers_for_selection();
        let priors = self.priors_for_collection();
        move || {
            if cgroup_requires_transaction {
                bail!("cgroup inventory requires the bounded scoped collection job");
            }
            match scope {
                InventoryScope::Pid(pid) => {
                    crate::inspect_system::collect_pid_with_count_manifests(
                        pid,
                        &hints,
                        &hooks,
                        policy,
                        budget,
                        &manifests,
                        prior_objects,
                        prior_bytes,
                    )
                }
                InventoryScope::System => crate::inspect_system::collect_with_count_manifests(
                    &hints,
                    &hooks,
                    max_scan_pids,
                    policy,
                    budget,
                    &tiers,
                    &manifests,
                    prior_objects,
                    prior_bytes,
                    &priors,
                    false,
                ),
            }
        }
    }

    /// The D3d System pass with capture-owned identity state: the job
    /// shares the `Send` disclosure state plus the one capture-owned
    /// session, taken for this pass and returned afterwards. PID scope
    /// ignores the handle and stays userspace without identity output.
    pub(crate) fn collector_with_identity(
        &self,
        scope: InventoryScope,
        max_scan_pids: Option<usize>,
        shared: crate::inspect_system::IdentityShared,
        semantic_capture_live: bool,
        progress: crate::scope::inventory_cgroup::CollectionProgress,
    ) -> impl FnOnce() -> Result<crate::inspect_system::Catalog> + Send + 'static {
        let cgroup_requires_transaction = matches!(self.engine.scope, Scope::Cgroup { .. });
        let policy = crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget());
        let hints = self.engine.module_hints.clone();
        let hooks = self.engine.hooks.clone();
        let manifests = self.count_manifests.clone();
        let (prior_objects, prior_bytes) = self.prearm_prior;
        let mut budget = self.collector_budget(
            crate::discovery::scan::CaptureWorkBudget::default(),
            semantic_capture_live,
        );
        budget.set_progress(progress);
        let tiers = self.tiers_for_selection();
        let priors = self.priors_for_collection();
        move || {
            if cgroup_requires_transaction {
                bail!("cgroup inventory requires the bounded scoped collection job");
            }
            match scope {
                InventoryScope::Pid(pid) => {
                    crate::inspect_system::collect_pid_with_count_manifests(
                        pid,
                        &hints,
                        &hooks,
                        policy,
                        budget,
                        &manifests,
                        prior_objects,
                        prior_bytes,
                    )
                }
                InventoryScope::System => crate::inspect_system::collect_system_with_identity(
                    &hints,
                    &hooks,
                    max_scan_pids,
                    policy,
                    shared,
                    budget,
                    &tiers,
                    &manifests,
                    prior_objects,
                    prior_bytes,
                    &priors,
                ),
            }
        }
    }

    /// Prepare one bounded cgroup job over exactly the root retained by the
    /// engine. A legacy System/PID job can never stand in for this request.
    #[cfg_attr(not(test), allow(dead_code))] // Cg4 supplies the runtime owner.
    pub(crate) fn cgroup_collector(
        &mut self,
        state: CgroupWalkState,
        limits: CgroupWalkLimits,
        control: CollectionControl,
        max_scan_pids: Option<usize>,
        progress: crate::scope::inventory_cgroup::CollectionProgress,
    ) -> Result<impl FnOnce() -> CgroupCollection + Send + 'static> {
        self.cgroup_collector_observed(state, limits, control, max_scan_pids, None, progress)
    }

    /// Stash the last valid progress summary before the bundle leaves
    /// for a worker. Only non-empty bundles update the stash (an empty
    /// take is a first pass or a post-discard restart, never new
    /// information); a converged bundle clears it. The stash stays
    /// meaningful only while the worker owns the bundle or a return
    /// was discarded; an accepted return replaces it outright (see
    /// [`Self::replace_scan_progress_stash`]).
    pub(super) fn stash_scan_progress(&mut self) {
        if self.cgroup_file_facts.has_decode_cursors() {
            self.last_scan_progress = self.cgroup_file_facts.scan_progress_totals();
        }
        self.stash_history_refusals();
    }

    /// Keep the run's counted resume-history refusals on the
    /// coordinator: the bundle's total only rises while the bundle lives
    /// (refusals never uncount), so the stash takes the larger of the
    /// two — a carried total is never added twice, and a worker's
    /// unreturned refusals never count. The stash outlives worker
    /// custody and a discarded return.
    pub(super) fn stash_history_refusals(&mut self) {
        self.history_refusals = self
            .history_refusals
            .max(self.cgroup_file_facts.resume_observation().history_refused);
    }

    /// Replace the stashed progress summary with the returned bundle's
    /// current progress, unconditionally: an accepted worker return
    /// brings the bundle home, so its progress — or its converged or
    /// empty absence — is current. A sole hinted object that unmapped
    /// before the next pass returns an empty bundle; the stash must
    /// clear instead of projecting the old live progress as a pending
    /// resume.
    pub(super) fn replace_scan_progress_stash(&mut self) {
        self.last_scan_progress = self.cgroup_file_facts.scan_progress_totals();
        self.stash_history_refusals();
    }

    /// The live in-progress gap for the terminal view: when decode
    /// cursors are unfinished (a run stopped before converging), the
    /// terminal names it with global done/total instead of leaving the
    /// incompleteness silent. `None` once converged (or when no scan
    /// ever ran): per-pass in-progress gaps never accumulate, so the
    /// converged terminal shows no stale gap. Reads the carried bundle
    /// first, the stashed summary while the worker owns the bundle.
    pub(crate) fn live_scan_progress_gap(&self) -> Option<crate::inventory_present::GapView> {
        self.cgroup_file_facts
            .scan_progress_totals()
            .or(self.last_scan_progress)
            .map(|(done, total, tables)| crate::inventory_present::GapView {
                caller: None,
                module: None,
                pid: None,
                subject: crate::discovery::scan_pass::SCAN_IN_PROGRESS_SUBJECT.to_string(),
                reason: crate::discovery::scan_pass::scan_in_progress_reason(done, total, tables),
                budget: None,
                repeats: 1,
            })
    }

    /// The named resume-history capacity refusal for the terminal view:
    /// unfinished work the snapshot resume history could not admit is
    /// counted and named, never dropped silently. Reads the home bundle
    /// and the coordinator's stash, so the count survives worker custody
    /// and a discarded return. `None` when nothing was refused.
    pub(crate) fn live_scan_history_gap(&self) -> Option<crate::inventory_present::GapView> {
        let refused = self
            .history_refusals
            .max(self.cgroup_file_facts.resume_observation().history_refused);
        (refused > 0).then(|| crate::inventory_present::GapView {
            caller: None,
            module: None,
            pid: None,
            subject: crate::discovery::scan_pass::SCAN_RESUME_HISTORY_FULL_SUBJECT.to_string(),
            reason: crate::discovery::scan_pass::scan_resume_history_full_reason(refused),
            budget: None,
            repeats: 1,
        })
    }

    /// The counted membership-walk row for the terminal view: passes
    /// whose walk stopped on the shared work limit while decode cursors
    /// were unfinished record no per-pass transaction row, so the run
    /// names them here until a complete walk follows. `None` when the
    /// latest walks were complete.
    pub(crate) fn live_walk_incomplete_gap(&self) -> Option<crate::inventory_present::GapView> {
        let passes = self.walk_incomplete_passes;
        (passes > 0).then(|| crate::inventory_present::GapView {
            caller: None,
            module: None,
            pid: None,
            subject: CGROUP_WALK_INCOMPLETE_SUBJECT.to_string(),
            reason: cgroup_walk_incomplete_reason(passes),
            budget: None,
            repeats: 1,
        })
    }

    pub(crate) fn cgroup_collector_observed(
        &mut self,
        state: CgroupWalkState,
        limits: CgroupWalkLimits,
        control: CollectionControl,
        max_scan_pids: Option<usize>,
        observer: Option<crate::cgroup_stop_acceptance::Observer>,
        progress: crate::scope::inventory_cgroup::CollectionProgress,
    ) -> Result<impl FnOnce() -> CgroupCollection + Send + 'static> {
        let Scope::Cgroup { dir, .. } = &self.engine.scope else {
            bail!("scoped cgroup collection requires a retained cgroup root");
        };
        let crate::discovery::scan::DiscoveryPolicy::Inventory(work) = self.engine.budget.policy()
        else {
            bail!("cgroup inventory collection requires the immutable Inventory work policy");
        };
        // Hand the previous pass's file-derived facts to this pass's fresh
        // budget. The take happens only after the request is known valid:
        // a refused collector keeps the facts for the next attempt.
        // The root Arc clones first so the scope borrow ends before the
        // stash and take borrow mutably.
        let root = Arc::clone(dir);
        self.stash_scan_progress();
        let carried = std::mem::take(&mut self.cgroup_file_facts);
        let request = CgroupCollectRequest {
            root,
            fence: self.cgroup_fence.issue(),
            state,
            limits,
            control,
            max_scan_pids,
            scan_budget: self.collector_budget(
                crate::discovery::scan::CaptureWorkBudget::for_inventory(work)
                    .with_retained_file_facts(carried),
                false,
            ),
            observer,
            count_manifests: self.count_manifests.clone(),
            prearm_prior: self.prearm_prior,
            progress,
            #[cfg(test)]
            scripted_member_gaps: Vec::new(),
            #[cfg(test)]
            scripted_member_gaps_only: None,
        };
        let hints = self.engine.module_hints.clone();
        let hooks = self.engine.hooks.clone();
        let policy = crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget());
        Ok(move || {
            crate::inspect_system::inventory_cgroup::collect(request, &hints, &hooks, policy)
        })
    }

    /// Store custody until commit, reconcile old lifecycle only, and withhold
    /// all new facts. The final grouped sample runs inside commit_batch.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn apply_cgroup_collection(
        &mut self,
        mut collection: CgroupCollection,
        now_ns: u64,
    ) -> Result<PassReport> {
        if self.publication_pending() {
            bail!("the previous Joint publication retains its cgroup continuation");
        }
        if self.stopped {
            bail!(
                "the coordinator stopped; the collection starts no new scan, attach, \
                 successor admission, or retry"
            );
        }
        let Scope::Cgroup { dir, .. } = &self.engine.scope else {
            bail!("scoped cgroup collection cannot apply to a PID/System coordinator");
        };
        if !collection.issued_by(&self.cgroup_fence) {
            bail!("cgroup collection was not issued by this coordinator");
        }
        if !Arc::ptr_eq(dir, collection.root()) {
            bail!("cgroup collection retained a different root from the coordinator");
        }
        if self.pending_cgroup.is_some() || self.completed_cgroup.is_some() {
            bail!(
                "previous cgroup transaction must be committed and its continuation consumed first"
            );
        }
        // Keep this pass's file-derived facts for the next pass. They are
        // keyed and pin-validated per opened file, so reuse never outlives
        // a file change. The bundle left the coordinator when the
        // collector took it; a collection discarded between that take and
        // this point (worker failure, stop, or a refusal above) leaves the
        // coordinator without facts, so the next pass re-reads instead of
        // reusing anything stale. This accepted return replaces the stash
        // outright (an empty bundle clears it); only worker custody or a
        // discarded return keeps the older summary.
        self.cgroup_file_facts = collection.take_retained_file_facts();
        let work = collection.work();
        self.drop_departed_decode_generations(&collection, &work);
        self.replace_scan_progress_stash();
        let events = self
            .adapter
            .reconcile_scoped(now_ns, &mut || work.charge(5));
        self.apply_reconcile_events(&events, now_ns);
        // Any history absent from this bounded pass stays live and uncertain;
        // a partial census is never an exit or physical-unmap proof. The
        // marker is provisional, not an early placeholder: the commit tail
        // proves continued authority or stages the genuine uncertainty,
        // never before the catalog is known. The loop charges nothing:
        // records are admission-bounded (one marker per live caller), and
        // failed walks exhaust the collection work that a charge would
        // draw on — those passes need their markers most.
        for record in self.adapter.records() {
            if !record.retired {
                self.pending_adjudication.insert(record.id, record.pid);
            }
        }
        let scanned = collection.member_pids().count();
        self.pending_cgroup = Some((collection, now_ns));
        let pass = self.passes;
        self.passes += 1;
        Ok(PassReport {
            pass,
            scanned,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events,
            timings: crate::timing::StageTimings::new(),
        })
    }

    /// One rotation step over a drain-ordered `(key, stamp, pid)`
    /// snapshot: sorts by `(stamp, pid)` when over budget or resuming,
    /// takes up to one sweep bound past the cursor (a cursor past
    /// every entry restarts from the oldest — removals since last
    /// pass can only shrink the snapshot), and advances the cursor
    /// past the taken window (ties advance by consumed count, so no
    /// position starves). Returns the taken slice bounds. Shared by
    /// the age drain and both victim sweeps so rotation, tie-advance
    /// and wrap behave identically everywhere; the rest of the
    /// snapshot waits for later passes instead of stalling this one.
    pub(super) fn rotate_sweep_window(
        entries: &mut [(PairKey, u64, u32)],
        cursor: &mut Option<((u64, u32), usize)>,
    ) -> (usize, usize) {
        if entries.len() > EVER_ENUMERATED_SWEEP || cursor.is_some() {
            entries.sort_by_key(|a| (a.1, a.2));
        }
        let mut start = match *cursor {
            None => 0,
            Some(((ts, pid), skipped)) => {
                let less = entries
                    .iter()
                    .take_while(|(_, t, p)| (*t, *p) < (ts, pid))
                    .count();
                let tied = entries[less..]
                    .iter()
                    .take_while(|(_, t, p)| (*t, *p) == (ts, pid))
                    .count();
                (less + skipped.min(tied)).min(entries.len())
            }
        };
        if start >= entries.len() && !entries.is_empty() {
            start = 0;
        }
        let end = (start + EVER_ENUMERATED_SWEEP).min(entries.len());
        if end >= entries.len() {
            *cursor = None;
        } else if let Some((_, ts, pid)) = entries[start..end].last() {
            let run = entries[start..end]
                .iter()
                .rev()
                .take_while(|(_, t, p)| (*t, *p) == (*ts, *pid))
                .count();
            let carry = match *cursor {
                Some(((cts, cpid), k)) if (cts, cpid) == (*ts, *pid) => k,
                _ => 0,
            };
            *cursor = Some(((*ts, *pid), carry + run));
        }
        (start, end)
    }

    /// Service the deferred close queue one pin per stop check, at most
    /// [`FOLD_PLAN_STRIDE`] closes per fold credit (INV-2, D5): each
    /// drop may close a last-owner pidfd, so the drain paces like any
    /// I/O work. The call's spent fold credits pay for the pins their
    /// folds released (each credit already charges up to one stride of
    /// member units, pidfd custody included); a call that folded
    /// nothing still spends one credit on the backlog. The remainder
    /// stays queued under coordinator custody for the next pass, and a
    /// stop defers it the same way (the fold receipt already published).
    pub(super) fn drain_close_queue(&mut self, stop: &dyn Fn() -> bool, credits: usize) {
        let budget = u64::try_from(credits.max(1))
            .unwrap_or(u64::MAX)
            .saturating_mul(FOLD_PLAN_STRIDE);
        let mut stride = FoldStride::new();
        while !self.pending_close_queue.is_empty() {
            if stop() || !stride.spend_within(budget) {
                break;
            }
            drop(self.pending_close_queue.pop());
        }
    }

    /// Terminal drain for the deferred close queue, run after output
    /// attempts while the coordinator is still alive. Every queued pin
    /// moves out of the coordinator first, so the coordinator's drop
    /// can never close them in one unchecked batch; then one pin
    /// closes per further-stop check. A set stop keeps the remainder,
    /// which the caller transfers to the established exit retention;
    /// a quiet drain closes everything. The per-pass drain closes at
    /// least as many pins per credit as the folds release, so the queue
    /// holds about one pass's folds plus a backlog the drain is working
    /// down; a quiet drain is bounded by the caller budget, and at most
    /// one close runs past a stop.
    pub(crate) fn drain_pending_closes_for_exit(
        &mut self,
        further_stop: &dyn Fn() -> bool,
    ) -> Vec<Arc<PidPin>> {
        let mut owned = std::mem::take(&mut self.pending_close_queue);
        while !owned.is_empty() {
            if further_stop() {
                break;
            }
            drop(owned.pop());
        }
        owned
    }

    /// Modules of the seated lane subset (mirrors the terminal
    /// computation): provider modules the subset's required objects
    /// prove. Shared by the terminal counts and the fold's carried
    /// contributions so both judge the same set. Counts every
    /// examined module through `unit` and aborts (`None`) when it
    /// asks; the scan is pure, so the caller retries.
    pub(super) fn subset_module_ids(
        &self,
        subset: &AttestedSubset,
        mut unit: impl FnMut() -> bool,
    ) -> Option<BTreeSet<ModuleId>> {
        let required = subset.required();
        if required.is_empty() {
            return Some(BTreeSet::new());
        }
        let mut ids = BTreeSet::new();
        for module in self.registry.modules() {
            if required
                .keys()
                .any(|object| subset.proves_provider_module(*object, &module.key))
            {
                ids.insert(module.id);
            }
            if unit() {
                return None;
            }
        }
        Some(ids)
    }

    /// One pass with no scan behind it: the collection failed after at
    /// least one successful pass (a `--pid` target that exited
    /// mid-observation, a transient enumeration loss). Lifecycle still
    /// reconciles — pins and exit proofs need no scan — while live
    /// callers become unscanned-uncertain and the failure is a gap.
    /// Never a silent skip, and never a reason to drop the run.
    pub(crate) fn observe_empty_pass(
        &mut self,
        guard: &mut dyn ImageGuard,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        reason: &str,
        now_ns: u64,
    ) -> PassReport {
        if self.stopped {
            return self.stopped_pass_report("an empty pass");
        }
        self.count_ownership.begin_catalog_pass();
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            pending: &mut self.pending_owners,
            guard,
            identity,
            native_failures: Vec::new(),
            scan_pinned: 0,
        };
        let mut events = if matches!(resolver.engine.scope, Scope::Cgroup { .. }) {
            self.adapter.reconcile_scoped(now_ns, &mut || true)
        } else {
            // Detection runs per incarnation, after its validation:
            // admissions order against detection time, never the
            // pass-start clock (F7a).
            self.adapter.reconcile_detected(
                &BTreeSet::new(),
                &mut |pid| resolver.resolve(pid),
                now_ns,
                &mut crate::attach::monotonic_ns,
            )
        };
        if self.adapter.take_detection_clock_failed() {
            Self::note_exit_clocks_incomparable(&mut self.exit_clocks_comparable, &mut self.binder);
        }
        let (native_failures, scan_pinned) = resolver.finish();
        self.apply_reconcile_events(&events, now_ns);
        self.record_authority_gaps(native_failures, scan_pinned);
        events.extend(self.revalidate_for_exec_coverage(identity, now_ns));
        let live: Vec<CallerId> = self
            .adapter
            .records()
            .filter(|record| !record.retired)
            .map(|record| record.id)
            .collect();
        for caller in &live {
            self.registry.note_member_unscanned(*caller);
            self.tail_uncertain.insert(*caller);
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "scan pass produced no observation".into(),
            reason: reason.to_string(),
            budget: None,
            units: None,
        });
        self.reconcile_count_eligibility(identity, &mut RecoveryWorkBudget::new());
        let native_callers = live
            .iter()
            .filter(|caller| self.owners.contains_key(caller))
            .count();
        let pass = self.passes;
        self.passes += 1;
        PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers,
            scan_callers: live.len().saturating_sub(native_callers),
            engine_changed: false,
            pending_refresh: Vec::new(),
            events,
            timings: crate::timing::StageTimings::new(),
        }
    }

    /// Stage retirements for reconciled events, bind freshly opened
    /// native owners to their callers, and gap admission failures. The
    /// workload harness reuses this after scripted reconciles so staged
    /// facts follow the same path as scanned ones.
    pub(crate) fn apply_reconcile_events(&mut self, events: &[CallerEvent], now_ns: u64) {
        // Forward recorded PID reuses first: every reconcile (scan,
        // scoped, or empty pass) funnels through here, so the binder
        // learns each turnover whether or not a successor admitted. PID
        // scope only: only the PID retained fallback consults the reuse
        // veto there, so other scopes never grow the reuse table. The
        // system-scope exit path relies on proven-interval containment
        // instead and never sees these turnovers.
        let reuses = self.adapter.take_pid_reuses();
        if matches!(self.engine.scope, Scope::Pid(_)) {
            for (pid, at_ns) in reuses {
                self.binder.note_pid_reuse(pid, at_ns);
            }
        }
        let mut failed: Vec<(u32, &str, Option<BudgetRefusal>)> = Vec::new();
        for event in events {
            let id = match event {
                CallerEvent::Admitted { id }
                | CallerEvent::ExecRetired { new: id, .. }
                | CallerEvent::Reused { new: id, .. } => *id,
                CallerEvent::Exited { id, .. } | CallerEvent::Retired { id, .. } => {
                    self.retire_caller_in_registry(*id, now_ns);
                    continue;
                }
                CallerEvent::AdmitFailed {
                    pid,
                    reason,
                    budget,
                } => {
                    if self.pending_owners.remove(pid).is_some() {
                        // The native owner opened but the caller pin
                        // failed (an exit raced admission): no removal
                        // API exists, so the owner stays retained under
                        // the owner cap and the gap says so.
                        self.registry.record_gap(RegistryGap {
                            caller: None,
                            module: None,
                            pid: Some(*pid),
                            subject: "native owner without caller".into(),
                            reason: format!(
                                "the native owner opened but caller admission failed ({reason}); the owner stays retained"
                            ),
                            budget: None,
                            units: None,
                        });
                    }
                    failed.push((*pid, reason.as_str(), *budget));
                    continue;
                }
            };
            if let CallerEvent::ExecRetired { old, .. } | CallerEvent::Reused { old, .. } = event {
                self.retire_caller_in_registry(*old, now_ns);
            }
            let pid = self.adapter.record(id).map(|record| record.pid);
            if let Some(pid) = pid
                && let Some(owner) = self.pending_owners.remove(&pid)
            {
                self.owners.insert(id, owner);
            }
        }
        self.record_admission_failures(&failed);
    }

    /// Suspend every active scoped owner its complete transaction
    /// left behind: callers absent from `allowed_callers`, plus
    /// owners proven exec-changed this pass, plus admitted
    /// members lost at their later permit proof. Runs after the
    /// scoped commit loop and before the engine-tail revision,
    /// because release mutates engine facts. Complete outcomes
    /// only (the caller gates): a failed collection proves no
    /// absence.
    pub(super) fn suspend_absent_scoped_owners(
        &mut self,
        allowed_callers: &BTreeSet<CallerId>,
        invalidated: &BTreeSet<CallerId>,
        lost: &BTreeSet<CallerId>,
        now_ns: u64,
    ) {
        let suspend: Vec<(CallerId, ProcessViewId)> = self
            .owners
            .iter()
            .filter(|(caller, _)| {
                !allowed_callers.contains(caller)
                    || invalidated.contains(caller)
                    || lost.contains(caller)
            })
            .map(|(caller, owner)| (*caller, *owner))
            .collect();
        for (caller, owner) in suspend {
            self.suspend_one_scoped_owner(
                caller,
                owner,
                invalidated.contains(&caller),
                lost.contains(&caller),
                now_ns,
            );
        }
    }

    /// Tear one suspended owner down to scan-pinned: cancel its
    /// installed native authority where the caller still stands
    /// (a cancel that misses retires the caller with its evidence
    /// instead of claiming the fallback, mirroring the activation
    /// rollback), then release the engine owner and report the
    /// exact suspended gap. A refused release keeps the owner and
    /// reports loudly through the scoped refusal helper.
    pub(super) fn suspend_one_scoped_owner(
        &mut self,
        caller: CallerId,
        owner: ProcessViewId,
        exec_changed: bool,
        lost_member: bool,
        now_ns: u64,
    ) {
        let record = self.adapter.record(caller);
        let pid = record.map(|record| record.pid).unwrap_or(0);
        let retired = record.is_none_or(|record| record.retired);
        let reason: String = if retired {
            NATIVE_OWNER_SUSPENDED_RETIRED_REASON.into()
        } else {
            let fallback_reason = if exec_changed {
                NATIVE_OWNER_SUSPENDED_EXEC_REASON
            } else if lost_member {
                NATIVE_OWNER_SUSPENDED_LOST_REASON
            } else {
                NATIVE_OWNER_SUSPENDED_ABSENT_REASON
            };
            match self.engine.inventory_owner_image(owner) {
                Ok(image)
                    if record.is_some_and(|record| {
                        record.authority == ImageAuthority::NativeExact { image }
                    }) =>
                {
                    match self.adapter.cancel_scoped_native_authority(caller, image) {
                        Ok(()) => fallback_reason.into(),
                        Err(cancel_reason) => {
                            if self.adapter.retire_native_caller_without_owner(
                                caller,
                                "native authority cancellation missed its installed image during suspend; the caller retires with its evidence rather than keep native-exact authority without an owner".into(),
                                now_ns,
                            ) {
                                self.retire_caller_in_registry(caller, now_ns);
                                format!(
                                    "native authority cancellation missed its installed image during suspend ({cancel_reason}); the caller retired with its evidence and its native owner was released; scan-pinned fallback is not claimed"
                                )
                            } else {
                                fallback_reason.into()
                            }
                        }
                    }
                }
                Ok(_) => fallback_reason.into(),
                Err(error) => format!(
                    "scoped owner image unavailable during suspend: {error:#}; its native owner was released"
                ),
            }
        };
        match self.engine.release_scoped_owner(owner) {
            Ok(()) => {
                self.owners.remove(&caller);
                self.complete_scanned.remove(&caller);
                self.scanned_owners.remove(&owner);
                self.churned_owners.remove(&owner);
                self.registry.record_gap(RegistryGap {
                    caller: Some(caller),
                    module: None,
                    pid: Some(pid),
                    subject: "native owner suspended".into(),
                    reason,
                    budget: None,
                    units: None,
                });
            }
            Err(error) => {
                self.refuse_scoped_native_owner(
                    caller,
                    pid,
                    format!("scoped owner release failed: {error:#}"),
                );
            }
        }
    }

    /// Replace the scan-mint stash with this scan's sources and mark it
    /// fresh for the next settle peek. The replaced stash owns the
    /// previous scan's pinned fds: it goes to the reclaim worker, never
    /// dropped on the main loop.
    pub(super) fn stash_scan_mint_sources(
        &mut self,
        sources: (
            Vec<crate::discovery::identity::ReconciledModule>,
            crate::discovery::identity::PinnedObjects,
        ),
    ) {
        if let Some(replaced) = self.scan_mint_sources.replace(sources) {
            self.pass_reclaim.hand_off(replaced);
        }
        self.scan_mint_fresh = true;
    }

    /// The stamping scan itself, after [`Self::note_leader_exit_witness`]
    /// charged it: earliest-hook-wins per holder. Hook order is
    /// irrelevant (a minimum over arrived hooks), so a fresh hook may
    /// stamp while older hooks for its pid still queue.
    pub(super) fn stamp_leader_exit_hook(&mut self, pid: u32, hook_ts_ns: u64) {
        for (id, alive_ns) in self.adapter.leader_proven(pid) {
            if alive_ns <= hook_ts_ns {
                let exit_ns = self.leader_exit_witness.entry(id).or_insert(hook_ts_ns);
                *exit_ns = (*exit_ns).min(hook_ts_ns);
            }
        }
    }

    /// Queues a hook the holder pool could not stamp, filing the
    /// named loss gap when the queue overflows into a blinded pid or
    /// the capture-wide latch.
    pub(super) fn push_deferred_hook(&mut self, pid: u32, hook_ts_ns: u64) {
        match self.deferred_hooks.push_deferred(pid, hook_ts_ns) {
            DeferredPush::Queued | DeferredPush::AlreadyBlind => {}
            DeferredPush::BlindTransition => {
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: Some(pid),
                    subject: "deferred leader-exit hook dropped".into(),
                    reason: "a leader-exit hook arrived while 1,024 hooks were already \
                         deferred past the holder pool; the pid's exit evidence is \
                         incomplete, so its rows keep their live-miss gaps"
                        .into(),
                    budget: Some(BudgetRefusal {
                        resource: "deferred_exit_hooks",
                        limit: MAX_DEFERRED_EXIT_HOOKS,
                        requested: MAX_DEFERRED_EXIT_HOOKS + 1,
                    }),
                    units: None,
                });
            }
            DeferredPush::LatchTransition => {
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "exit evidence loss latched".into(),
                    reason: "deferred leader-exit hooks overflowed past 4,096 blinded pids; \
                         exit evidence is incomplete capture-wide, so exit rows keep \
                         their live-miss gaps"
                        .into(),
                    budget: Some(BudgetRefusal {
                        resource: "exit_blinded_pids",
                        limit: DEFAULT_MAX_CALLERS,
                        requested: DEFAULT_MAX_CALLERS + 1,
                    }),
                    units: None,
                });
            }
        }
    }

    /// `LEADER_EXIT` records (H6 slice 2): a leader exit whose generation
    /// pin still holds is link loss, not death — record it once, keep the
    /// original custody, and make no permanent dead tombstone. A later EXEC
    /// still renews recovery, in the same or a later batch. Whole-group
    /// death (a dead pin or no live caller) is reconcile's business, never
    /// this record's. Under a mismatched PID numbering the record cannot
    /// select a caller — the kernel tgid is looked up as an
    /// observer-/proc pid — so every exit is dropped silently: no gap, no
    /// fence.
    /// Deferred hooks stamp first on the fresh pool, in arrival
    /// order; the first hook past the pool stops the drain with the
    /// queue intact for the next staging. Every visit charges: one
    /// unit for the queue/index work plus the scan, so blind drops
    /// and zero-holder scans (whose holders folded) still pay for
    /// their visits. Hooks for a pid blinded after they queued are
    /// dropped past a charged visit: their stamps could never
    /// complete a resolution. Both lifecycle and witness stagings
    /// drain (witness-only terminal refreshes would otherwise strand
    /// queued hooks with no lifecycle staging left to stamp them;
    /// witness stagings drain only once stopped (see the witness arm).
    pub(super) fn drain_deferred_hooks(&mut self) {
        // Kernel tgids cannot select observer pids under a mismatched
        // numbering: nothing stamps and the queue stays intact, like
        // the fresh-record path's silent drop.
        if !crate::pidns::numbering().agrees() {
            return;
        }
        while let Some((pid, hook)) = self.deferred_hooks.peek_for_drain() {
            if self.deferred_hooks.hook_state(pid) == ExitHookState::Blinded {
                if !self.holder_pool.try_charge(1) {
                    break;
                }
                self.deferred_hooks.pop_drained();
                continue;
            }
            if !self
                .holder_pool
                .try_charge(self.adapter.proven_count(pid).saturating_add(1))
            {
                break;
            }
            self.deferred_hooks.pop_drained();
            self.stamp_leader_exit_hook(pid, hook);
        }
    }

    /// Whether an on-time row's first sight is the caller's setup seed
    /// (fetch the function table): the row's witness endpoint — the
    /// endpoint the pair's first recorded entry passed through — is a
    /// plan-proven setup hook, the caller provably spawned after the
    /// initial attach, and that endpoint was already live then, so the
    /// seed was observed (a seed missed before its endpoint attached
    /// keeps base 0). Ticks alone never exclude: an ordinary first
    /// entry at the same timing keeps base 0. All three stamps share
    /// the boot-time tick basis (suspend-proof). Same-tick births,
    /// unknown start times, a missing cutover, unattached endpoints
    /// and unproven endpoints all keep base 0: the seed base applies
    /// only when every proof holds.
    pub(super) fn seeded_first_sight(&self, row: &WitnessRow, caller: CallerId) -> bool {
        if !self.setup_endpoints.contains(&row.endpoint) {
            return false;
        }
        self.seed_timing_proofs_hold(caller, &row.endpoint)
    }

    /// The spawn/attach/liveness proofs behind [`Self::seeded_first_sight`],
    /// without the witness-order requirement: the caller provably spawned
    /// after the initial attach, and `endpoint` (whose counter the pair
    /// stages) was already live then, so a setup call the caller made is
    /// inside the pair's absolute. Same-tick births, unknown start times,
    /// a missing cutover and unproven endpoints all fail closed.
    fn seed_timing_proofs_hold(&self, caller: CallerId, endpoint: &EndpointId) -> bool {
        let Some(attach) = self.attach_ticks else {
            return false;
        };
        let Some(started) = self
            .adapter
            .record(caller)
            .and_then(|record| record.start_time)
        else {
            return false;
        };
        if started <= attach {
            return false;
        }
        self.capture
            .as_ref()
            .and_then(|capture| capture.attached_ticks.get(endpoint))
            .is_some_and(|live| *live < started)
    }

    /// Whether a fresh pair for a post-exec incarnation opens with the
    /// setup seed even though its first bound row is ordinary: the R071C
    /// sm1 overcount (+1). A minted successor's setup witness can drop
    /// pre-mint (refused: no binding for the new exec yet, while the
    /// counter updates flow); the setup call itself still happened — a
    /// fresh image must fetch its table — on the live setup endpoint, so
    /// the pair's absolute opens with the seed. The timing proofs are the
    /// same as [`Self::seeded_first_sight`], plus a setup endpoint live
    /// before the spawn (a setup missed before its endpoint attached is
    /// not in the absolute); only the witness-order requirement is
    /// lifted, and only for post-exec incarnations on plans that name
    /// setup endpoints. First-image pairs keep the row proof (an
    /// ordinary first entry there is genuinely seedless), and
    /// setup-less plans never base a seed.
    pub(super) fn unwitnessed_successor_seed(&self, row: &WitnessRow, caller: CallerId) -> bool {
        if self.setup_endpoints.is_empty() {
            return false;
        }
        let Some(record) = self.adapter.record(caller) else {
            return false;
        };
        if record.incarnation == 0 {
            return false;
        }
        let Some(started) = record.start_time else {
            return false;
        };
        let setup_live = self.setup_endpoints.iter().any(|endpoint| {
            self.capture
                .as_ref()
                .and_then(|capture| capture.attached_ticks.get(endpoint))
                .is_some_and(|live| *live < started)
        });
        if !setup_live {
            return false;
        }
        self.seed_timing_proofs_hold(caller, &row.endpoint)
    }

    pub(super) fn suspend_recovery(&mut self, key: PairKey, recovery: &mut PairRecovery) {
        recovery.blocked = true;
        recovery.recovered = false;
        self.pair_targets.insert(
            key,
            PairTarget::Suspended {
                caller: recovery.caller,
                endpoint: recovery.endpoint,
                base: recovery.watermark,
                base_since: recovery.fence.map_or(0, |fence| fence.anchor_ns),
            },
        );
    }

    /// Only a classified contiguous unknown prefix is disclosed here. Callers
    /// first resolve historical generic decisions and continuing ownership.
    pub(super) fn flush_withheld_prefix(
        &mut self,
        key: PairKey,
        recovery: &mut PairRecovery,
        release: DiagnosticReason,
    ) {
        self.diagnostic_withheld(
            key,
            recovery,
            recovery.watermark,
            recovery.withheld_through,
            release,
            None,
        );
        self.registry.note_retirement_count_gap(
            recovery.caller,
            recovery.watermark,
            recovery.withheld_through,
        );
        recovery.watermark = recovery.watermark.max(recovery.withheld_through);
        recovery.withheld_through = recovery.watermark;
    }

    /// Mint one held exec handoff for a proven transition (H6 slice 2).
    /// Called by `apply_exec_transition` (row-proven) and `apply_exec_hook`
    /// (unheld predecessor). The original held pin moves into the handoff
    /// first, then the old incarnation retires; at most one handoff per
    /// ended caller. `None` when one is already held or custody is gone
    /// (both defensive: live callers hold neither state).
    pub(super) fn mint_pending_successor(
        &mut self,
        transition: ExecTransition,
        now_ns: u64,
    ) -> Option<()> {
        let caller = transition.caller();
        if self.pending_successors.contains_key(&caller) {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(transition.pid()),
                subject: "duplicate exec handoff refused".into(),
                reason: "an exec handoff is already held for this caller; \
                     at most one successor commits per ended caller"
                    .into(),
                budget: None,
                units: None,
            });
            return None;
        }
        let old = self.adapter.record(caller)?;
        let old_incarnation = old.incarnation;
        let old_generation = crate::inspect_system::MemberGeneration {
            start_time: old.start_time,
            exe: old.exe.clone(),
        };
        if !old.retired
            && old.pid == transition.pid()
            && self.adapter.share_caller_pin(caller).is_some()
        {
            self.resolve_leader_exit_for_exec(caller);
        }
        let pending_exact = self
            .pending_successors
            .values()
            .filter(|pending| {
                pending
                    .semantic
                    .as_ref()
                    .is_some_and(|semantic| semantic.is_exact())
            })
            .count();
        let semantic = self.semantic_bindings.take_handoff(
            caller,
            old_incarnation,
            &old_generation,
            pending_exact,
        );
        let Some((pid, pin)) = self.adapter.retire_for_exec_handoff(caller, now_ns) else {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(transition.pid()),
                subject: "exec handoff without custody refused".into(),
                reason: "the live incarnation holds no pin to hand over; \
                     the successor is never reopened by scalar PID"
                    .into(),
                budget: None,
                units: None,
            });
            return None;
        };
        self.pending_successors.insert(
            caller,
            PendingExecSuccessor {
                old: caller,
                old_incarnation,
                pid,
                custody: pin,
                semantic,
                mint_start: self.adapter.source().start_time(pid),
                mint_exe: self.adapter.source().exe_identity(pid),
                transition,
            },
        );
        Some(())
    }

    /// Commit one held exec handoff: the fresh admission transaction (H6
    /// slice 2). Unscoped commits run here; the scoped collection commit
    /// verifies through `verify_pending_successor` under its own permit.
    /// The handoff is consumed either way; every refusal is an honest
    /// event, never silent.
    pub(super) fn commit_pending_successor(
        &mut self,
        old: CallerId,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Vec<CallerEvent> {
        let Some(pending) = self.pending_successors.remove(&old) else {
            return Vec::new();
        };
        let pid = pending.pid;
        match self.verify_pending_successor(&pending) {
            Ok(Some(new)) => {
                // An already-admitted same-incarnation candidate stands on
                // its own admission; the handoff links to it by retirement
                // order (same pid, next incarnation) without minting again.
                self.publish_semantic_successor(new, pending.semantic);
                Vec::new()
            }
            Ok(None) => {
                let semantic = pending.semantic;
                let events = match self.adapter.admit_retained_successor(
                    pid,
                    pending.custody,
                    authority,
                    now_ns,
                    detected,
                ) {
                    Ok(new) => {
                        self.publish_semantic_successor(new, semantic);
                        vec![CallerEvent::ExecRetired { old, new }]
                    }
                    Err(failure) => vec![CallerEvent::AdmitFailed {
                        pid,
                        reason: format!("post-exec re-admission failed: {}", failure.reason),
                        budget: failure.budget,
                    }],
                };
                // A failed detection clock falls back explicitly before
                // subsequent exit attribution (F7a): exits record
                // unfiltered with their gap, never against a silent
                // pass-start stamp.
                if self.adapter.take_detection_clock_failed() {
                    Self::note_exit_clocks_incomparable(
                        &mut self.exit_clocks_comparable,
                        &mut self.binder,
                    );
                }
                events
            }
            Err(failure) => vec![CallerEvent::AdmitFailed {
                pid,
                reason: failure.reason,
                budget: failure.budget,
            }],
        }
    }

    /// Verify one held handoff against current truth (H6 slice 2): the
    /// ended incarnation is unchanged since mint, original custody still
    /// holds the same process, and no newer image or generation arrived
    /// before commit. Returns the adoptable live candidate when one
    /// already holds this pid's current incarnation — pid equality alone
    /// never selects it.
    pub(super) fn verify_pending_successor(
        &self,
        pending: &PendingExecSuccessor<Source::Pin>,
    ) -> Result<Option<CallerId>, AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        // The held evidence names this handoff's ended incarnation (the
        // binder's domain-carrying proof; never rendered, only matched).
        if pending.transition.caller() != pending.old || pending.transition.pid() != pending.pid {
            return Err(failed(
                "stale exec handoff: the held transition names another incarnation",
            ));
        }
        let unchanged = self.adapter.record(pending.old).is_some_and(|record| {
            record.retired
                && record.pid == pending.pid
                && record.incarnation == pending.old_incarnation
        });
        if !unchanged {
            return Err(failed(
                "stale exec handoff: the ended incarnation changed since the handoff was minted",
            ));
        }
        if !self.adapter.source().still_the_same(&pending.custody) {
            return Err(failed(
                "original process custody lost: the process exited or the pid was reused",
            ));
        }
        if self.adapter.source().start_time(pending.pid) != pending.mint_start
            || self.adapter.source().exe_identity(pending.pid) != pending.mint_exe
        {
            return Err(failed(
                "stale exec handoff: a newer image or generation arrived before commit; \
                 the stale candidate is rejected and the renewed request services separately",
            ));
        }
        if let Some(live) = self.adapter.live_id(pending.pid) {
            let adoptable = self.adapter.record(live).is_some_and(|record| {
                !record.retired
                    && record.start_time == pending.mint_start
                    && record.exe == pending.mint_exe
            });
            if !adoptable {
                return Err(failed(
                    "the pid's live caller is not this handoff's current incarnation; \
                     pid equality alone never adopts it",
                ));
            }
            return Ok(Some(live));
        }
        Ok(None)
    }

    /// An owned stop query over the current sources: the local
    /// flag's current value plus the live counter, if wired. The
    /// streaming wrapper paces its terminal certification against
    /// the same query before the fold runs.
    pub(crate) fn stop_query(&self) -> Arc<dyn Fn() -> bool> {
        let stopped = self.stopped;
        let source = self.stop_source.clone();
        Arc::new(move || {
            stopped
                || source
                    .as_ref()
                    .is_some_and(|count| count.load(Ordering::SeqCst) > 0)
        })
    }

    /// Stop the coordinator (H6 slice 2): no new scan, attach,
    /// successor/name admission, or retry starts afterwards. Held exec
    /// handoffs release their custody now; staged facts still drain
    /// through `commit_batch`. The classic loop calls this exactly
    /// once per run through `LaneHost::stop_coordinator`.
    #[cfg_attr(not(test), allow(dead_code))] // Reached via `LaneHost::stop_coordinator` on every stop path.
    pub(crate) fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.stop_pending_leader_exits();
        let held = self.pending_successors.len();
        self.pending_successors.clear();
        self.semantic_bindings.release_unused_successors();
        if held > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "held exec handoffs released at stop".into(),
                reason: format!(
                    "{held} held exec handoff(s) released their custody at stop; \
                     no successor commits and no retry is scheduled"
                ),
                budget: None,
                units: None,
            });
        }
    }

    /// A bounded `pids a, b, ...` list for coverage gaps: names the
    /// first ten of the sorted unique `pids` and counts the rest
    /// against the exact entry `count`, so a fork storm cannot flood
    /// the report while the count stays exact. The count may exceed the
    /// listed pids when one pid number carried several tasks.
    pub(super) fn bounded_pid_list(count: usize, pids: &[u32]) -> String {
        const PIDS_SHOWN: usize = 10;
        let shown = pids.len().min(PIDS_SHOWN);
        let listed: Vec<String> = pids[..shown].iter().map(|pid| pid.to_string()).collect();
        let mut rendered = format!("pids {}", listed.join(", "));
        if count > shown {
            rendered.push_str(&format!(", and {} more", count - shown));
        }
        rendered
    }

    /// Members whose own deep scan a truncating gap cut short: every gap
    /// naming a pid except witness-unavailable refusals (a member whose
    /// witness never answered was never attempted, not cut short).
    pub(super) fn truncated_member_pids(catalog: &crate::inspect_system::Catalog) -> BTreeSet<u32> {
        catalog
            .skipped
            .iter()
            .filter(|gap| {
                gap.pid.is_some()
                    && !crate::discovery::overlay_witness::witness_unavailable_refusal(&gap.reason)
            })
            .filter_map(|gap| gap.pid)
            .collect()
    }

    /// Maps one cataloged member to its cursor outcome. A budget stop
    /// on a proven generation accrues whatever the result variant when
    /// the member's own work proves exhaustion: a head turn begun with
    /// the standard allowance, or a mid-queue turn whose own spend
    /// reached the pass allowance (the hog that actually spent the
    /// window). Otherwise a maps match or a gap-free scan examines, any
    /// other truncation stays fresh without accruing, and anything else
    /// was never attempted.
    pub(super) fn member_outcome(
        process: &crate::inspect_system::ProcessRecord,
        cut_short: &BTreeSet<u32>,
        hog_threshold: u64,
    ) -> crate::discovery::scan_pass::MemberOutcome {
        use crate::discovery::scan_pass::MemberOutcome;
        use crate::inspect_system::{MemberStatus, MemberWorkDisposition};
        let proven_generation = process
            .generation
            .as_ref()
            .is_some_and(|member| member.start_time.is_some());
        let own_exhaustion = match process.work_disposition {
            MemberWorkDisposition::StoppedDuringScan { full_allowance } => {
                full_allowance || process.own_work >= hog_threshold
            }
            _ => false,
        };
        if proven_generation && cut_short.contains(&process.pid) && own_exhaustion {
            return MemberOutcome::CutShortBudgetStop;
        }
        if matches!(process.status, MemberStatus::MapsMatched) {
            return MemberOutcome::Examined;
        }
        if !matches!(process.status, MemberStatus::Scanned) {
            return MemberOutcome::Unattempted;
        }
        if !cut_short.contains(&process.pid) {
            return MemberOutcome::Decoded;
        }
        MemberOutcome::CutShortOther
    }

    /// Keep enumeration memory capped: one bounded sweep evicts departed
    /// tasks first; if the set still overflows (more live tasks than the
    /// cap holds), the lowest identities evict, and a live evicted task
    /// over-reports as unknown at the stop — the safe direction, and the
    /// gap list stays bounded.
    pub(super) fn evict_enumerated_overflow(&mut self) {
        if self.ever_enumerated.len() <= EVER_ENUMERATED_CAP {
            return;
        }
        let source = self.adapter.source();
        let mut checked = 0;
        self.ever_enumerated.retain(|(pid, _)| {
            if checked >= EVER_ENUMERATED_SWEEP {
                return true;
            }
            checked += 1;
            !source.gone(*pid)
        });
        while self.ever_enumerated.len() > EVER_ENUMERATED_CAP {
            self.ever_enumerated.pop_first();
        }
    }

    /// The cursor's tiers projected to pids for the next selection:
    /// examined, retry and demoted sets with live start-time matching
    /// (a recycled pid reads fresh). Never-attempted members are any
    /// pid in no set.
    pub(super) fn tiers_for_selection(&self) -> crate::discovery::scan_pass::MemberTiers {
        self.engine
            .budget
            .pass_owner_ref()
            .cursor()
            .tiers_for_selection(|pid| crate::process::process_start_time(pid).ok())
    }

    /// The deep-scan skip priors for the next collection: the last
    /// applied pass's per-pid digests minus the rolling-backstop
    /// cohort (`pid % N == passes % N`, re-proved this pass), plus
    /// the watch-feeding mapper groups (representatives ride every
    /// pass, so peers always confirm). Before the first pass both
    /// maps are empty and everything scans.
    pub(crate) fn priors_for_collection(&self) -> crate::inspect_system::ScanPriors {
        let cohort = self.passes % SKIP_BACKSTOP_EVERY;
        let digests: BTreeMap<u32, (Option<u64>, u64)> = self
            .maps_prior
            .iter()
            .filter(|(pid, _)| u64::from(**pid) % SKIP_BACKSTOP_EVERY != cohort)
            .map(|(pid, prior)| (*pid, *prior))
            .collect();
        crate::inspect_system::ScanPriors {
            digests,
            mapper_groups: self.mapper_groups_prior.clone(),
        }
    }

    /// In-scope tasks live at the stop that the latest completed
    /// pass did not enumerate: never-seen pids, and pids whose live
    /// generation matches no recorded one (pid reuse reads as its own
    /// newcomer, never as its predecessor). Enumeration memory keeps
    /// the latest pass only, so a task an older pass saw but the
    /// latest missed still reports here. Unknown generations match
    /// conservatively, and pids the exec set already names stay out
    /// (the exec gap reports them instead). Sorted ascending; cgroup
    /// scope reports nothing (transaction coverage, not scan passes).
    pub(super) fn stop_diff_newcomers(
        &self,
        live_at_stop: &[u32],
        exec_newcomers: &BTreeSet<(u32, Option<u64>)>,
    ) -> Vec<u32> {
        if matches!(self.engine.scope, Scope::Cgroup { .. }) {
            return Vec::new();
        }
        let exec_pids: BTreeSet<u32> = exec_newcomers.iter().map(|(pid, _)| *pid).collect();
        let mut newcomers = Vec::new();
        for pid in live_at_stop {
            if exec_pids.contains(pid) {
                continue;
            }
            if matches!(self.engine.scope, Scope::Pid(target) if *pid != target) {
                continue;
            }
            let recorded: Vec<Option<u64>> = self
                .ever_enumerated
                .range((*pid, None)..=(*pid, Some(u64::MAX)))
                .map(|(_, start)| *start)
                .collect();
            if recorded.is_empty() {
                newcomers.push(*pid);
                continue;
            }
            let live = self.adapter.source().start_time(*pid);
            if !recorded
                .iter()
                .any(|start| same_task_generation(*start, live))
            {
                newcomers.push(*pid);
            }
        }
        newcomers.sort_unstable();
        newcomers.dedup();
        newcomers
    }

    /// The physical tail and registry share the actual publication boundary.
    pub(crate) fn commit_batch(&mut self, engine_changed: bool) -> Result<BatchReceipt> {
        match self.commit_batch_inner(engine_changed, None, None, None)? {
            JointCommitProgress::Published(receipt) => Ok(receipt),
            JointCommitProgress::Pending => unreachable!("plain commit cannot start Joint work"),
        }
    }

    pub(crate) fn commit_batch_with_semantics(
        &mut self,
        engine_changed: bool,
        lane: Option<&mut AttestedSemanticLane>,
    ) -> Result<BatchReceipt> {
        match self.commit_batch_inner(engine_changed, lane, None, None)? {
            JointCommitProgress::Published(receipt) => Ok(receipt),
            JointCommitProgress::Pending => unreachable!("plain commit cannot start Joint work"),
        }
    }

    /// Commit with the pass's native image-acquisition handle
    /// threaded from the active capture lane: scoped owner
    /// preparation acquires fresh observations through it before
    /// the final membership sample, and the coordinator retains
    /// nothing once the call returns. `None` (no active capture
    /// lane at this commit) keeps scan-pinned fallback with the
    /// standing unavailable disclosure.
    pub(crate) fn commit_batch_with_acquisition(
        &mut self,
        engine_changed: bool,
        lane: Option<&mut AttestedSemanticLane>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<BatchReceipt> {
        match self.commit_batch_inner(engine_changed, lane, None, acquisition)? {
            JointCommitProgress::Published(receipt) => Ok(receipt),
            JointCommitProgress::Pending => unreachable!("plain commit cannot start Joint work"),
        }
    }

    /// The single publication entrypoint dispatches retries before engine,
    /// cgroup, semantic finalizer or observer preparation can repeat.
    pub(super) fn commit_batch_inner(
        &mut self,
        engine_changed: bool,
        mut lane: Option<&mut AttestedSemanticLane>,
        joint: Option<semantics::JointCommitInput<'_>>,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<JointCommitProgress> {
        if let Some(joint) = joint {
            return self.commit_joint_publication_inner(joint);
        }
        if self.publication_pending() {
            bail!("an unfinished Joint publication must resume its original frame");
        }
        let completion =
            self.prepare_physical_publication(engine_changed, lane.as_deref_mut(), acquisition)?;
        // Poll the EVENTS ring-loss counter on every plain commit, so a
        // rise discloses in the same publication instead of staying
        // silent. A failed read only delays disclosure: the counter is
        // cumulative and the last good value stands.
        if let Some(lane) = lane.as_deref_mut() {
            self.poll_and_disclose_events_ring_loss(lane);
            self.poll_and_disclose_length_stash_loss(lane);
        }
        self.finalize_semantic_batches(lane);
        let applied = self.publish_registry(None)?;
        Ok(JointCommitProgress::Published(
            self.finish_publication_context(completion, applied),
        ))
    }
}
