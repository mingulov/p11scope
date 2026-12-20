//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// R1 native-retention rows: every coordinator-owned per-ever map
    /// that the pass prune bounds, so a soak attributes the native lane
    /// instead of lumping it into the RSS residual.
    pub(super) fn native_memory_lens(&self) -> crate::memory_counters::NativeRetentionLens {
        use crate::memory_counters::{HEAP_MAP_ENTRY, counter_row};
        use std::mem::size_of;
        let preadmission = self
            .capture
            .as_ref()
            .map_or(0, |capture| capture.preadmission.len);
        let binder = self.binder.retention_rows();
        crate::memory_counters::NativeRetentionLens {
            exec_exe: counter_row(
                self.exec_exe.len(),
                size_of::<(DomainCookie, StashedExec)>(),
                0,
            ),
            exec_pruned: counter_row(
                self.exec_pruned.len(),
                size_of::<(DomainCookie, u64)>(),
                HEAP_MAP_ENTRY,
            ),
            exec_loss_domains: counter_row(
                self.exec_loss_domains.len(),
                size_of::<NativeDomainId>(),
                HEAP_MAP_ENTRY,
            ),
            pair_targets: counter_row(
                self.pair_targets.len(),
                size_of::<(PairKey, PairTarget)>(),
                HEAP_MAP_ENTRY,
            ),
            pair_counts: counter_row(
                self.pair_counts.len(),
                size_of::<(PairKey, HeldPairCount)>(),
                0,
            ),
            pair_tombstones: counter_row(
                self.pair_dropped_tombstones.len(),
                size_of::<(PairKey, PrunedPairBase)>(),
                0,
            ),
            pair_totals: counter_row(
                self.pair_dropped_totals.len(),
                size_of::<(PairKeyClass, DroppedPairTotal)>(),
                0,
            ),
            pair_folded: counter_row(
                self.pair_folded.len(),
                size_of::<(PairKey, FoldedPair)>(),
                0,
            ),
            pair_fold_lost: counter_row(
                self.pair_fold_lost.len(),
                size_of::<PairKey>(),
                HEAP_MAP_ENTRY,
            ),
            pair_fold_lost_overflow: counter_row(
                self.pair_fold_lost_overflow.len(),
                size_of::<PairKey>(),
                HEAP_MAP_ENTRY,
            ),
            pair_fold_lost_poisoned: counter_row(
                self.pair_fold_lost_poisoned.len(),
                size_of::<PairKeyClass>(),
                HEAP_MAP_ENTRY,
            ),
            preadmission: counter_row(
                preadmission,
                size_of::<(u32, PreadmissionEntry)>(),
                HEAP_MAP_ENTRY,
            ),
            pending_ids: counter_row(
                self.pending_ids.len(),
                size_of::<(u64, PendingCountObservation)>(),
                0,
            ),
            placement_generations: counter_row(
                self.placement_generations.len(),
                size_of::<(PairKey, Option<u64>)>(),
                0,
            ),
            recoveries: counter_row(
                self.recoveries.len(),
                size_of::<(PairKey, PairRecovery)>(),
                HEAP_MAP_ENTRY,
            ),
            rendered_callers: counter_row(
                self.rendered_callers.len(),
                size_of::<CallerId>(),
                HEAP_MAP_ENTRY,
            ),
            ever_enumerated: counter_row(
                self.ever_enumerated.len(),
                size_of::<(u32, Option<u64>)>(),
                HEAP_MAP_ENTRY,
            ),
            scan_freshness: counter_row(
                self.engine.budget.pass_owner_ref().cursor().examined_len(),
                size_of::<(u32, Option<u64>)>(),
                HEAP_MAP_ENTRY,
            ),
            proven_images: counter_row(
                self.proven_images.len(),
                size_of::<((NativeDomainId, u64), u64)>(),
                HEAP_MAP_ENTRY,
            ),
            exe_probe_cache: counter_row(
                self.exe_probe_cache.len(),
                size_of::<(String, Option<(u64, u64)>)>(),
                crate::memory_counters::HEAP_MODULE_KEY,
            ),
            binder: crate::memory_counters::CounterRow {
                len: binder.exec_ns.len.saturating_add(binder.cookies.len),
                bytes: binder.exec_ns.bytes.saturating_add(binder.cookies.bytes),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn owner_of(&self, caller: CallerId) -> Option<ProcessViewId> {
        self.owners.get(&caller).copied()
    }

    /// Owned-fixture growth path: open one native owner through the real
    /// engine call, admit its caller, and bind the two — the same three
    /// steps `scan_pass` performs per pid, without a scope collection.
    /// Scale tests drive this over owned sleepers; admission failure
    /// after a successful open keeps the owner retained (no removal API
    /// exists) and says so in the error.
    #[cfg(test)]
    pub(crate) fn test_open_native_owner(
        &mut self,
        pid: u32,
        image: crate::discovery::native_binding::BoundImage,
        guard: &mut dyn super::inventory::ImageGuard,
        now_ns: u64,
    ) -> Result<CallerId> {
        let owner = self.engine.open_inventory_owner(pid, image, guard)?;
        let authority = ImageAuthority::NativeExact { image };
        match self.adapter.admit(pid, authority, now_ns) {
            Ok(caller) => {
                self.owners.insert(caller, owner);
                Ok(caller)
            }
            Err(error) => Err(anyhow::anyhow!(
                "{error:#} (the native owner opened and stays retained)"
            )),
        }
    }

    /// Release native-discovery bookkeeping that belongs to processes
    /// that are gone. A capture-lifetime map keyed by process generation
    /// otherwise grows with every short-lived process until its hard
    /// limit: rows for a gone generation can no longer bind to a live
    /// caller, so their exec stashes and ordering instants only cost
    /// memory. Retained caller incarnations are the exception: their
    /// exec and image evidence is the veto a late row is decided by, so
    /// it survives until that caller record retires. The hard limits and
    /// live entries are untouched.
    pub(super) fn prune_departed_native_state(&mut self, now_ns: u64) {
        let source = self.adapter.source();
        // A retired caller record still carries the post-exit fallback
        // and its Rule 4/5 vetoes. Keep the pid's evidence while any
        // incarnation for it is retained (the coordinator cannot tell a
        // per-domain cookie, so pid is the conservative key).
        let retained_pids: HashSet<u32> = self.adapter.records().map(|record| record.pid).collect();
        if let Some(capture) = self.capture.as_mut() {
            // Existing bounded stash: entries for gone pids (or a pid
            // reused by another process) can never matter again.
            capture.preadmission.prune(source);
        }
        // One `/proc` liveness read per pid per pass, shared by the
        // binder, the EXEC stash and the pair-tombstone age drain, plus
        // one start-time read per pid per pass for tombstone rows that
        // carry an expected start; cheap retained/pending checks run
        // first.
        let mut gone_memo: HashMap<u32, bool> = HashMap::new();
        let mut start_memo: HashMap<u32, Option<u64>> = HashMap::new();
        let mut gone = |pid: u32| *gone_memo.entry(pid).or_insert_with(|| source.gone(pid));
        self.binder.prune_departed(
            &mut gone,
            |pid| retained_pids.contains(&pid),
            now_ns,
            EXEC_STATE_GRACE_NS,
        );
        let mut pruned = Vec::new();
        self.exec_exe.retain(|cookie, exec| {
            if retained_pids.contains(&exec.pid_host) {
                return true;
            }
            if !gone(exec.pid_host) {
                exec.gone_since = None;
                return true;
            }
            let since = *exec.gone_since.get_or_insert(now_ns);
            let keep = now_ns.saturating_sub(since) < EXEC_STATE_GRACE_NS;
            if !keep {
                pruned.push(*cookie);
            }
            keep
        });
        for cookie in pruned {
            self.note_exec_pruned(cookie, now_ns);
        }
        // H0 image proofs are read only for a live binding ticket:
        // dropping proofs whose ticket no longer has a binding keeps the
        // map bounded by live tickets instead of every scanned image.
        let bindings = &self.semantic_bindings;
        self.proven_images
            .retain(|(domain, cookie), _| bindings.has_ticket(*domain, *cookie));
        self.prune_dropped_pair_targets(now_ns, &mut gone_memo, &mut start_memo);
    }

    /// Test-only: every caller still bound to a binder cookie sequence.
    #[cfg(test)]
    pub(crate) fn binder_bound_owners_for_test(&self) -> Vec<CallerId> {
        self.binder.cookie_bound_owners_for_test()
    }

    /// Prepare native owner activation for prepared members with live
    /// callers, before the final membership sample. All owner I/O
    /// completes here; each returned staged handle commits only under
    /// its matching borrowed permit, or releases. Members without a
    /// settled expected image or without an acquisition answer skip
    /// with a named gap. Already-owning members are the refresh
    /// path's candidates, never this one's.
    pub(super) fn prepare_scoped_native_owners(
        &mut self,
        candidates: Vec<(u32, CallerId, crate::inspect_system::MemberGeneration)>,
        work: &SharedCollectionWork,
        acquisition: &mut dyn ImageAcquisition,
    ) -> Vec<StagedNativeOwner> {
        let mut staged = Vec::new();
        for (pid, caller, generation) in candidates {
            if staged.len() >= SCOPED_OWNER_PREPARATION_ATTEMPTS {
                break;
            }
            if !work.charge(8) {
                break;
            }
            if let Some(one) =
                self.prepare_one_scoped_native_owner(pid, caller, generation, &mut *acquisition)
            {
                staged.push(one);
            }
        }
        staged
    }

    pub(super) fn prepare_one_scoped_native_owner(
        &mut self,
        pid: u32,
        caller: CallerId,
        generation: crate::inspect_system::MemberGeneration,
        acquisition: &mut dyn ImageAcquisition,
    ) -> Option<StagedNativeOwner> {
        if self.owners.contains_key(&caller) {
            // Already active: the refresh preparation owns it.
            return None;
        }
        let domain = acquisition.acquisition_domain();
        let expected = match self
            .binder
            .expected_owner_image(domain, caller, pid, &self.adapter)
        {
            Some(expected) => expected,
            None => {
                self.refuse_scoped_native_owner(caller, pid, ActivationDelay::Unsettled.reason());
                return None;
            }
        };
        let (owner, original) = match self.engine.provision_staged_owner(pid, expected) {
            Ok(provisioned) => provisioned,
            Err(error) => {
                self.refuse_scoped_native_owner(
                    caller,
                    pid,
                    format!("staged owner provision failed: {error:#}"),
                );
                return None;
            }
        };
        // One bounded single-row window for the stored observation;
        // the pass deadline bounds the whole commit around it.
        let window = ReadWindow::new(1, Instant::now() + Duration::from_secs(5))
            .expect("one-row observation window");
        let observation = match acquisition.acquire_caller_image(&original, window) {
            Ok(observation) => observation,
            Err(error) => {
                self.abandon_staged_native_owner(
                    caller,
                    pid,
                    owner,
                    None,
                    format!("fresh image observation unavailable: {error:#}"),
                );
                return None;
            }
        };
        let mut guard = FreshImageGuard::new(&mut *acquisition, &self.binder, window);
        let lease = match self.engine.acquire_inventory_scan(owner) {
            Ok(lease) => lease,
            Err(error) => {
                guard.release();
                self.abandon_staged_native_owner(
                    caller,
                    pid,
                    owner,
                    None,
                    format!("staged scan lease unavailable: {error:#}"),
                );
                return None;
            }
        };
        // I4a window around the staged scan, mirroring the scan
        // lane: the window limits cap the scan's work. No separate
        // deadline rides here (u64::MAX): the pass deadline bounds the
        // whole commit from outside, and the collection control's
        // deadline has no reader on this path yet (packet 2 seam note).
        let window_id = self.next_window;
        self.next_window = self.next_window.saturating_add(1);
        let window_token = match self
            .engine
            .budget
            .begin_window(WindowId::new(window_id), u64::MAX)
        {
            Ok(token) => token,
            Err(error) => {
                guard.release();
                self.abandon_staged_native_owner(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("staged scan window unavailable: {error}"),
                );
                return None;
            }
        };
        let checkpoint = match self.engine.budget.checkpoint(window_token.clone()) {
            Ok(checkpoint) => checkpoint,
            Err(error) => {
                let _ = self.engine.budget.finish_window(window_token);
                guard.release();
                self.abandon_staged_native_owner(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("staged scan checkpoint unavailable: {error}"),
                );
                return None;
            }
        };
        let receipt = match self.engine.scan_inventory_owner(&lease, &mut guard) {
            Ok(receipt) => receipt,
            Err(error) => {
                let _ = self.engine.budget.finish_scan(checkpoint);
                let _ = self.engine.budget.finish_window(window_token);
                guard.release();
                self.abandon_staged_native_owner(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("staged owner scan failed: {error:#}"),
                );
                return None;
            }
        };
        if let Err(error) = self.engine.budget.finish_scan(checkpoint) {
            let _ = self.engine.budget.finish_window(window_token);
            guard.release();
            self.abandon_staged_native_owner(
                caller,
                pid,
                owner,
                Some(&lease),
                format!("staged scan finish failed: {error}"),
            );
            return None;
        }
        if let Err(error) = self.engine.budget.finish_window(window_token) {
            guard.release();
            self.abandon_staged_native_owner(
                caller,
                pid,
                owner,
                Some(&lease),
                format!("staged scan window finish failed: {error}"),
            );
            return None;
        }
        let prepared = match self
            .engine
            .prepare_inventory_reconciliation(receipt, &mut guard)
        {
            Ok(prepared) => prepared,
            Err(error) => {
                guard.release();
                self.abandon_staged_native_owner(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("staged reconciliation preparation failed: {error:#}"),
                );
                return None;
            }
        };
        // Pin preflight seals the prepared reconciliation before the
        // final membership sample: the commit-time apply trusts this
        // evidence and performs no provider I/O.
        let preflighted = match Engine::preflight_scoped_reconciliation(prepared) {
            Ok(preflighted) => preflighted,
            Err(error) => {
                guard.release();
                self.abandon_staged_native_owner(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("staged reconciliation preflight failed: {error:#}"),
                );
                return None;
            }
        };
        guard.release();
        Some(StagedNativeOwner {
            caller,
            pid,
            generation,
            expected,
            observation,
            original,
            owner,
            lease,
            preflighted,
        })
    }

    /// Prepare scoped refreshes for already-owning prepared members,
    /// before the final membership sample, stalest owner first (the
    /// caller sorted the candidates; a pending epoch is the stalest
    /// state). Bounded like activation preparation. Runs only when
    /// no activation was staged this pass: the one scoped commit
    /// belongs to the activation, and a refresh prepared beside it
    /// could only abandon after spending the same acquisitions.
    pub(super) fn prepare_scoped_native_refreshes(
        &mut self,
        candidates: Vec<(u32, CallerId, crate::inspect_system::MemberGeneration)>,
        work: &SharedCollectionWork,
        acquisition: &mut dyn ImageAcquisition,
        invalidated: &mut BTreeSet<CallerId>,
    ) -> Vec<StagedNativeOwner> {
        let mut staged = Vec::new();
        for (pid, caller, generation) in candidates {
            if staged.len() >= SCOPED_OWNER_PREPARATION_ATTEMPTS {
                break;
            }
            if !work.charge(8) {
                break;
            }
            if let Some(one) = self.prepare_one_scoped_native_refresh(
                pid,
                caller,
                generation,
                &mut *acquisition,
                invalidated,
            ) {
                staged.push(one);
            }
        }
        staged
    }

    pub(super) fn prepare_one_scoped_native_refresh(
        &mut self,
        pid: u32,
        caller: CallerId,
        generation: crate::inspect_system::MemberGeneration,
        acquisition: &mut dyn ImageAcquisition,
        invalidated: &mut BTreeSet<CallerId>,
    ) -> Option<StagedNativeOwner> {
        let Some(owner) = self.owners.get(&caller).copied() else {
            // Not owning: the activation preparation owns it.
            return None;
        };
        let cause = if !self.scanned_owners.contains(&owner) {
            RefreshCause::ScopeRecheck
        } else if self.churned_owners.remove(&owner) {
            RefreshCause::LoaderHint
        } else {
            RefreshCause::Periodic
        };
        if let Err(error) = self.engine.request_inventory_refresh(owner, cause) {
            self.abandon_scoped_native_refresh(
                caller,
                pid,
                owner,
                None,
                format!("scoped owner refresh request failed: {error:#}"),
                invalidated,
            );
            return None;
        }
        let (expected, original) = match self.engine.begin_scoped_owner_refresh(owner) {
            Ok(begun) => begun,
            Err(error) => {
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    None,
                    format!("scoped owner refresh begin failed: {error:#}"),
                    invalidated,
                );
                return None;
            }
        };
        let window = ReadWindow::new(1, Instant::now() + Duration::from_secs(5))
            .expect("one-row observation window");
        let observation = match acquisition.acquire_caller_image(&original, window) {
            Ok(observation) => observation,
            Err(error) => {
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    None,
                    format!("scoped owner refresh observation unavailable: {error:#}"),
                    invalidated,
                );
                return None;
            }
        };
        let mut guard = FreshImageGuard::new(&mut *acquisition, &self.binder, window);
        let lease = match self.engine.acquire_inventory_scan(owner) {
            Ok(lease) => lease,
            Err(error) => {
                guard.release();
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    None,
                    format!("scoped owner refresh lease unavailable: {error:#}"),
                    invalidated,
                );
                return None;
            }
        };
        let window_id = self.next_window;
        self.next_window = self.next_window.saturating_add(1);
        let window_token = match self
            .engine
            .budget
            .begin_window(WindowId::new(window_id), u64::MAX)
        {
            Ok(token) => token,
            Err(error) => {
                guard.release();
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("scoped owner refresh window unavailable: {error}"),
                    invalidated,
                );
                return None;
            }
        };
        let checkpoint = match self.engine.budget.checkpoint(window_token.clone()) {
            Ok(checkpoint) => checkpoint,
            Err(error) => {
                let _ = self.engine.budget.finish_window(window_token);
                guard.release();
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("scoped owner refresh checkpoint unavailable: {error}"),
                    invalidated,
                );
                return None;
            }
        };
        let receipt = match self.engine.scan_inventory_owner(&lease, &mut guard) {
            Ok(receipt) => receipt,
            Err(error) => {
                let _ = self.engine.budget.finish_scan(checkpoint);
                let _ = self.engine.budget.finish_window(window_token);
                guard.release();
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("scoped owner refresh scan failed: {error:#}"),
                    invalidated,
                );
                return None;
            }
        };
        if let Err(error) = self.engine.budget.finish_scan(checkpoint) {
            let _ = self.engine.budget.finish_window(window_token);
            guard.release();
            self.abandon_scoped_native_refresh(
                caller,
                pid,
                owner,
                Some(&lease),
                format!("scoped owner refresh scan finish failed: {error}"),
                invalidated,
            );
            return None;
        }
        if let Err(error) = self.engine.budget.finish_window(window_token) {
            guard.release();
            self.abandon_scoped_native_refresh(
                caller,
                pid,
                owner,
                Some(&lease),
                format!("scoped owner refresh window finish failed: {error}"),
                invalidated,
            );
            return None;
        }
        let prepared = match self
            .engine
            .prepare_inventory_reconciliation(receipt, &mut guard)
        {
            Ok(prepared) => prepared,
            Err(error) => {
                guard.release();
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("scoped owner refresh preparation failed: {error:#}"),
                    invalidated,
                );
                return None;
            }
        };
        let preflighted = match Engine::preflight_scoped_reconciliation(prepared) {
            Ok(preflighted) => preflighted,
            Err(error) => {
                guard.release();
                self.abandon_scoped_native_refresh(
                    caller,
                    pid,
                    owner,
                    Some(&lease),
                    format!("scoped owner refresh preflight failed: {error:#}"),
                    invalidated,
                );
                return None;
            }
        };
        guard.release();
        Some(StagedNativeOwner {
            caller,
            pid,
            generation,
            expected,
            observation,
            original,
            owner,
            lease,
            preflighted,
        })
    }

    /// Abandon one scoped refresh with a named refusal gap: clear
    /// the candidate flag and release the lease through the engine,
    /// each failure reporting its own loud gap, and route an owner
    /// whose checked image ended to this pass's suspend set.
    pub(super) fn abandon_scoped_native_refresh(
        &mut self,
        caller: CallerId,
        pid: u32,
        owner: ProcessViewId,
        lease: Option<&ScanLease>,
        reason: impl Into<String>,
        invalidated: &mut BTreeSet<CallerId>,
    ) {
        self.refuse_scoped_native_refresh(caller, pid, reason.into());
        self.release_scoped_refresh_state(caller, pid, owner, lease);
        if matches!(self.engine.inventory_owner_image_changed(owner), Ok(true)) {
            invalidated.insert(caller);
        }
    }

    /// Release one staged refresh with no gap (deferral past the
    /// shared commit budget, or a permitted member of an incomplete
    /// transaction): only a failed state release reports loudly.
    pub(super) fn release_staged_native_refresh(&mut self, staged: StagedNativeOwner) {
        self.release_scoped_refresh_state(
            staged.caller,
            staged.pid,
            staged.owner,
            Some(&staged.lease),
        );
    }

    pub(super) fn release_scoped_refresh_state(
        &mut self,
        caller: CallerId,
        pid: u32,
        owner: ProcessViewId,
        lease: Option<&ScanLease>,
    ) {
        if let Err(error) = self.engine.abandon_scoped_owner_refresh(owner, lease) {
            self.refuse_scoped_native_refresh(
                caller,
                pid,
                format!("scoped owner refresh abandon failed: {error:#}"),
            );
        }
    }

    pub(super) fn refuse_scoped_native_refresh(
        &mut self,
        caller: CallerId,
        pid: u32,
        reason: impl Into<String>,
    ) {
        self.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: Some(pid),
            subject: "native owner refresh refused".into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
    }

    /// Commit one staged refresh under its borrowed final-sample
    /// permit: bounded pure work only. The engine commit clears the
    /// candidate flag and releases the lease on every path; a
    /// refused commit keeps prior facts, reports by name, and routes
    /// a changed image to this pass's suspend set. Returns whether
    /// the member was lost at a proof/liveness check after its
    /// permit was granted (proof validation, or the engine
    /// commit's liveness re-check): the caller then withdraws the
    /// caller's admission standing if the transaction is still
    /// complete. Other refused commits keep the owner.
    pub(super) fn commit_scoped_native_refresh(
        &mut self,
        staged: StagedNativeOwner,
        permit: &CgroupAdmissionPermit<'_>,
        verdicts: &BTreeMap<AttachModuleKey, AttachVerdict>,
        now_ns: u64,
        invalidated: &mut BTreeSet<CallerId>,
    ) -> bool {
        let StagedNativeOwner {
            caller,
            pid,
            generation,
            observation,
            original,
            owner,
            lease,
            preflighted,
            ..
        } = staged;
        let Some(proof) = ScopedOwnerProof::validate(pid, &generation, permit) else {
            self.abandon_scoped_native_refresh(
                caller,
                pid,
                owner,
                Some(&lease),
                "the refreshed member does not match the final-sample permit",
                invalidated,
            );
            return true;
        };
        #[cfg(test)]
        scoped_commit_gate_test::notify(scoped_commit_gate_test::Phase::RefreshProofValidated);
        let mut replay = ReplayImageGuard {
            original,
            observation,
        };
        match self.engine.commit_scoped_owner_refresh(
            owner,
            preflighted,
            &lease,
            &proof,
            &mut replay,
        ) {
            Ok(commit) => {
                self.project_native_commit(caller, owner, &commit, verdicts, now_ns);
                if commit.complete {
                    self.complete_scanned.insert(caller);
                }
                self.scanned_owners.insert(owner);
                false
            }
            Err(error) => {
                self.refuse_scoped_native_refresh(
                    caller,
                    pid,
                    format!("scoped owner refresh commit failed: {error:#}"),
                );
                if matches!(self.engine.inventory_owner_image_changed(owner), Ok(true)) {
                    invalidated.insert(caller);
                    false
                } else {
                    !replay.original.still_the_same()
                }
            }
        }
    }

    /// Commit one staged native owner under its borrowed final-sample
    /// permit: bounded pure work only. Validates the staged pid and
    /// generation against the permit, installs native-exact caller
    /// authority, activates the staged owner (which replays the stored
    /// observation through the real binding comparison and applies the
    /// preflighted reconciliation with no provider I/O), binds owner
    /// to caller, and projects the commit. Any failure releases the
    /// staged reservation and lease with a named gap; an installed
    /// authority rolls back when the engine commit refuses, and a
    /// rollback that misses its installed image retires the caller
    /// instead of leaving native-exact authority without an owner.
    pub(super) fn commit_staged_native_owner(
        &mut self,
        staged: StagedNativeOwner,
        permit: &CgroupAdmissionPermit<'_>,
        verdicts: &BTreeMap<AttachModuleKey, AttachVerdict>,
        now_ns: u64,
    ) {
        let StagedNativeOwner {
            caller,
            pid,
            generation,
            expected,
            observation,
            original,
            owner,
            lease,
            preflighted,
        } = staged;
        let Some(proof) = ScopedOwnerProof::validate(pid, &generation, permit) else {
            self.abandon_staged_native_owner(
                caller,
                pid,
                owner,
                Some(&lease),
                "the staged member does not match the final-sample permit; scan-pinned fallback retained",
            );
            return;
        };
        if let Err(failure) = self
            .adapter
            .install_scoped_native_authority(caller, expected, &proof)
        {
            self.abandon_staged_native_owner(
                caller,
                pid,
                owner,
                Some(&lease),
                format!("native authority installation refused: {}", failure.reason),
            );
            return;
        }
        let mut replay = ReplayImageGuard {
            original,
            observation,
        };
        match self
            .engine
            .activate_staged_owner(owner, preflighted, &lease, &proof, &mut replay)
        {
            Ok(commit) => {
                self.owners.insert(caller, owner);
                // The same caller incarnation now holds its native
                // owner: its pending retry-by-design delays resolve to
                // typed notes (a non-retained row stays as it is).
                for delay in ActivationDelay::ALL {
                    self.registry.classify_gap(
                        delay.row(caller, pid),
                        crate::discovery::caller_registry::GapClass::Note(delay.note()),
                    );
                }
                self.project_native_commit(caller, owner, &commit, verdicts, now_ns);
                if commit.complete {
                    self.complete_scanned.insert(caller);
                }
            }
            Err(error) => {
                self.rollback_installed_native_authority(caller, pid, expected, &error, now_ns);
            }
        }
    }

    /// Roll back one installed native authority after its staged
    /// activation failed: restore scan-pinned authority when the
    /// installed image still stands. When the rollback misses its
    /// installed image, the installed authority survives with no
    /// activated owner, so retire the caller (evidence retained)
    /// instead of leaving a live `NativeExact` caller without its
    /// owner. Bounded pure work: no provider I/O. Every outcome
    /// reports its own named gap; nothing drops silently.
    pub(super) fn rollback_installed_native_authority(
        &mut self,
        caller: CallerId,
        pid: u32,
        expected: BoundImage,
        error: &anyhow::Error,
        now_ns: u64,
    ) {
        if let Err(rollback) = self
            .adapter
            .cancel_scoped_native_authority(caller, expected)
        {
            self.refuse_scoped_native_owner(caller, pid, rollback);
            if self.adapter.retire_native_caller_without_owner(
                caller,
                "native authority rollback missed its installed image after a failed activation; the caller retires with its evidence rather than keep native-exact authority without an activated owner".into(),
                now_ns,
            ) {
                self.retire_caller_in_registry(caller, now_ns);
                self.refuse_scoped_native_owner(
                    caller,
                    pid,
                    "the installed native authority survived a missed rollback with no activated owner; the caller retired with its evidence; scan-pinned fallback is not claimed",
                );
            }
        }
        self.refuse_scoped_native_owner(
            caller,
            pid,
            format!("staged owner activation failed: {error:#}"),
        );
    }

    /// Revise the engine tail after scoped owner work: the batch
    /// tail already ran at this publication's start, and owner
    /// preparation dirtied its inputs whether or not any activation
    /// committed, so republish before the publication's revisions are
    /// cut. Infallible by construction — the scoped region allows no
    /// later fallible tail — so a failed revision keeps the previous
    /// publication with a named gap and never unwinds committed work.
    pub(super) fn revise_engine_tail_after_scoped_owners(&mut self) {
        if let Err(error) = self.engine.publish_batch_tail(true) {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "engine tail revision failed".into(),
                reason: format!(
                    "scoped owner work could not revise the engine tail: {error:#}; the previous publication stands"
                ),
                budget: None,
                units: None,
            });
        }
    }

    /// Release one staged owner that cannot commit: the scan lease when
    /// one was acquired, and the staged record, view, and ID occupancy,
    /// with a named refusal gap. Every release step reports its own
    /// loud gap on failure; nothing is dropped silently.
    pub(super) fn abandon_staged_native_owner(
        &mut self,
        caller: CallerId,
        pid: u32,
        owner: ProcessViewId,
        lease: Option<&ScanLease>,
        reason: impl Into<String>,
    ) {
        self.refuse_scoped_native_owner(caller, pid, reason.into());
        if let Some(lease) = lease
            && let Err(error) = self.engine.release_inventory_scan(lease)
        {
            self.refuse_scoped_native_owner(
                caller,
                pid,
                format!("staged scan lease release failed: {error:#}"),
            );
        }
        if let Err(error) = self.engine.release_staged_owner(owner) {
            self.refuse_scoped_native_owner(
                caller,
                pid,
                format!("staged owner release failed: {error:#}"),
            );
        }
    }

    pub(super) fn refuse_scoped_native_owner(
        &mut self,
        caller: CallerId,
        pid: u32,
        reason: impl Into<String>,
    ) {
        self.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: Some(pid),
            subject: ACTIVATION_REFUSED_SUBJECT.into(),
            reason: reason.into(),
            budget: None,
            units: None,
        });
    }

    /// One native owner through the core: refresh request, lease, I4a
    /// window, scan, prepare, commit (which revalidates at the
    /// publication boundary). The lease releases on every path.
    pub(super) fn scan_owner(
        &mut self,
        owner: ProcessViewId,
        guard: &mut dyn ImageGuard,
        deadline_ns: u64,
        now_ns: u64,
    ) -> Result<InventoryCommit> {
        let cause = if !self.scanned_owners.contains(&owner) {
            // Admission scan: scope membership was verified at open;
            // re-verify it at the first scan boundary.
            RefreshCause::ScopeRecheck
        } else if self.churned_owners.remove(&owner) {
            // The previous pass observed mapping churn for this owner:
            // a post-hoc loader hint, honestly labeled.
            RefreshCause::LoaderHint
        } else {
            RefreshCause::Periodic
        };
        self.engine.request_inventory_refresh(owner, cause)?;
        if deadline_ns <= now_ns {
            // The pass ran out of time before this owner: defer through
            // the receipt vocabulary, so preparation refuses with the
            // canonical reason and the refresh request stays pending.
            let receipt = ScanReceipt::Deferred {
                owner,
                reason: DEADLINE_DEFERRED,
            };
            let prepared = self
                .engine
                .prepare_inventory_reconciliation(receipt, guard)?;
            return self.engine.commit_inventory_reconciliation(prepared, guard);
        }
        let lease = self.engine.acquire_inventory_scan(owner)?;
        let result = (|| {
            let id = self.next_window;
            self.next_window = self.next_window.saturating_add(1);
            let window = self
                .engine
                .budget
                .begin_window(WindowId::new(id), deadline_ns)
                .map_err(anyhow::Error::msg)?;
            let checkpoint = self
                .engine
                .budget
                .checkpoint(window.clone())
                .map_err(anyhow::Error::msg)?;
            let receipt = self.engine.scan_inventory_owner(&lease, guard)?;
            self.engine
                .budget
                .finish_scan(checkpoint)
                .map_err(anyhow::Error::msg)?;
            self.engine
                .budget
                .finish_window(window)
                .map_err(anyhow::Error::msg)?;
            let prepared = self
                .engine
                .prepare_inventory_reconciliation(receipt, guard)?;
            // I3: commit revalidates after the synchronous gap above;
            // preparation alone grants nothing.
            self.engine.commit_inventory_reconciliation(prepared, guard)
        })();
        let release = self.engine.release_inventory_scan(&lease);
        match (result, release) {
            (Ok(commit), Ok(())) => {
                self.scanned_owners.insert(owner);
                Ok(commit)
            }
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
        }
    }

    /// Project one native commit into the registry: committed modules of
    /// this owner become mapping evidence; previously mapped edges the
    /// commit no longer shows become absences (authoritative only when
    /// the receipt was complete).
    pub(super) fn project_native_commit(
        &mut self,
        caller: CallerId,
        owner: ProcessViewId,
        commit: &InventoryCommit,
        verdicts: &BTreeMap<AttachModuleKey, AttachVerdict>,
        now_ns: u64,
    ) {
        let pid = self
            .adapter
            .record(caller)
            .map(|record| record.pid)
            .unwrap_or(0);
        let modules: Vec<(ModuleKey, ModuleInfo, AttachModuleKey)> = self
            .engine
            .modules
            .iter()
            .filter(|module| module.scanned.view == owner)
            .filter_map(|module| {
                let summary = self.engine.pinned.summary(module.object)?;
                let sha256 = summary.sha256.to_string();
                let attach_key = AttachModuleKey {
                    object: module.scanned.key,
                    sha256: sha256.clone(),
                };
                let verdict = verdicts.get(&attach_key);
                let key = ModuleKey::physical(
                    module.scanned.key.device.major,
                    module.scanned.key.device.minor,
                    module.scanned.key.inode,
                    Some(sha256),
                    &module.scanned.path,
                );
                Some((
                    key.clone(),
                    native_module_info(&self.engine, module, key, verdict),
                    attach_key,
                ))
            })
            .collect();
        for (key, info, attach_key) in &modules {
            self.registry
                .note_mapping(caller, pid, info.clone(), now_ns);
            let verdict = verdicts.get(attach_key);
            self.stage_capture_coverage(caller, pid, key, Some(attach_key), verdict);
        }
        // Absences are evaluated against the last published snapshot:
        // edges the commit no longer shows, for this caller only.
        let committed: BTreeSet<ModuleKey> =
            modules.iter().map(|(key, _, _)| key.clone()).collect();
        let mut absent = false;
        for edge in self
            .registry
            .edges_of(caller)
            .filter(|edge| matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain))
            .map(|edge| (edge.module, edge.mapping))
            .collect::<Vec<_>>()
        {
            let shown = self
                .registry
                .module(edge.0)
                .is_some_and(|module| committed.contains(&module.key));
            if !shown {
                // Native commits carry no collection launch stamp (native
                // scope, not --system): unmeasured, old absence behavior.
                self.registry
                    .note_module_absent(caller, edge.0, commit.complete, now_ns, None);
                if !commit.complete {
                    self.tail_uncertain.insert(caller);
                }
                absent = commit.complete && edge.1 == MappingState::Mapped;
            }
        }
        if absent {
            // Mapping churn observed: the next pass scans this owner
            // under a loader hint.
            self.churned_owners.insert(owner);
        }
    }

    /// The one native staging call (plan §3.6): witness reads, lifecycle
    /// quanta and the final flush all enter here, before `commit_batch`.
    /// Whether this witness batch may feed the retained-identity
    /// fallback (v0.7.0: PID scope only). The kernel binds PID-scope
    /// entry probes to the original task, so a row recorded while the
    /// original task lived still names it even if the pid is reused
    /// later; in cgroup/system scope probes attach to all processes and
    /// the same row is ambiguous. The fallback also needs held custody
    /// (or a clean exit proof: a link acquired after the original exited
    /// may name a reused pid) and comparable exit clocks. The batch's own
    /// custody is read here because it folds into capture coverage only
    /// after absorption; a previously folded clean exit proof also
    /// qualifies.
    pub(super) fn retained_fallback_allowed(&self, batch: &WitnessBatch) -> bool {
        if !matches!(self.engine.scope, Scope::Pid(_)) {
            return false;
        }
        if !self.exit_clocks_comparable {
            return false;
        }
        match &batch.custody {
            ScopeCustody::PidHeld => true,
            ScopeCustody::PidExited { proof, .. } => self.capture.as_ref().is_some_and(|capture| {
                matches!(capture.scope, CaptureScopeCoverage::Pid(scope) if scope == proof.scope())
                    || capture.original_pid_exit.is_some()
            }),
            _ => false,
        }
    }

    /// A witness read also forwards its health and custody to capture
    /// coverage (`note_witness_batch`); after `end_capture_coverage` that
    /// half stages nothing, while witnessed use — a positive fact — still
    /// binds and stages. Rows are decided by the binder (§3.3); decided
    /// rows stage as edge witnesses or module-level unbound use, and a
    /// proven exec transition retires its incarnation and admits the
    /// successor (the receipt carries those events). The binder census is
    /// staged with every call.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 drives native capture.
    pub(crate) fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        // Every staged batch syncs the binder's clock comparability first,
        // so absorption and every decision it triggers see the current
        // value.
        self.binder
            .set_exit_clocks_comparable(self.exit_clocks_comparable);
        // A completed witness sweep proves no older row for its domain is
        // still in flight; a Finish means no later evidence at all. Both
        // release departed tombstones only after this batch's decisions
        // are staged below. The sweep's beginning is read before staging
        // (staging clears it on completion): only tombstones pruned
        // before it began expire, and only on a gap-free sweep.
        let tombstone_cleanup = match &batch {
            NativeBatch::Witness(batch) if batch.sweep_completed => Some((
                batch.domain,
                false,
                self.capture
                    .as_ref()
                    .and_then(|capture| capture.sweep_began_ns)
                    .unwrap_or(batch.health_read_ns),
                !batch.sweep_gaps,
            )),
            NativeBatch::Finish { domain } => Some((*domain, true, 0, true)),
            _ => None,
        };
        // The domain this batch stages (semantic batches stage none):
        // the receipt reports its owed re-sight work below.
        let resight_domain = match &batch {
            NativeBatch::Witness(batch) => Some(batch.domain),
            NativeBatch::Lifecycle(batch) => Some(batch.domain),
            NativeBatch::Finish { domain } => Some(*domain),
            NativeBatch::Semantic(_) => None,
            // An INFO quantum stages its drained domain like any
            // evidence batch: the receipt reports that domain's owed
            // re-sight work so the stop machine cannot finish past it.
            NativeBatch::Info(batch) => Some(batch.domain),
        };
        let mut hook_events = Vec::new();
        match batch {
            NativeBatch::Witness(batch) => {
                // The binder absorbs before the batch's health is noted:
                // the clean-read decision must see this batch's undecided
                // rows (a stamped pending row withholds the proven-clean
                // instant). Absorption stages no registry mutation, so
                // staging order is unchanged.
                self.holder_pool.reset();
                self.reserve_held_front(batch.domain);
                // Terminal refreshes are witness-only: drain the queued
                // hooks here once stopped, or no lifecycle staging
                // remains to stamp them. Active capture drains on its
                // lifecycle batches instead, leaving witness stagings
                // to their rows.
                if self.stopped {
                    self.drain_deferred_hooks();
                }
                let gate = RetainedGate {
                    adapter: &self.adapter,
                    allowed: self.retained_fallback_allowed(&batch),
                    exit_witness: &self.leader_exit_witness,
                    exit_allowed: self.exit_witness_allowed(&batch),
                    pool: &self.holder_pool,
                    hooks: &self.deferred_hooks,
                };
                // An incomplete re-sight pass resumes on the next
                // witness batch (the owed attempts persist in the
                // binder); the receipt below reports whether any
                // remain, so the stop machine can read on for them.
                // The gate doubles as the decide-time validator, so
                // exit snapshots revalidate against these same stamps.
                let _resight = self.binder.absorb_witnesses_with_validator(
                    &batch,
                    &gate,
                    &mut *identity,
                    Some(&gate),
                );
                self.record_holder_pool_exhaustion();
                self.note_witness_batch(&batch);
                self.record_witness_integrity(&batch);
                // Counts merge before the binder's decisions stage, so a
                // row that binds in this batch stages with its refresh.
                self.absorb_pair_counts(&batch);
                // Latch EXEC evidence loss (discovery ring loss rides
                // the witness health) before decisions stage, so rows
                // staged below resolve against the current latch.
                self.note_exec_loss_from_binder(batch.domain);
            }
            NativeBatch::Lifecycle(batch) => {
                // One shared teardown-deferral window for this staging
                // pass, like the discovery entries: the coordinator
                // engine's budget otherwise depletes monotonically
                // across the capture.
                self.engine.begin_teardown_pass();
                self.lifecycle_high_water_bytes = self
                    .lifecycle_high_water_bytes
                    .max(batch.drain_high_water_bytes);
                // Leader exits note before absorption: the decisions
                // absorption releases revalidate against the current
                // witness, which includes this batch's own hooks.
                // (Absorption reads only EXEC records, horizons and
                // failures, so the order is otherwise unobservable.)
                // Stamping and the absorption below share one fresh
                // holder pool, the deferred hooks draining first. The
                // held front's scan is reserved before the drain so it
                // progresses even while the drain stays busy.
                self.holder_pool.reset();
                self.reserve_held_front(batch.domain);
                self.note_leader_exits(&batch);
                let gate = RetainedGate {
                    adapter: &self.adapter,
                    allowed: false,
                    exit_witness: &self.leader_exit_witness,
                    // Resolve runs on witness batches only; the
                    // validator below ignores this health gate.
                    exit_allowed: false,
                    pool: &self.holder_pool,
                    hooks: &self.deferred_hooks,
                };
                self.binder
                    .absorb_lifecycle_with_validator(&batch, Some(&gate));
                self.record_holder_pool_exhaustion();
                // Stash EXEC exe identities before the hook loop (the
                // join is numbering-independent: domain and ticket,
                // never the pid) and latch any lifecycle loss first,
                // so rows staged below resolve against it.
                self.stash_exec_exes(&batch);
                self.note_exec_loss_from_binder(batch.domain);
                // Exec hooks for callers the binder never held mint through
                // the hook path (the lost race); held callers stay the
                // row-proven path's. Runs after absorption so a row the
                // exec's own decide-ready bound already owns its caller.
                let domain = batch.domain;
                for record in &batch.records {
                    if record.kind != DISCOVERY_KIND_EXEC {
                        continue;
                    }
                    hook_events.extend(self.apply_exec_hook(
                        domain,
                        record,
                        identity,
                        now_ns,
                        &mut crate::attach::monotonic_ns,
                    ));
                }
            }
            NativeBatch::Finish { domain } => {
                self.binder.finish(domain);
                self.disclose_info_deferred_fold();
                self.disclose_info_cut_at_finish();
                // No settled-aggregate staging here: every terminal
                // path discloses through the one shared finish
                // function at the final tails instead, so late
                // accumulation (semantic stop drains landing after a
                // native Finish) still folds into the single
                // disclosure instead of fragmenting across two.
            }
            NativeBatch::Semantic(batch) => self.stage_semantic_batch(batch),
            // Keymeta Task 7 (spec §17.5): decode, resolve and join
            // one INFO quantum; degradation notes registry gaps.
            NativeBatch::Info(batch) => self.ingest_info_batch(&batch),
        }
        let mut receipt = self.stage_binder_output(identity, now_ns);
        receipt.events.extend(hook_events);
        if let Some(domain) = resight_domain {
            receipt.resight_owed = self.binder.resight_owed(domain);
            receipt.decision_owed = self.binder.decision_owed(domain);
        }
        self.reconcile_count_eligibility(identity, &mut RecoveryWorkBudget::new());
        if let Some((domain, finished, began_ns, gap_free)) = tombstone_cleanup {
            self.expire_exec_tombstones(domain, began_ns, gap_free);
            if finished {
                self.finish_native_domain(domain);
            }
        }
        receipt
    }

    /// The domain will produce no more evidence: drop its departed
    /// tombstone maps (both would otherwise live for the whole capture)
    /// and its EXEC-loss latch. Pair totals stay: they are the exact
    /// counted aggregate, not per-pair revival state.
    pub(super) fn finish_native_domain(&mut self, domain: NativeDomainId) {
        self.exec_pruned
            .retain(|cookie, _| cookie.domain() != domain);
        self.exec_loss_domains.remove(&domain);
        self.pair_dropped_tombstones
            .retain(|key, _| key.image.domain() != domain);
        // Fold memory, the fold-loss latch, its overflow tier and the
        // class poison are per-domain departed state like the
        // tombstones: a finished domain's revivals are impossible, so
        // its folds and latches leave with it instead of misfiring on
        // a later domain's same-class keys.
        self.pair_folded
            .retain(|key, _| key.image.domain() != domain);
        self.pair_fold_lost
            .retain(|key| key.image.domain() != domain);
        self.pair_fold_lost_overflow
            .retain(|key| key.image.domain() != domain);
        self.pair_fold_lost_poisoned
            .retain(|class| class.domain != domain);
    }

    /// Whether this witness batch may resolve rows through a witnessed
    /// leader exit: system scope, comparable exit clocks and a healthy
    /// read (a poisoned owner drops lifecycle records before the ring,
    /// so an unhealthy capture cannot prove a hook was not missed).
    pub(super) fn exit_witness_allowed(&self, batch: &WitnessBatch) -> bool {
        matches!(self.engine.scope, Scope::System)
            && self.exit_clocks_comparable
            && batch.health.failures.is_empty()
            && batch.health_unproven.is_none()
            && batch.health_regression.is_none()
    }

    /// Reserve the held front's validator scan before this staging's
    /// other phases spend the pool. Zero when no covered exit row
    /// waits at the front (the common case: no reservation).
    pub(super) fn reserve_held_front(&self, domain: NativeDomainId) {
        let units = self
            .binder
            .covered_exit_retry_pid(domain)
            .map(|pid| self.adapter.proven_count(pid))
            .unwrap_or(0);
        self.holder_pool.set_reservation(units);
    }

    pub(super) fn stage_binder_output(
        &mut self,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        let decisions = self.binder.take_decisions();
        let decided = decisions.len();
        let mut unresolved: Vec<String> = Vec::new();
        // Scan-learned exe identities, built at most once per call
        // and only when an unbound image stages.
        let mut learned: Option<LearnedExeMaps> = None;
        for decision in decisions {
            if let Err(reason) = self.stage_witness(decision, &mut learned) {
                self.registry.note_unresolved_witness();
                unresolved.push(reason);
            }
        }
        if let Some(first) = unresolved.first() {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "native witness without a module".into(),
                reason: format!(
                    "{} witness row(s) named no admitted module this batch (first: {first}); \
                     their use is object-level only and is not shown",
                    unresolved.len()
                ),
                budget: None,
                units: None,
            });
        }
        let mut events = Vec::new();
        for transition in self.binder.take_transitions() {
            events.extend(self.apply_exec_transition(
                transition,
                &mut *identity,
                now_ns,
                &mut crate::attach::monotonic_ns,
            ));
        }
        self.apply_reconcile_events(&events, now_ns);
        self.registry
            .note_witness_census(self.binder.census().clone());
        NativeReceipt {
            events,
            decided,
            resight_owed: false,
            decision_owed: false,
        }
    }

    /// Stages one decided row against the modules its witness endpoint is
    /// admitted for. `Err` names a row whose endpoint resolves to no
    /// module.
    pub(super) fn stage_witness(
        &mut self,
        decision: Decision,
        learned: &mut Option<LearnedExeMaps>,
    ) -> Result<(), String> {
        let Decision { row, binding } = decision;
        let modules = match self.witness_modules(&row) {
            Ok(modules) => modules,
            Err(reason) => {
                self.drop_pair_count(&row, DiagnosticReason::NotAdmitted);
                if let Binding::Unbound(unbound) = binding {
                    self.note_preadmission(row.host_tgid, &[None], unbound, row.recorded_at_ns);
                }
                return Err(reason);
            }
        };
        match binding {
            Binding::Bound(caller) => {
                self.bind_pair_count(&row, caller, &modules);
                self.registry
                    .note_bound_witness(caller, modules, row.recorded_at_ns)
            }
            Binding::Unbound(reason) => {
                // The dropped absolute folds into the single module's
                // lower bound: the pair never publishes, but its held
                // entries are a positive module-level fact.
                let folded = self.drop_pair_count(&row, diagnostic_binding_reason(reason));
                let keys: Vec<Option<ModuleKey>> = modules.iter().cloned().map(Some).collect();
                self.note_preadmission(row.host_tgid, &keys, reason, row.recorded_at_ns);
                let cookie = row.cookie();
                // The EXEC join is the exact typed pair: the row's
                // domain-tagged cookie against the EXEC's ticket in
                // the same domain. An arrival resolves now; without
                // one, latched domain loss reads lost, else the
                // image stays provisionally unjoined (a later EXEC
                // backfills it, later loss flips it).
                let exe = match self.exec_exe.get(&cookie).copied() {
                    Some(stashed) => {
                        let (learned, all_learned) = learned.get_or_insert_with(|| {
                            Self::scan_exe_candidates_cached(
                                &self.adapter,
                                &mut self.exe_probe_cache,
                                crate::discovery::unbound_exe::real_maps_identity,
                            )
                        });
                        self.resolve_unbound_exe(stashed, learned, all_learned)
                    }
                    None if self.exec_pruned.contains_key(&cookie)
                        || self.exec_evidence_lost(cookie.domain()) =>
                    {
                        UnboundExe {
                            dev: 0,
                            ino: 0,
                            path: None,
                            resolution: ExeResolution::ExecRecordLost,
                            identity_candidates: Vec::new(),
                        }
                    }
                    None => UnboundExe {
                        dev: 0,
                        ino: 0,
                        path: None,
                        resolution: ExeResolution::NoExecRecord,
                        identity_candidates: Vec::new(),
                    },
                };
                let image = UnboundImage {
                    cookie,
                    pid_host: row.host_tgid,
                    first_call_ns: row.recorded_at_ns,
                    calls: folded,
                    exe,
                };
                self.registry.note_unbound_witness_with_image(
                    modules,
                    row.recorded_at_ns,
                    reason,
                    folded,
                    Some(image),
                )
            }
        }
        Ok(())
    }
}
