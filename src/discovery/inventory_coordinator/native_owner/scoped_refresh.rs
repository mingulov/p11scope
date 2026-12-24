//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/native_owner.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Prepare scoped refreshes for already-owning prepared members,
    /// before the final membership sample, stalest owner first (the
    /// caller sorted the candidates; a pending epoch is the stalest
    /// state). Bounded like activation preparation. Runs only when
    /// no activation was staged this pass: the one scoped commit
    /// belongs to the activation, and a refresh prepared beside it
    /// could only abandon after spending the same acquisitions.
    pub(in crate::discovery::engine::inventory_coordinator) fn prepare_scoped_native_refreshes(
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

    fn prepare_one_scoped_native_refresh(
        &mut self,
        pid: u32,
        caller: CallerId,
        generation: crate::inspect_system::MemberGeneration,
        acquisition: &mut dyn ImageAcquisition,
        invalidated: &mut BTreeSet<CallerId>,
    ) -> Option<StagedNativeOwner> {
        let Some(owner) = self.native_owners.owners.get(&caller).copied() else {
            // Not owning: the activation preparation owns it.
            return None;
        };
        let cause = if !self.native_owners.scanned_owners.contains(&owner) {
            RefreshCause::ScopeRecheck
        } else if self.native_owners.churned_owners.remove(&owner) {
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
        let window = ReadWindow::new(1, crate::clock::now() + Duration::from_secs(5))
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
        let window_id = self.native_owners.next_window;
        self.native_owners.next_window = self.native_owners.next_window.saturating_add(1);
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
    pub(in crate::discovery::engine::inventory_coordinator) fn abandon_scoped_native_refresh(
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
    pub(in crate::discovery::engine::inventory_coordinator) fn release_staged_native_refresh(
        &mut self,
        staged: StagedNativeOwner,
    ) {
        self.release_scoped_refresh_state(
            staged.caller,
            staged.pid,
            staged.owner,
            Some(&staged.lease),
        );
    }

    fn release_scoped_refresh_state(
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

    fn refuse_scoped_native_refresh(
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
    pub(in crate::discovery::engine::inventory_coordinator) fn commit_scoped_native_refresh(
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
                    self.semantic_tail.scanned_completely(caller);
                }
                self.native_owners.scanned_owners.insert(owner);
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
}
