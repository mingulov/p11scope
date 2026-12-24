//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/native_owner.rs

use super::*;

/// One staged native owner: all preparation I/O (fresh observation,
/// warm view, guarded scan, prepared reconciliation, pin preflight)
/// complete before the final membership sample, awaiting the
/// permit-backed commit. Owns its evidence; the commit judges it
/// through the real invoked paths and either activates or releases
/// everything.
pub(in crate::discovery::engine::inventory_coordinator) struct StagedNativeOwner {
    pub(in crate::discovery::engine::inventory_coordinator) caller: CallerId,
    pub(in crate::discovery::engine::inventory_coordinator) pid: u32,
    pub(in crate::discovery::engine::inventory_coordinator) generation:
        crate::inspect_system::MemberGeneration,
    pub(super) expected: BoundImage,
    pub(in crate::discovery::engine::inventory_coordinator) observation: CallerImageObservation,
    pub(in crate::discovery::engine::inventory_coordinator) original: Arc<PidPin>,
    pub(in crate::discovery::engine::inventory_coordinator) owner: ProcessViewId,
    pub(in crate::discovery::engine::inventory_coordinator) lease: ScanLease,
    pub(super) preflighted: PreflightedReconciliation,
}

/// Pure commit-time image guard: replays the preparation's stored
/// observation through the real binding comparison. No new I/O — the
/// commit stays bounded pure work — and no copied bools: authority is
/// computed here from evidence on every invocation.
pub(in crate::discovery::engine::inventory_coordinator) struct ReplayImageGuard {
    pub(in crate::discovery::engine::inventory_coordinator) original: Arc<PidPin>,
    pub(in crate::discovery::engine::inventory_coordinator) observation: CallerImageObservation,
}

impl ImageGuard for ReplayImageGuard {
    fn check(&mut self, view: &ProcessView, expected: BoundImage) -> ImageCheck {
        if !view.still_the_same() {
            return ImageCheck::Unavailable;
        }
        if !Arc::ptr_eq(view.retained_pin_arc(), &self.original) {
            return ImageCheck::Unavailable;
        }
        match expected.compare_observation(&self.original, &self.observation) {
            BindingObservation::Match => ImageCheck::Exact,
            BindingObservation::DifferentImage => ImageCheck::Changed,
            BindingObservation::Unavailable => ImageCheck::Unavailable,
        }
    }
}

/// At most four staged owner preparations per publication (mirrors the
/// semantic-preparation bound): activation stays bounded work.
pub(super) const SCOPED_OWNER_PREPARATION_ATTEMPTS: usize = 4;

/// Interim one-owner-per-transaction gate: preparations share one
/// committed snapshot and each commit replaces the whole engine
/// state, so at most one staged owner may commit per transaction;
/// further permitted members defer deterministically to a later
/// pass with their staged state released. Activations and refreshes
/// share this budget, activations first.
pub(in crate::discovery::engine::inventory_coordinator) const SCOPED_OWNER_COMMITS_PER_TRANSACTION: usize = 1;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Prepare native owner activation for prepared members with live
    /// callers, before the final membership sample. All owner I/O
    /// completes here; each returned staged handle commits only under
    /// its matching borrowed permit, or releases. Members without a
    /// settled expected image or without an acquisition answer skip
    /// with a named gap. Already-owning members are the refresh
    /// path's candidates, never this one's.
    pub(in crate::discovery::engine::inventory_coordinator) fn prepare_scoped_native_owners(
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

    fn prepare_one_scoped_native_owner(
        &mut self,
        pid: u32,
        caller: CallerId,
        generation: crate::inspect_system::MemberGeneration,
        acquisition: &mut dyn ImageAcquisition,
    ) -> Option<StagedNativeOwner> {
        if self.native_owners.owners.contains_key(&caller) {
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
        let window = ReadWindow::new(1, crate::clock::now() + Duration::from_secs(5))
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
    pub(in crate::discovery::engine::inventory_coordinator) fn commit_staged_native_owner(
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
                self.native_owners.owners.insert(caller, owner);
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
                    self.semantic_tail.scanned_completely(caller);
                }
            }
            Err(error) => {
                self.rollback_installed_native_authority(caller, pid, expected, &error, now_ns);
            }
        }
    }

    /// Release one staged owner that cannot commit: the scan lease when
    /// one was acquired, and the staged record, view, and ID occupancy,
    /// with a named refusal gap. Every release step reports its own
    /// loud gap on failure; nothing is dropped silently.
    pub(in crate::discovery::engine::inventory_coordinator) fn abandon_staged_native_owner(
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
}
