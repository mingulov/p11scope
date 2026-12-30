//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

#[path = "native_owner/scoped_owner.rs"]
mod scoped_owner;
#[path = "native_owner/scoped_refresh.rs"]
mod scoped_refresh;
#[path = "native_owner/scoped_scan.rs"]
mod scoped_scan;
use self::scoped_scan::{ACTIVATION_REFUSALS, REFRESH_REFUSALS, ScannedOwner};

pub(in crate::discovery::engine::inventory_coordinator) use self::scoped_owner::*;

owned_state! {
    /// Which process view owns each caller.
    pub(crate) struct NativeOwners {
        owners: BTreeMap<CallerId, ProcessViewId>,
        pending_owners: BTreeMap<u32, ProcessViewId>,
        scanned_owners: BTreeSet<ProcessViewId>,
        churned_owners: BTreeSet<ProcessViewId>,
        next_window: u64,
    }
}

impl NativeOwners {
    pub(crate) fn new() -> Self {
        Self {
            owners: BTreeMap::new(),
            pending_owners: BTreeMap::new(),
            scanned_owners: BTreeSet::new(),
            churned_owners: BTreeSet::new(),
            next_window: 0,
        }
    }

    /// An owner opened for a process that has no caller yet.
    pub(crate) fn opened(&mut self, pid: u32, owner: ProcessViewId) {
        self.pending_owners.insert(pid, owner);
    }

    pub(crate) fn take_opened(&mut self, pid: u32) -> Option<ProcessViewId> {
        self.pending_owners.remove(&pid)
    }

    pub(crate) fn bind(&mut self, caller: CallerId, owner: ProcessViewId) {
        self.owners.insert(caller, owner);
    }

    pub(crate) fn owner_of(&self, caller: CallerId) -> Option<ProcessViewId> {
        self.owners.get(&caller).copied()
    }

    /// Every caller with a native owner.
    pub(crate) fn bound(&self) -> impl Iterator<Item = (CallerId, ProcessViewId)> + '_ {
        self.owners.iter().map(|(caller, owner)| (*caller, *owner))
    }

    /// The caller lost a mapping: its owner needs a fresh read.
    pub(crate) fn mappings_changed(&mut self, owner: ProcessViewId) {
        self.churned_owners.insert(owner);
    }
}

/// The scoped native activation refusal subject.
pub(crate) const ACTIVATION_REFUSED_SUBJECT: &str = "program not confirmed by the kernel";

/// The retry-by-design scoped activation refusals: the caller stays
/// scan-pinned (counts keep running) and stages again from fresh proof
/// on a later pass. Each is a loss row while it is pending; once the
/// same caller incarnation commits its native owner, or at the end of the
/// capture when each of its libraries has counted calls, the row becomes a
/// typed note — nothing missed. Otherwise the loss row stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActivationDelay {
    /// The one-commit-per-transaction gate deferred this member.
    Deferred,
    /// No settled expected native image for the caller yet.
    Unsettled,
}

impl ActivationDelay {
    pub(crate) const ALL: [Self; 2] = [Self::Deferred, Self::Unsettled];

    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Deferred => {
                "p11scope asks the kernel to confirm one program per pass, so this one was deferred to a later pass; only calls matched to it are counted"
            }
            Self::Unsettled => {
                "the kernel did not confirm which program this is, so only calls matched to it are counted"
            }
        }
    }

    pub(crate) fn note(self) -> crate::discovery::caller_registry::NoteKind {
        match self {
            Self::Deferred => crate::discovery::caller_registry::NoteKind::ActivationDeferred,
            Self::Unsettled => crate::discovery::caller_registry::NoteKind::ActivationUnsettled,
        }
    }

    /// The exact loss row this delay records for one caller.
    pub(super) fn row(self, caller: CallerId, pid: u32) -> RegistryGap {
        RegistryGap {
            caller: Some(caller),
            module: None,
            pid: Some(pid),
            subject: ACTIVATION_REFUSED_SUBJECT.into(),
            reason: self.reason().into(),
            budget: None,
            units: None,
        }
    }
}

/// Standing handle-less disclosure: emitted on every cgroup pass
/// committed without an active image-acquisition handle, with no
/// caller, module, pid, or budget. The installed consumer
/// recognizes exactly this subject and reason under its controlled
/// scope/event proof.
pub(super) const NATIVE_OWNER_UNAVAILABLE_SUBJECT: &str = "native owner activation unavailable";

pub(super) const NATIVE_OWNER_UNAVAILABLE_REASON: &str =
    "no image acquisition handle is installed; scan-pinned fallback retained";

/// Suspend disposition for a live caller absent from the complete
/// transaction: authority cancelled, owner released.
const NATIVE_OWNER_SUSPENDED_ABSENT_REASON: &str = "the caller was absent from the complete cgroup transaction; its native owner was released and scan-pinned fallback retained";

/// Suspend disposition for a retired caller: no authority step, the
/// owner simply releases.
const NATIVE_OWNER_SUSPENDED_RETIRED_REASON: &str =
    "the caller retired; its native owner was released";

/// Suspend disposition for a live caller whose image changed:
/// authority cancelled ahead of the release.
const NATIVE_OWNER_SUSPENDED_EXEC_REASON: &str = "the caller's image changed; native authority was cancelled and its native owner was released; scan-pinned fallback retained";

/// Suspend disposition for a caller admitted by the transaction
/// whose later permit/proof check failed while the transaction
/// stayed complete: its admission standing is withdrawn and the
/// owner releases in the same pass.
const NATIVE_OWNER_SUSPENDED_LOST_REASON: &str = "the caller failed its final permit proof after admission; native authority was cancelled and its native owner was released; scan-pinned fallback retained";

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    #[cfg(test)]
    pub(crate) fn owner_of(&self, caller: CallerId) -> Option<ProcessViewId> {
        self.native_owners.owners.get(&caller).copied()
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
                self.native_owners.owners.insert(caller, owner);
                Ok(caller)
            }
            Err(error) => Err(anyhow::anyhow!(
                "{error:#} (the native owner opened and stays retained)"
            )),
        }
    }

    /// Test-only: every caller still bound to a binder cookie sequence.
    #[cfg(test)]
    pub(crate) fn binder_bound_owners_for_test(&self) -> Vec<CallerId> {
        self.binder.cookie_bound_owners_for_test()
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
        let cause = if !self.native_owners.scanned_owners.contains(&owner) {
            // Admission scan: scope membership was verified at open;
            // re-verify it at the first scan boundary.
            RefreshCause::ScopeRecheck
        } else if self.native_owners.churned_owners.remove(&owner) {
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
            let id = self.native_owners.next_window;
            self.native_owners.next_window = self.native_owners.next_window.saturating_add(1);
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
                self.native_owners.scanned_owners.insert(owner);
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
        let Some(admitted) = self.admit_native_caller(caller, owner) else {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "native commit without a tracked caller".into(),
                reason: "the owner's caller has no record; its mappings were not attributed".into(),
                budget: None,
                units: None,
            });
            return;
        };
        let pid = admitted.pid();
        let modules: Vec<(ModuleKey, ModuleInfo, AttachModuleKey)> = self
            .engine
            .publish
            .modules()
            .iter()
            .filter(|module| module.scanned.view == owner)
            .filter_map(|module| {
                let pins = self.engine.publish.pinned();
                let sha256 = pins.summary(module.object)?.sha256.to_string();
                // Not the number this program's container has for it, and not
                // the one of the programs that called so far: the pass, and with
                // it the attach set, knows them all.
                let object = pins.reported_key(module.object)?;
                let attach_key = AttachModuleKey {
                    object,
                    sha256: sha256.clone(),
                };
                let verdict = verdicts.get(&attach_key);
                let key = ModuleKey::physical(
                    object.device.major,
                    object.device.minor,
                    object.inode,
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
                .note_admitted(admitted, info.clone(), MappingEvidence::DeepScan, now_ns);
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
                self.note_absent_mapping(
                    caller,
                    edge.0,
                    commit.complete,
                    now_ns,
                    commit.scan_started_ns,
                );
                if !commit.complete {
                    self.semantic_tail.physically_uncertain(caller);
                }
                absent = commit.complete && edge.1 == MappingState::Mapped;
            }
        }
        if absent {
            // Mapping churn observed: the next pass scans this owner
            // under a loader hint.
            self.native_owners.churned_owners.insert(owner);
        }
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
            .native_owners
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
    fn suspend_one_scoped_owner(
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
                self.native_owners.owners.remove(&caller);
                self.semantic_tail.owner_lost(caller);
                self.native_owners.scanned_owners.remove(&owner);
                self.native_owners.churned_owners.remove(&owner);
                // A caller that has ended has nothing left to be read.
                if !retired {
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
}
