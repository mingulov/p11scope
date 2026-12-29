//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

//! Inventory-only ownership and reconciliation preparation. This component does
//! not attach probes, publish capture output, or schedule work; the I3/I4b
//! coordinator (`inventory_coordinator`) owns the scan window, drives
//! scan→reconcile→publish through `commit_inventory_reconciliation`, and
//! revalidates every prepared candidate at its publication boundary.

use super::*;

#[path = "inventory/owner_refresh.rs"]
mod owner_refresh;
#[path = "inventory/reconciliation.rs"]
mod reconciliation;
use crate::capacity::InventoryBudget;
use crate::discovery::native_binding::BoundImage;
use crate::discovery::scan::{DiscoveryPolicy, InventoryDiscoveryLimits};
use crate::process::PidPin;
use std::sync::Arc;

#[path = "inventory/image_guard.rs"]
pub(crate) mod image_guard;
// Packet 2 preparation consumes this; packet-1 production only stores the types.
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use image_guard::FreshImageGuard;

/// Counted retained resources, separate from the renewable scan work budget.
/// Each owner can retain at most one ProcessView/pidfd. Claim references count
/// pin, table, and target references; these are not allocator/RSS byte estimates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InventoryOwnerLimits {
    owners: usize,
    scan_leases: usize,
    claim_references: usize,
}

impl InventoryOwnerLimits {
    pub(crate) fn new(owners: usize, scan_leases: usize, claim_references: usize) -> Result<Self> {
        if owners == 0 || scan_leases == 0 || claim_references == 0 {
            bail!("inventory owner, scan-lease, and claim-reference limits must be non-zero");
        }
        if owners > u32::MAX as usize || scan_leases > owners {
            bail!("inventory owner limits exceed the owner ID space or scan-lease ownership");
        }
        Ok(Self {
            owners,
            scan_leases,
            claim_references,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct InventoryDiscoveryConfig {
    work: InventoryDiscoveryLimits,
    owners: InventoryOwnerLimits,
    admission: InventoryBudget,
}

impl InventoryDiscoveryConfig {
    pub(crate) fn new(
        work: InventoryDiscoveryLimits,
        owners: InventoryOwnerLimits,
        admission: InventoryBudget,
    ) -> Self {
        Self {
            work,
            owners,
            admission,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageCheck {
    Exact,
    Changed,
    Unavailable,
}

/// The adapter must query the same capture's native identity domain and verify
/// both lifetime ticket and exec ID for this exact retained process. A pidfd,
/// start time, maps equality, or missing query row cannot implement `Exact`.
/// Only a fresh current-image observation of the retained pin answers
/// `Exact`; missing, stale, failed, or foreign-provenance results are
/// `Unavailable`, and only a well-formed observation of the correct
/// original in the correct domain may report `Changed`. Cached binder
/// state is never currency evidence.
pub(crate) trait ImageGuard {
    fn check(&mut self, view: &ProcessView, expected: BoundImage) -> ImageCheck;
}

pub(crate) struct UnavailableImageGuard;

impl ImageGuard for UnavailableImageGuard {
    fn check(&mut self, _: &ProcessView, _: BoundImage) -> ImageCheck {
        ImageCheck::Unavailable
    }
}

/// An exact old/new image transition of one owner's task. No PID or
/// ordinary refresh API can construct this proof: it is built only from an
/// [`ExecTransition`], which only the native binder constructs (a later
/// exec sequence under one task cookie, or a changed leader task, under the
/// incarnation's held pidfd). The scan lane retires suspected execs through
/// exe-identity comparison instead.
///
/// [`ExecTransition`]: crate::discovery::native_binding::ExecTransition
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecProof {
    owner: ProcessViewId,
    transition: crate::discovery::native_binding::ExecTransition,
}

impl ExecProof {
    pub(crate) fn from_transition(
        owner: ProcessViewId,
        transition: crate::discovery::native_binding::ExecTransition,
    ) -> Self {
        Self { owner, transition }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefreshCause {
    LoaderHint,
    Periodic,
    /// No event transport exists on the coordinator's synchronous path;
    /// the privileged live lane constructs this on session recovery.
    #[allow(dead_code)] // Privileged live lane only; matching is live.
    TransportRecovery(u64),
    ScopeRecheck,
    /// A natively proven exact image transition (see `ExecProof`).
    ValidatedExec(ExecProof),
}

/// Dirty-cause bit for a natively proven exec invalidation (H6 slice 2).
/// LoaderHint/Periodic/TransportRecovery/ScopeRecheck hold bits 1/2/4/8; an
/// ended owner never services again, so this bit stays set as the marker.
const EXEC_INVALIDATED_DIRTY: u8 = 16;

#[derive(Debug)]
struct Owner {
    image: BoundImage,
    /// Provisional record for the scoped commit path: staged before
    /// the final membership sample, inert until the permit-backed
    /// activation commit flips it. Staged records grant no receipt
    /// authority and publish nothing; anything still staged at a
    /// failure releases instead of activating.
    staged: bool,
    /// An active owner whose scoped refresh candidate is being
    /// prepared for the permit-backed commit: the scope check defers
    /// to that proof exactly like a staged provisional, generic
    /// commit entries refuse the record while the flag stands, and
    /// every abandon path clears it. Never set together with
    /// `staged`.
    scoped_refresh: bool,
    revision: u64,
    requested_epoch: u64,
    serviced_epoch: u64,
    last_complete_revision: Option<u64>,
    dirty: u8,
    recovery_epoch: u64,
    image_state: ImageCheck,
}

pub(super) struct InventoryState {
    config: InventoryDiscoveryConfig,
    domain: Arc<()>,
    reservations: BTreeSet<ProcessViewId>,
    owners: BTreeMap<ProcessViewId, Owner>,
    leases: BTreeMap<ProcessViewId, u64>,
    next_lease: u64,
}

impl InventoryState {
    fn new(config: InventoryDiscoveryConfig) -> Self {
        Self {
            config,
            domain: Arc::new(()),
            reservations: BTreeSet::new(),
            owners: BTreeMap::new(),
            leases: BTreeMap::new(),
            next_lease: 0,
        }
    }

    pub(super) fn reserve_owner(
        &mut self,
        mint: impl FnOnce() -> Result<ProcessViewId>,
    ) -> Result<ProcessViewId> {
        let used = self
            .owners
            .len()
            .checked_add(self.reservations.len())
            .ok_or_else(|| anyhow!("inventory owner occupancy overflow"))?;
        if used >= self.config.owners.owners {
            bail!(
                "inventory retained-owner capacity {} is exhausted",
                self.config.owners.owners
            );
        }
        let id = mint()?;
        self.reservations.insert(id);
        Ok(id)
    }

    pub(super) fn release_reservation(&mut self, id: ProcessViewId) {
        // Retained owners and claims never retire through scratch cancellation.
        if !self.leases.contains_key(&id) {
            self.reservations.remove(&id);
        }
    }

    pub(super) fn require_reserved_or_retained(&self, id: ProcessViewId) -> Result<()> {
        if self.reservations.contains(&id) || self.owners.contains_key(&id) {
            Ok(())
        } else {
            bail!("inventory owner ID was not reserved in this engine")
        }
    }
}

#[must_use = "release the scan lease explicitly on completion or cancellation"]
pub(crate) struct ScanLease {
    domain: Arc<()>,
    owner: ProcessViewId,
    serial: u64,
}

struct ReceiptIdentity {
    domain: Arc<()>,
    owner: ProcessViewId,
    image: BoundImage,
    revision: u64,
    requested_epoch: u64,
}

pub(crate) struct VerifiedAdditions {
    identity: ReceiptIdentity,
    modules: Vec<ScannedModule>,
    pins: PinnedObjects,
    scan_started_ns: u64,
}

pub(crate) struct VerifiedAbsence(VerifiedAdditions);

pub(crate) enum ScanReceipt {
    Complete(VerifiedAbsence),
    AdditionsOnly(VerifiedAdditions),
    Deferred {
        owner: ProcessViewId,
        reason: &'static str,
    },
    Unavailable {
        owner: ProcessViewId,
        reason: String,
    },
}

/// Preparation owns its pins and desired plan, not kernel links or use evidence.
/// Fields are private so legacy `apply_candidate(Session)` cannot be selected by
/// a consumer without an explicit new integration seam.
pub(crate) struct PreparedReconciliation {
    identity: ReceiptIdentity,
    complete: bool,
    scan_started_ns: u64,
    candidate: LiveCandidate,
}

#[cfg(test)]
impl PreparedReconciliation {
    pub(super) fn candidate(&self) -> &LiveCandidate {
        &self.candidate
    }
}

/// A prepared reconciliation whose provider pins were validated before
/// the final membership sample, sealed for the pure permit-backed
/// apply. Constructible only through
/// [`Engine::preflight_scoped_reconciliation`], which completes the
/// pin validation I/O the generic commit re-runs at its boundary.
/// The scoped apply trusts this evidence and performs no provider
/// I/O; the generic path keeps its own revalidation contract.
pub(crate) struct PreflightedReconciliation {
    prepared: PreparedReconciliation,
}

impl Engine {
    pub(crate) fn inventory(
        config: InventoryDiscoveryConfig,
        scope: Scope,
        hooks: HookRegistry,
        module_hints: Vec<PathBuf>,
        excludes: Vec<PathBuf>,
    ) -> Result<Self> {
        let mut engine = Self::empty();
        engine.publish.start_from(
            plan::AttachPlan::from_slots_with_policy(
                Vec::new(),
                plan::AdmissionPolicy::Inventory(config.admission),
            )
            .map_err(anyhow::Error::msg)?,
        );
        engine.budget = CaptureWorkBudget::for_inventory(config.work);
        engine.budget.set_excludes(excludes);
        engine.inventory = Some(InventoryState::new(config));
        engine.watch_child_programs(&scope);
        engine
            .inputs
            .set_inventory_selection(scope, hooks, module_hints);
        engine.open_unseen_book();
        engine.inventory_state()?;
        Ok(engine)
    }

    pub(super) fn inventory_state(&self) -> Result<&InventoryState> {
        let state = self
            .inventory
            .as_ref()
            .ok_or_else(|| anyhow!("engine is not Inventory"))?;
        if self.publish.plan().admission_policy()
            != plan::AdmissionPolicy::Inventory(state.config.admission)
            || self.budget.policy() != DiscoveryPolicy::Inventory(state.config.work)
        {
            bail!("inventory discovery/admission policy mismatch");
        }
        Ok(state)
    }

    fn inventory_scope_contains(&self, pid: u32) -> bool {
        match self.inputs.scope() {
            Scope::Pid(expected) => pid == *expected,
            Scope::System => true,
            // Native owner reads/refresh do not yet fit inside the cgroup
            // transaction bracket. Only the scoped scan-pinned path may
            // admit; never walk membership again here or inherit a PID.
            Scope::Cgroup { .. } => false,
        }
    }

    pub(crate) fn acquire_inventory_scan(&mut self, owner: ProcessViewId) -> Result<ScanLease> {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("lease")
            .map_err(anyhow::Error::msg)?;
        let state = self.inventory_state()?;
        state.require_reserved_or_retained(owner)?;
        if state
            .owners
            .get(&owner)
            .is_some_and(|record| record.image_state == ImageCheck::Changed)
        {
            bail!(
                "inventory owner image ended; the owner retains its history but scans nothing new"
            );
        }
        if state.leases.contains_key(&owner)
            || state.leases.len() >= state.config.owners.scan_leases
        {
            bail!("inventory active scan-lease capacity is exhausted or owner already has a lease");
        }
        let state = self.inventory.as_mut().expect("checked Inventory state");
        let serial = state
            .next_lease
            .checked_add(1)
            .ok_or_else(|| anyhow!("inventory lease serial exhausted"))?;
        state.next_lease = serial;
        state.leases.insert(owner, serial);
        Ok(ScanLease {
            domain: state.domain.clone(),
            owner,
            serial,
        })
    }

    pub(crate) fn release_inventory_scan(&mut self, lease: &ScanLease) -> Result<()> {
        self.require_inventory_lease(lease)?;
        self.inventory
            .as_mut()
            .expect("checked Inventory state")
            .leases
            .remove(&lease.owner);
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("release_lease")
            .map_err(anyhow::Error::msg)?;
        Ok(())
    }

    fn require_inventory_lease(&self, lease: &ScanLease) -> Result<()> {
        let state = self.inventory_state()?;
        if !Arc::ptr_eq(&state.domain, &lease.domain)
            || state.leases.get(&lease.owner) != Some(&lease.serial)
        {
            bail!("inventory scan lease is stale or belongs to another engine");
        }
        Ok(())
    }

    pub(crate) fn request_inventory_refresh(
        &mut self,
        owner: ProcessViewId,
        cause: RefreshCause,
    ) -> Result<()> {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("request_refresh")
            .map_err(anyhow::Error::msg)?;
        self.note_graph_inputs_mutated();
        self.inventory_state()?;
        // A natively proven image transition invalidates the proved old
        // owner through the adapter below. Generic hints never set legacy
        // retirement intents.
        if let RefreshCause::ValidatedExec(proof) = cause {
            return self.invalidate_owner_for_exec(owner, proof);
        }
        let owner = self
            .inventory
            .as_mut()
            .expect("checked Inventory state")
            .owners
            .get_mut(&owner)
            .ok_or_else(|| anyhow!("inventory refresh owner is not retained"))?;
        let epoch = owner
            .requested_epoch
            .checked_add(1)
            .ok_or_else(|| anyhow!("inventory refresh epoch exhausted"))?;
        let bit = match cause {
            RefreshCause::LoaderHint => 1,
            RefreshCause::Periodic => 2,
            RefreshCause::TransportRecovery(epoch) => {
                owner.recovery_epoch = owner.recovery_epoch.max(epoch);
                4
            }
            RefreshCause::ScopeRecheck => 8,
            RefreshCause::ValidatedExec(_) => unreachable!("refused above"),
        };
        owner.requested_epoch = epoch;
        owner.dirty |= bit;
        Ok(())
    }

    /// The native lifecycle adapter for a proved old incarnation: its scan
    /// lease, checked revision and current image end here, before
    /// publication, while every committed claim stays retained. This assigns
    /// no Detailed cookie and grants no new exact result — the successor's
    /// exact authority comes only from its own validated admission. Proving
    /// an already ended owner is idempotent; a proof naming another owner
    /// is refused and changes nothing.
    fn invalidate_owner_for_exec(&mut self, owner: ProcessViewId, proof: ExecProof) -> Result<()> {
        if proof.owner != owner {
            bail!("validated exec proof names another inventory owner; nothing was invalidated");
        }
        let state = self.inventory.as_mut().expect("checked Inventory state");
        let record = state
            .owners
            .get_mut(&owner)
            .ok_or_else(|| anyhow!("inventory refresh owner is not retained"))?;
        if record.image_state == ImageCheck::Changed {
            return Ok(());
        }
        state.leases.remove(&owner);
        record.revision = record.revision.checked_add(1).ok_or_else(|| {
            anyhow!("inventory owner revision exhausted; existing claims retained")
        })?;
        record.image_state = ImageCheck::Changed;
        record.requested_epoch = record.requested_epoch.checked_add(1).ok_or_else(|| {
            anyhow!("inventory refresh epoch exhausted; existing claims retained")
        })?;
        record.dirty |= EXEC_INVALIDATED_DIRTY;
        Ok(())
    }

    fn check_inventory_image(
        &mut self,
        identity: &ReceiptIdentity,
        guard: &mut dyn ImageGuard,
    ) -> Result<()> {
        let state = self.inventory_state()?;
        let owner = state
            .owners
            .get(&identity.owner)
            .ok_or_else(|| anyhow!("inventory receipt owner is no longer retained"))?;
        if !Arc::ptr_eq(&state.domain, &identity.domain)
            || owner.revision != identity.revision
            || owner.image != identity.image
        {
            bail!("inventory receipt belongs to another owner, image, or claim revision");
        }
        if owner.image_state == ImageCheck::Changed {
            bail!("inventory owner image was already invalidated; existing claims retained");
        }
        // A staged provisional defers its scope proof to the
        // permit-backed activation commit; it publishes nothing
        // before. An active scoped-refresh candidate defers the same
        // way to its permit-backed refresh commit.
        // `inventory_scope_contains` itself is not weakened.
        let staged_provisional = owner.staged || owner.scoped_refresh;
        let view = self
            .view_table
            .view(identity.owner)
            .ok_or_else(|| anyhow!("inventory owner has no retained lifetime pin"))?;
        let scope_ok = staged_provisional || self.inventory_scope_contains(view.pid());
        let checked = if view.still_the_same() && scope_ok {
            guard.check(view, identity.image)
        } else {
            ImageCheck::Unavailable
        };
        self.inventory
            .as_mut()
            .expect("checked Inventory state")
            .owners
            .get_mut(&identity.owner)
            .expect("checked owner")
            .image_state = checked;
        if checked != ImageCheck::Exact {
            bail!("inventory exact-image authority is {checked:?}; existing claims retained");
        }
        Ok(())
    }

    fn inventory_receipt_identity(&self, owner: ProcessViewId) -> Result<ReceiptIdentity> {
        let state = self.inventory_state()?;
        let record = state
            .owners
            .get(&owner)
            .ok_or_else(|| anyhow!("inventory scan owner is not retained"))?;
        Ok(ReceiptIdentity {
            domain: state.domain.clone(),
            owner,
            image: record.image,
            revision: record.revision,
            requested_epoch: record.requested_epoch,
        })
    }

    /// Last claim revision for which `owner` committed a complete receipt,
    /// if any. Absence authority (module unload, edge end by rescan)
    /// requires a complete commit; partial receipts only add.
    pub(crate) fn inventory_last_complete(&self, owner: ProcessViewId) -> Result<Option<u64>> {
        Ok(self
            .inventory_state()?
            .owners
            .get(&owner)
            .ok_or_else(|| anyhow!("inventory owner is no longer retained"))?
            .last_complete_revision)
    }

    /// Exhaust one owner's checked claim revision (H6 slice 2 tests): the
    /// next validated-exec invalidation must refuse permanently at this
    /// boundary with history intact. Unreachable in production except by
    /// counter exhaustion.
    #[cfg(test)]
    pub(crate) fn test_exhaust_owner_revision(&mut self, owner: ProcessViewId) -> Result<()> {
        self.inventory_state()?;
        self.inventory
            .as_mut()
            .expect("checked Inventory state")
            .owners
            .get_mut(&owner)
            .ok_or_else(|| anyhow!("inventory owner is no longer retained"))?
            .revision = u64::MAX;
        Ok(())
    }

    /// Staged-owner counts for the activation twins: (owners
    /// including staged provisionals, reservations, active scan
    /// leases). A refused commit leaves all three at their
    /// pre-commit values.
    #[cfg(test)]
    pub(crate) fn inventory_staged_counts_for_test(&self) -> Result<(usize, usize, usize)> {
        let state = self.inventory_state()?;
        Ok((
            state.owners.len(),
            state.reservations.len(),
            state.leases.len(),
        ))
    }

    /// Owner bookkeeping snapshot for tests: refresh epochs, dirty
    /// causes, image state, and the last complete revision. Production
    /// learns the same facts through commit receipts.
    #[cfg(test)]
    pub(crate) fn inventory_owner_epochs(
        &self,
        owner: ProcessViewId,
    ) -> Result<InventoryOwnerEpochs> {
        let owner = self
            .inventory_state()?
            .owners
            .get(&owner)
            .ok_or_else(|| anyhow!("inventory owner is no longer retained"))?;
        Ok(InventoryOwnerEpochs {
            requested: owner.requested_epoch,
            serviced: owner.serviced_epoch,
            dirty: owner.dirty,
            image_state: owner.image_state,
            complete: owner.last_complete_revision,
        })
    }
}

/// Owner bookkeeping snapshot (see `inventory_owner_epochs`).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InventoryOwnerEpochs {
    pub requested: u64,
    pub serviced: u64,
    pub dirty: u8,
    pub image_state: ImageCheck,
    pub complete: Option<u64>,
}

/// What one inventory commit concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InventoryCommit {
    pub owner: ProcessViewId,
    pub complete: bool,
    /// The clock read before the committed scan looked at the process: it
    /// says nothing about what the process mapped later.
    pub scan_started_ns: u64,
    pub serviced_epoch: u64,
    /// A refresh was requested after the committed receipt was prepared:
    /// the owner stays dirty and the coordinator must scan again.
    pub refresh_pending: bool,
    pub changed: bool,
}

#[cfg(test)]
#[path = "inventory_owner_tests.rs"]
mod tests;
