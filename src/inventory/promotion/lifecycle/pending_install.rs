//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/promotion/lifecycle.rs

use super::*;

/// One lifecycle event for the driver: a validated status update to
/// apply to the mailbox, or a proof-gated install handoff. The driver
/// applies statuses through `set_promotion_status` (stale/foreign
/// updates return `None` there) and records every terminal transition
/// in the normal bounded report path; it installs through the
/// coordinator install entry, which consumes the proof.
#[allow(clippy::large_enum_variant)] // DR37: single-flight driver handoff, moved once per promotion; sizes are native-owned.
pub(crate) enum LifecycleEvent {
    Status(PromotionStatusUpdate),
    Install(PendingInstall),
}

impl std::fmt::Debug for LifecycleEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(outcome) => f
                .debug_tuple("LifecycleEvent::Status")
                .field(outcome)
                .finish(),
            Self::Install(pending) => f
                .debug_tuple("LifecycleEvent::Install")
                .field(pending)
                .finish(),
        }
    }
}

/// A proof-gated install handoff held by the driver while the slot is
/// occupied: the minted proof, the sealed lane and the pre-reserved
/// capacity. Opaque: the driver either installs it (consuming all
/// three through the coordinator entry) or reclaims it into the
/// service for genuine disposal; it can neither split nor forge one.
pub(crate) struct PendingInstall {
    pub(super) proof: SelectedActivationProof,
    pub(super) lane: ProvisionalSelectedLane,
    pub(super) capacity: PromotionInstallCapacity,
}

impl PendingInstall {
    /// Rebuild a handoff from its genuine parts (driver install
    /// refusal path): the parts are unforgeable values, so the only
    /// constructible handoffs are real ones.
    pub(crate) fn from_parts(
        proof: SelectedActivationProof,
        lane: ProvisionalSelectedLane,
        capacity: PromotionInstallCapacity,
    ) -> Self {
        Self {
            proof,
            lane,
            capacity,
        }
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        SelectedActivationProof,
        ProvisionalSelectedLane,
        PromotionInstallCapacity,
    ) {
        (self.proof, self.lane, self.capacity)
    }

    pub(crate) fn pair(&self) -> PromotionPair {
        self.proof.pair()
    }
}

impl std::fmt::Debug for PendingInstall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingInstall")
            .field("proof", &self.proof)
            .finish_non_exhaustive()
    }
}

/// Pre-start gate (D10): the bundle's conversion envelope must name
/// exactly one required provider object, matching what the native
/// conversion accepts. Empty coverage means no manifest permission
/// covers the pair; several means the selected endpoints are
/// ambiguous. Pure: no coordinator state, no native I/O.
pub(crate) fn validate_subset_shape(subset: &AttestedSubset) -> Result<(), PromotionRefusal> {
    match subset.required().len() {
        0 => Err(PromotionRefusal::ManifestUnavailable),
        1 => Ok(()),
        _ => Err(PromotionRefusal::EndpointAmbiguous),
    }
}

/// How a disposing outcome ends once its cleanup settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TerminalDisposition {
    Refused(PromotionRefusal),
    Ended(PromotionEnd),
}

impl TerminalDisposition {
    pub(super) fn into_outcome(self) -> PromotionOutcome {
        match self {
            Self::Refused(reason) => PromotionOutcome::Refused { reason },
            Self::Ended(reason) => PromotionOutcome::Ended { reason },
        }
    }
}

/// An outcome whose native owner still needs joined disposal: either
/// the worker's retained failure or a sealed lane that must never
/// install (cancelled, or CAS/mint/install refused).
#[allow(clippy::large_enum_variant)] // DR37: single retained owner per preparation; sizes are native-owned.
pub(super) enum DisposingOutcome {
    Preparation(SelectedPreparationFailure),
    Lane(ProvisionalSelectedLane),
}

impl std::fmt::Debug for DisposingOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DisposingOutcome(<retained>)")
    }
}

/// A native owner whose cleanup proved nothing: retained for process
/// lifetime, never retried (mirrors `SelectedPreparationFailure`'s
/// `Unproved`: neither an empty collection nor `Drop` proves
/// settlement).
#[allow(clippy::large_enum_variant)] // DR37: one retained record per unproved owner; sizes are native-owned.
pub(super) enum UnprovedOwner {
    Preparation(SelectedPreparationFailure),
    Lane(ProvisionalSelectedLane),
    /// A delivered worker outcome the service never handled (dropped
    /// past the stop budget): retained whole, never retried.
    Outcome(PreparationOutcome),
}

impl std::fmt::Debug for UnprovedOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Retained for process lifetime as the non-retry record;
            // formatted only for diagnostics.
            Self::Preparation(failure) => f
                .debug_tuple("UnprovedOwner::Preparation")
                .field(&failure.semantic_refusal())
                .field(&failure.cleanup_status())
                .finish(),
            Self::Lane(lane) => f.debug_tuple("UnprovedOwner::Lane").field(lane).finish(),
            Self::Outcome(outcome) => f
                .debug_tuple("UnprovedOwner::Outcome")
                .field(outcome)
                .finish(),
        }
    }
}

/// Process-lifetime custody for unresolved native owners: a dropped
/// service (or driver) retains its unproved owners, its queued worker
/// outcome and any disposal in flight instead of destroying them.
/// Retention is by `mem::forget` (the `release_terminal_owner`
/// precedent): nothing here needs `Send`, and the forgotten owners
/// live until process exit. Tests observe retention through specific
/// identities (tagged failures, retained channels), never a shared
/// counter parallel tests could satisfy for each other; production
/// never reads them.
#[cfg(test)]
pub(super) static CUSTODY_RETAINED_IDS: std::sync::Mutex<Vec<u64>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(super) static NEXT_CUSTODY_TEST_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(test)]
pub(super) fn record_retained_id(id: u64) {
    CUSTODY_RETAINED_IDS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(id);
}

pub(super) fn retain_for_process_exit<T>(owner: T) {
    std::mem::forget(owner);
}
