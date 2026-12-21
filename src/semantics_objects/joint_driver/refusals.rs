//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs

use super::*;

/// The gap an ingest-break void names
/// ([`JointCaptureOwner::void_ingest_break`]); the caller records it as
/// the void's own gap, since the void's failure rides the next audit
/// frame's raw slot instead of a seal.
pub(crate) const INGEST_BREAK_VOID_GAP: JournalGap = JournalGap::IngestBreakLoss;

/// Ruling O6-2b: the typed gap reason for one image's pre-key
/// disposal loss, with its exact open-call count (`None` for any other
/// disposal gap, which this disclosure never names).
pub(crate) fn pregrant_loss_gap_reason(gap: JournalGap, calls: u64) -> Option<String> {
    matches!(
        gap,
        JournalGap::PregrantNonAdmission | JournalGap::PregrantRawLoss
    )
    .then(|| format!("joint_{}_history_loss calls={calls}", gap.label()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawDisposeReason {
    Empty,
    NoAdmission,
    Capacity,
    TerminalLoss,
}

/// Original negative custody/effects. There is no collection/audit/bootstrap
/// extraction port: an empty disposition grants no clean object prefix.
pub(crate) struct RawDisposition {
    pub(super) raw: RawProvenance,
    pub(super) frontier: ConsumptionOrdinal,
    pub(super) reason: RawDisposeReason,
    pub(super) failure: Option<SealFailure>,
    /// Ruling O6-2b: per image (image order), the exact count of calls
    /// still open in a pre-key disposal, disposed as named loss.
    pub(super) pregrant_losses: Vec<u64>,
    pub(super) prepaid_bytes: usize,
    // Original effect/scope buffers drop before their retained reservation.
    pub(super) _storage: ResourceLease,
}

#[cfg_attr(not(test), allow(dead_code))] // The staged machine will retain/deliver this negative before activation.
impl RawDisposition {
    pub(crate) fn reason(&self) -> RawDisposeReason {
        self.reason
    }

    /// Per image, the exact count of open calls this pre-key disposal
    /// released as named loss (empty otherwise).
    pub(crate) fn pregrant_losses(&self) -> &[u64] {
        &self.pregrant_losses
    }

    pub(crate) fn failure(&self) -> Option<&SealFailure> {
        self.failure.as_ref()
    }

    pub(in crate::semantics_objects::journal) fn prepaid_bytes(&self) -> usize {
        self.prepaid_bytes
    }

    pub(crate) fn identity(&self) -> RawQuantumIdentity {
        self.raw.identity
    }

    pub(crate) fn frontier(&self) -> ConsumptionOrdinal {
        self.frontier
    }

    pub(crate) fn validate_owner(
        &self,
        adapter: &JournalAdapter,
        producers: &SessionDrainProducers,
    ) -> Result<(), RawQuantumRefusal> {
        self.raw.validate_owner(adapter, producers)?;
        if adapter.consumed_frontier() != self.frontier {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        Ok(())
    }

    pub(in crate::semantics_objects::journal) fn into_parts(
        self,
    ) -> (
        RawProvenance,
        ConsumptionOrdinal,
        RawDisposeReason,
        Option<SealFailure>,
        ResourceLease,
    ) {
        (
            self.raw,
            self.frontier,
            self.reason,
            self.failure,
            self._storage,
        )
    }
}

pub(crate) struct RawJointQuantum {
    pub(super) identity: RawQuantumIdentity,
    pub(super) ordered: Vec<JournalIngestItem>,
    pub(super) ordinary: Vec<DecodedEventRecord>,
    pub(super) audit: JournalCollection,
    pub(super) native: NativeDomainId,
    pub(super) producers: SessionDrainProducers,
    pub(super) descriptors: [ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    pub(super) capacity: usize,
    pub(super) attempted: usize,
    pub(super) malformed_seen: u64,
    pub(super) discarded_seen: u64,
    pub(super) h0_origins: Vec<H0Origin>,
    pub(super) h0_delivered: usize,
    pub(super) completed_delivered: bool,
    pub(super) h0_pending: bool,
    pub(super) h0_reported: bool,
    // Inline provenance is included in storage_bytes' size_of::<Self>().
    pub(super) h0_owner: Option<crate::semantic_capture::CollectedH0Owner>,
    pub(super) finish: Option<CollectedFinishAssociation>,
    pub(super) invocations: Vec<RawInvocation>,
    pub(super) ledger_generation: Option<LedgerGeneration>,
    pub(super) resource_refused: bool,
    pub(super) cuts: Option<RawCuts>,
    pub(super) _charge: ResourceLease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawQuantumRefusal {
    Capacity,
    H0Active,
    ForeignDescriptors,
    ForeignDrain,
    ForeignCapture,
    ForeignLedger,
    DrainUnbound,
    H0Undelivered,
    IdentityExhausted,
    InvalidLimit,
    Resource(SemanticResourceRefusal),
    Ledger(super::super::LedgerRefusal),
    Allocation,
    Admission,
    StaleFrontier,
    DispositionMismatch,
    H3Undisposed,
    ClosureStale,
    Stopped,
    Cut(super::super::BirthCutRefusal),
    Cursor(crate::events::EventsCutRefusal),
    Fault(FaultReadError),
}

impl RawQuantumRefusal {
    /// Stable variant name for diagnosis (the Staging line).
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Capacity => "Capacity",
            Self::H0Active => "H0Active",
            Self::ForeignDescriptors => "ForeignDescriptors",
            Self::ForeignDrain => "ForeignDrain",
            Self::ForeignCapture => "ForeignCapture",
            Self::ForeignLedger => "ForeignLedger",
            Self::DrainUnbound => "DrainUnbound",
            Self::H0Undelivered => "H0Undelivered",
            Self::IdentityExhausted => "IdentityExhausted",
            Self::InvalidLimit => "InvalidLimit",
            Self::Resource(_) => "Resource",
            Self::Ledger(_) => "Ledger",
            Self::Allocation => "Allocation",
            Self::Admission => "Admission",
            Self::StaleFrontier => "StaleFrontier",
            Self::DispositionMismatch => "DispositionMismatch",
            Self::H3Undisposed => "H3Undisposed",
            Self::ClosureStale => "ClosureStale",
            Self::Stopped => "Stopped",
            Self::Cut(_) => "Cut",
            Self::Cursor(_) => "Cursor",
            Self::Fault(_) => "Fault",
        }
    }

    /// Whether this refusal names load pressure rather than a broken
    /// invariant: the overload allowlist the terminal cause reads. Only
    /// resource exhaustion and the transient staging-contention family
    /// (shutdown/preflight races, pending-return timing) type as
    /// overload; every ownership, cursor, sequencing and proof refusal
    /// stays internal (rc=1) even with observed calls. Exhaustive by
    /// construction: a new variant must pick a side here.
    pub(crate) fn is_overload_shaped(&self) -> bool {
        match self {
            // Resource exhaustion under load: pressure, not breakage.
            Self::Capacity | Self::Allocation | Self::Resource(_) => true,
            Self::Ledger(super::super::LedgerRefusal::Full) => true,
            // Transient staging contention: the stopped-adapter
            // shutdown race (the tip-loaded witness), preflight races
            // under concurrent quanta, and unreleasable-pending-return
            // lifecycle timing. The re-arm recovers each with counted
            // gaps. The pure-invariant Admission sites (same-input
            // pointer mismatch) are unconstructible through the stage
            // path, so they cannot reach this classifier from staging.
            Self::Admission => true,
            // Ownership: the batch/quantum/producers disagree about
            // whose data this is. Never pressure.
            Self::ForeignDescriptors
            | Self::ForeignDrain
            | Self::ForeignCapture
            | Self::ForeignLedger
            | Self::Ledger(super::super::LedgerRefusal::ReplayRefused)
            | Self::DrainUnbound => false,
            // State-machine and sequencing invariants: H0 still
            // active or undelivered, exhausted identity, bad limit,
            // stale frontier, disposition/cut/cursor mismatch,
            // undisposed H3, stale closure, stopped sequencing, fault
            // reads. Each means an expectation broke, not that load
            // spiked.
            Self::H0Active
            | Self::H0Undelivered
            | Self::IdentityExhausted
            | Self::InvalidLimit
            | Self::StaleFrontier
            | Self::DispositionMismatch
            | Self::H3Undisposed
            | Self::ClosureStale
            | Self::Stopped
            | Self::Cut(_)
            | Self::Cursor(_)
            | Self::Fault(_) => false,
        }
    }

    /// Whether this refusal means the batch is not this lane's
    /// (the `validate_owner` set): a foreign capture, a foreign
    /// ledger, or a frontier this lane already consumed past.
    /// The D2 wrapper re-raises these untouched (retain); every
    /// other refusal terminalizes there as a counted loss row.
    /// Exhaustive by construction: a new variant fails to compile
    /// until it picks a side here.
    pub(crate) fn is_owner_refusal(&self) -> bool {
        match self {
            // Not this lane's batch: retain untouched.
            Self::ForeignCapture | Self::ForeignLedger | Self::StaleFrontier => true,
            // Ownership-adjacent but lane-local: foreign
            // descriptors/drains, replayed ledgers and unbound
            // drains name a broken binding, not another lane's
            // batch — terminalize.
            Self::ForeignDescriptors
            | Self::ForeignDrain
            | Self::Ledger(super::super::LedgerRefusal::ReplayRefused)
            | Self::DrainUnbound => false,
            // Pressure, capacity and state-machine refusals are
            // all lane-local failures — terminalize.
            Self::Capacity
            | Self::Allocation
            | Self::Resource(_)
            | Self::Ledger(super::super::LedgerRefusal::Full)
            | Self::Admission
            | Self::H0Active
            | Self::H0Undelivered
            | Self::IdentityExhausted
            | Self::InvalidLimit
            | Self::DispositionMismatch
            | Self::H3Undisposed
            | Self::ClosureStale
            | Self::Stopped
            | Self::Cut(_)
            | Self::Cursor(_)
            | Self::Fault(_) => false,
        }
    }
}
