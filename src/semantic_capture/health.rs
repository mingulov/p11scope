//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

#[derive(Clone, Copy)]
pub(super) struct Health {
    pub(super) fault: u64,
    pub(super) sticky: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CollectionStatus {
    Complete,
    Malformed,
    ReadError,
}

impl CollectionStatus {
    pub(super) fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::ReadError, _) | (_, Self::ReadError) => Self::ReadError,
            (Self::Malformed, _) | (_, Self::Malformed) => Self::Malformed,
            _ => Self::Complete,
        }
    }
}

pub(super) struct Collection {
    pub(super) records: Vec<DecodedEventRecord>,
    pub(super) status: CollectionStatus,
    /// The poll stopped at its record quantum with more possibly
    /// waiting: the ring likely still holds uncollected records.
    pub(super) quantum_exhausted: bool,
    /// Which part of the ring the records come from, where that is known.
    pub(super) ring: Option<crate::semantics_objects::journal::joint_driver::RingPassage>,
}

/// Which native read failed inside [`CaptureIo::health`], with its
/// kind: the continuity audit carries its typed refusal, the map
/// cells carry the read's errno. Recorded with the coverage latch
/// so the next live hit names its failing read. Routing never
/// reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HealthReadError {
    /// `audit_image_continuity` refused with this typed refusal.
    Continuity(ImageQueryRefusal),
    /// The `INSTANCE_GEN` fault cell read failed.
    FaultCell(MapCellError),
    /// The `INSTANCE_GEN` sticky cell read failed.
    StickyCell(MapCellError),
}

/// A failed `INSTANCE_GEN` map-cell read: the raw syscall errno
/// when the failure chain carries one. Closed: no error text
/// reaches the cause record, the stop line or the receipt rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MapCellError {
    pub(crate) errno: Option<i32>,
}

impl MapCellError {
    /// The errno a map-cell read failed with: the first raw OS
    /// error in the failure chain. `None` when the chain carries
    /// none (a missing map or a type mismatch, never a syscall).
    pub(crate) fn from_read_error(error: &anyhow::Error) -> Self {
        Self {
            errno: error
                .chain()
                .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                .filter_map(std::io::Error::raw_os_error)
                .next(),
        }
    }
}

/// Why the capture latched permanent coverage failure: the exact
/// trigger, the failing read and its kind. One variant per
/// `fail_coverage` path (the collection site splits by delivery
/// kind). First cause wins: recorded once when `image_failed` sets,
/// never overwritten, never cleared. Behaviour-neutral: naming only,
/// routing never reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CoverageFailureTrigger {
    /// `audit` found a failed DISCOVERY service status.
    DiscoveryTransport { status: CollectionStatus },
    /// `audit` failed its health read.
    HealthRead { error: HealthReadError },
    /// `validate_current` failed its receipt native re-read.
    ReceiptRead { refusal: CurrentReceiptRefusal },
    /// A collected quantum proved an unrecoverable audit: an
    /// unreadable or saturated fault cell, an unprovable reader
    /// counter, or both.
    CollectedQuantum {
        fault_error: Option<FaultReadError>,
        counter_error: bool,
    },
    /// A legacy uncollected drain failed (bad status, an over-limit
    /// batch, or both): without the quantum audit its scope is
    /// unknowable.
    LegacyDrain {
        status: CollectionStatus,
        over_limit: bool,
    },
}

/// The latch's first-cause record: the trigger plus the latch time
/// (monotonic ns, the same basis as gap `at_ns`). `None` unless
/// `fail_coverage` ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CoverageFailureCause {
    pub(crate) trigger: CoverageFailureTrigger,
    pub(crate) at_ns: u64,
}

/// Finite code for one receipt refusal, shared by the receipt row
/// and the coverage-cause rendering so the two never diverge.
pub(crate) fn current_receipt_refusal_code(refusal: CurrentReceiptRefusal) -> &'static str {
    match refusal {
        CurrentReceiptRefusal::Domain => "domain",
        CurrentReceiptRefusal::Custody => "custody",
        CurrentReceiptRefusal::Attachment => "attachment",
        CurrentReceiptRefusal::Epoch => "epoch",
        CurrentReceiptRefusal::Partition => "partition",
        CurrentReceiptRefusal::Deadline => "deadline",
        CurrentReceiptRefusal::Audit => "audit",
        CurrentReceiptRefusal::Stopped => "stopped",
    }
}

pub(super) fn collection_status_label(status: CollectionStatus) -> &'static str {
    match status {
        CollectionStatus::Complete => "complete",
        CollectionStatus::Malformed => "malformed",
        CollectionStatus::ReadError => "read-error",
    }
}

/// Finite label for one image-query refusal, mirroring
/// [`crate::inventory_semantics::SCAN_REFUSAL_LABELS`] without
/// depending on the presentation layer (a lockstep test pins the
/// shared vocabulary).
pub(super) fn image_query_refusal_label(refusal: ImageQueryRefusal) -> &'static str {
    match refusal {
        ImageQueryRefusal::Policy => "policy",
        ImageQueryRefusal::Coverage => "coverage",
        ImageQueryRefusal::Custody => "custody",
        ImageQueryRefusal::Deadline => "deadline",
        ImageQueryRefusal::Capacity => "capacity",
        ImageQueryRefusal::Exhausted => "exhausted",
        ImageQueryRefusal::Stream => "stream",
        ImageQueryRefusal::Unknown => "unknown",
        ImageQueryRefusal::Unstable => "unstable",
        ImageQueryRefusal::Empty => "empty",
        ImageQueryRefusal::Fence => "fence",
        ImageQueryRefusal::Present => "present",
    }
}

pub(super) fn fault_read_error_label(error: Option<FaultReadError>) -> &'static str {
    match error {
        None => "none",
        Some(FaultReadError::Unreadable) => "unreadable",
        Some(FaultReadError::Saturated) => "saturated",
    }
}

/// One map-cell arm of the health-read rendering: fixed label plus
/// errno, never error text.
pub(super) fn write_health_cell(
    f: &mut fmt::Formatter<'_>,
    cell: &'static str,
    errno: Option<i32>,
    at_ns: u64,
) -> fmt::Result {
    write!(f, "health-read read={cell} errno=")?;
    match errno {
        Some(errno) => write!(f, "{errno}")?,
        None => write!(f, "unknown")?,
    }
    write!(f, " at={at_ns}")
}

impl fmt::Display for CoverageFailureCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.trigger {
            CoverageFailureTrigger::DiscoveryTransport { status } => write!(
                f,
                "discovery-transport status={} at={}",
                collection_status_label(*status),
                self.at_ns
            ),
            CoverageFailureTrigger::HealthRead { error } => match error {
                HealthReadError::Continuity(refusal) => write!(
                    f,
                    "health-read read=continuity kind={} at={}",
                    image_query_refusal_label(*refusal),
                    self.at_ns
                ),
                HealthReadError::FaultCell(error) => {
                    write_health_cell(f, "fault-cell", error.errno, self.at_ns)
                }
                HealthReadError::StickyCell(error) => {
                    write_health_cell(f, "sticky-cell", error.errno, self.at_ns)
                }
            },
            CoverageFailureTrigger::ReceiptRead { refusal } => write!(
                f,
                "receipt-read refusal={} at={}",
                current_receipt_refusal_code(*refusal),
                self.at_ns
            ),
            CoverageFailureTrigger::CollectedQuantum {
                fault_error,
                counter_error,
            } => write!(
                f,
                "collected-quantum fault-error={} counter-error={counter_error} at={}",
                fault_read_error_label(*fault_error),
                self.at_ns
            ),
            CoverageFailureTrigger::LegacyDrain { status, over_limit } => write!(
                f,
                "legacy-drain status={} over-limit={over_limit} at={}",
                collection_status_label(*status),
                self.at_ns
            ),
        }
    }
}
