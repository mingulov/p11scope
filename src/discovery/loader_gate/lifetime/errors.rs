//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/loader_gate/lifetime.rs
//!
//! Loader lifetime errors.

use super::*;

/// Typed model refusal. Messages carry counts, never private token bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LifetimeError {
    ForeignDomain,
    StaleToken,
    CapacityExhausted,
    GenerationExhausted,
    GenerationRollback,
    SiteExhausted,
    DescriptorExhausted,
    AdmissionClosed,
    UnexpectedPhase {
        expected: &'static str,
        actual: SlotPhase,
    },
    ProducersActive {
        short: u64,
        long: u64,
    },
    QAlreadyFixed,
    DrainIncomplete {
        consumer: u64,
        fence_q: u64,
    },
    ForeignBusyBeforeQ,
    RecordsPending {
        queue: QueueKind,
        count: u64,
    },
    ScansPending(u64),
    DescriptorsPending(usize),
    CleanupIncomplete,
    /// The gate and the lifetime disagree about the slot; it is withheld.
    AcknowledgementRefused {
        why: String,
    },
    /// No loaded program retires gate rows, so no slot could be reused.
    NoRetiringProgram,
    CleanupFailed,
    Quarantined,
    PermanentQuarantine,
    BookkeepingOverflow,
    UnbalancedRelease,
    MissingShortGuard,
    StateDeleteFailed,
    LinksStillOpen,
    UnknownDescriptor,
    ExportAlreadyClosed,
    PendingMismatch,
    InvalidCeiling,
    InjectedPrepareFault {
        slot: u8,
        generation: u32,
    },
}

impl std::fmt::Display for LifetimeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForeignDomain => write!(formatter, "foreign domain cannot use this registry"),
            Self::StaleToken => write!(formatter, "token is not the current occupant"),
            Self::CapacityExhausted => write!(formatter, "256 loader contexts are charged"),
            Self::GenerationExhausted => write!(formatter, "no slot has a burnable generation"),
            Self::GenerationRollback => write!(formatter, "generations never roll back"),
            Self::SiteExhausted => write!(formatter, "site ordinals are exhausted"),
            Self::DescriptorExhausted => write!(formatter, "descriptor budget is exhausted"),
            Self::AdmissionClosed => write!(formatter, "retiring context admits no new work"),
            Self::UnexpectedPhase { expected, actual } => {
                write!(formatter, "expected {expected}, found {actual:?}")
            }
            Self::ProducersActive { short, long } => write!(
                formatter,
                "producers are not quiet: {short} short and {long} long references"
            ),
            Self::QAlreadyFixed => write!(formatter, "the fence position is already fixed"),
            Self::DrainIncomplete { consumer, fence_q } => write!(
                formatter,
                "consumer {consumer} has not reached fence {fence_q}"
            ),
            Self::ForeignBusyBeforeQ => {
                write!(formatter, "a foreign BUSY record blocks the prefix")
            }
            Self::RecordsPending { queue, count } => {
                write!(formatter, "{count} {queue:?} records await disposition")
            }
            Self::ScansPending(count) => write!(formatter, "{count} scans await settlement"),
            Self::DescriptorsPending(count) => {
                write!(formatter, "{count} descriptors await settlement")
            }
            Self::CleanupIncomplete => write!(formatter, "link cleanup is not recorded"),
            Self::AcknowledgementRefused { why } => write!(formatter, "{why}"),
            Self::NoRetiringProgram => write!(
                formatter,
                "no loaded program retires a loader gate row \
                 (nothing calls p11_owner_start_remove_loader)"
            ),
            Self::CleanupFailed => write!(formatter, "link cleanup failed; custody is retained"),
            Self::Quarantined => write!(formatter, "the context is quarantined"),
            Self::PermanentQuarantine => {
                write!(formatter, "quarantined contexts never retire")
            }
            Self::BookkeepingOverflow => write!(formatter, "reference count would wrap"),
            Self::UnbalancedRelease => write!(formatter, "release exceeds held references"),
            Self::MissingShortGuard => write!(formatter, "insertion needs a held short guard"),
            Self::StateDeleteFailed => {
                write!(formatter, "state deletion failed; the lease is pinned")
            }
            Self::LinksStillOpen => write!(formatter, "links close before settlement"),
            Self::UnknownDescriptor => write!(formatter, "no such export descriptor"),
            Self::ExportAlreadyClosed => write!(formatter, "export links are already closed"),
            Self::PendingMismatch => write!(formatter, "no matching pending charge"),
            Self::InvalidCeiling => write!(formatter, "descriptor ceiling is not finite"),
            Self::InjectedPrepareFault { slot, generation } => write!(
                formatter,
                "injected prepare fault burned slot {slot} generation {generation}"
            ),
        }
    }
}

impl std::error::Error for LifetimeError {}
