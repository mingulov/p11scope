//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/joint_driver.rs
//! Read-only origin relations and the existing scripted fixture constructors.

use super::{CollectedCallOrigin, RawQuantumIdentity};

impl CollectedCallOrigin {
    pub(crate) fn quantum(&self) -> RawQuantumIdentity {
        self.quantum
    }

    pub(crate) fn in_quantum(&self, quantum: RawQuantumIdentity) -> bool {
        self.quantum == quantum
    }
    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    /// Whether this origin was collected in a newer quantum than
    /// `ingested`. Quantum identities are minted from one monotone
    /// counter in collection order, so a higher identity is a newer
    /// allocation supplied against a stale ingest; an equal one is the
    /// current quantum.
    pub(crate) fn newer_than(&self, ingested: RawQuantumIdentity) -> bool {
        self.quantum.0 > ingested.0
    }
}

#[cfg(test)]
impl RawQuantumIdentity {
    /// A scripted quantum identity for router fixtures.
    pub(crate) fn scripted(raw: u64) -> Self {
        Self(raw)
    }
}

#[cfg(test)]
impl CollectedCallOrigin {
    /// A scripted END origin at one H0 position, for journal algorithm
    /// fixtures that do not run the production collection driver.
    pub(crate) fn scripted(position: u64) -> Self {
        Self {
            quantum: RawQuantumIdentity(0),
            wire_index: 0,
            position,
        }
    }

    /// Test-only: the collecting quantum's identity. The
    /// quarantine-end birth twin re-quantums a stolen offer onto its
    /// own batch.
    pub(crate) fn quantum_for_test(&self) -> RawQuantumIdentity {
        self.quantum
    }
}

impl std::fmt::Debug for CollectedCallOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CollectedCallOrigin(<private>)")
    }
}
