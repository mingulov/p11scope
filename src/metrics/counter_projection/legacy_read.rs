//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_projection.rs
//!
//! Legacy-read failure vocabulary. Lives outside the parent
//! ratchet row; included via `mod`.

use super::KernelEvidence;

/// Kernel evidence for a read that never landed: every cell unknown.
pub(super) fn all_unknown_kernel_evidence() -> KernelEvidence {
    KernelEvidence {
        unknown_cells: super::super::LEGACY_UNKNOWN_ALL,
        ..Default::default()
    }
}

/// Which legacy aggregate read failed, for the zero-snapshot terminal
/// report's finite name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LegacyReadStep {
    Slots,
    Kernel,
}
