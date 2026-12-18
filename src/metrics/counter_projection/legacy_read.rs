//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/counter_projection.rs
//!
//! Legacy-read gaps and failure vocabulary. Lives outside the parent
//! ratchet row; included via `mod`.

use super::{KernelEvidence, LegacyReadGaps};
use crate::metrics::LegacySlotGaps;

/// Live and terminal reads sample in opposite orders, then apply the
/// same unknown mask and missing-INTERNAL rules to the completed read.
pub(super) fn gaps(
    slots: LegacySlotGaps,
    kernel: &KernelEvidence,
    slot_count: u64,
) -> LegacyReadGaps {
    let mut gaps = LegacyReadGaps {
        slots,
        unknown_evidence: kernel.unknown_cells,
    };
    gaps.note_internal_absence(kernel, slot_count);
    gaps
}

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
