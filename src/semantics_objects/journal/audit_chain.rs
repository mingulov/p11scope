//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

/// What seal audits are checked against: the fault epoch chain, the last
/// failure, the H3 void watermark and the closure generation.
pub(super) struct AuditChain {
    pub(super) last_audit_failure: Option<u64>,
    /// H0 positions below this watermark were voided by an H3-loss
    /// seal: re-presented barriers at or below it wait instead of
    /// voiding twice. Monotone; H0's allocator ascends, so each new
    /// loss lies above it.
    pub(super) h3_voided_below: u64,
    /// Last sealed checked-fault epoch: the cumulative chain. Each
    /// seal's collection must open at this epoch and the seal-time
    /// re-read must still show the audited one; a post-collection move
    /// absorbs and re-baselines without voiding, while an in-bracket
    /// move or a regressed cell still voids.
    pub(super) last_fault: Option<u64>,
    pub(super) closure_generation: u64,
}

impl AuditChain {
    pub(super) fn new() -> Self {
        Self {
            last_audit_failure: None,
            h3_voided_below: 0,
            last_fault: None,
            closure_generation: 0,
        }
    }
}
