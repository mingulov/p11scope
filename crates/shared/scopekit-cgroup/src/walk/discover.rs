//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Candidate discovery passes over the retained root (stub).

use super::control::CollectionControl;
use super::limits::{CandidateQuota, CgroupWalkBudget};
use super::outcome::CandidateBatch;
use std::fs::File;
use std::sync::Arc;

/// Per-run DFS scheduling state: depth-bounded directory descriptors and exactly
/// one active membership stream with fixed unread/parser storage. Cached records
/// remain candidates; a resumed batch can never establish complete absence.
#[derive(Default)]
pub struct CgroupWalkState {
    #[allow(dead_code)]
    stub: (),
}

/// Selects scheduling hints within a slice of the SAME collection allowance.
/// Its result, including a fresh complete traversal, never authorizes admission.
pub fn next_candidates(
    _root: &Arc<File>,
    _state: &mut CgroupWalkState,
    _budget: &mut CgroupWalkBudget,
    _control: &CollectionControl,
    _quota: CandidateQuota,
) -> CandidateBatch {
    todo!("walk port lands with the implementation commit")
}
