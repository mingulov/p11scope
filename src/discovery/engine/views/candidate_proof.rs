//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

use super::*;

#[derive(Default)]
pub(in crate::discovery::engine) struct CandidateAdmission {
    pub(in crate::discovery::engine) stale_views: BTreeSet<ProcessViewId>,
    pub(in crate::discovery::engine) missing_contexts: Vec<LoaderContextId>,
    pub(in crate::discovery::engine) targets_ok: bool,
    pub(in crate::discovery::engine) newly_rejected_keys: BTreeSet<ObjectKey>,
}

impl CandidateAdmission {
    pub(in crate::discovery::engine) fn refuses_candidate(&self) -> bool {
        !self.targets_ok || !self.stale_views.is_empty() || !self.missing_contexts.is_empty()
    }

    pub(in crate::discovery::engine) fn requires_conservative_apply(
        &self,
        mutation_started: bool,
    ) -> bool {
        mutation_started && self.refuses_candidate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct CandidateTableProof {
    pub(in crate::discovery::engine) address: u64,
    pub(in crate::discovery::engine) requirement: SurfaceRequirement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct CandidateFallbackProof {
    pub(in crate::discovery::engine) module_view: ProcessViewId,
    pub(in crate::discovery::engine) module_key: ObjectKey,
    pub(in crate::discovery::engine) module_path: String,
    pub(in crate::discovery::engine) recorded_key: ObjectKey,
    pub(in crate::discovery::engine) object_path: String,
    pub(in crate::discovery::engine) provenance_path: String,
    pub(in crate::discovery::engine) is_module: bool,
    pub(in crate::discovery::engine) replacement: PinnedObjectId,
    pub(in crate::discovery::engine) tables: Vec<CandidateTableProof>,
}

/// How a marked newcomer generation's descendant gap was counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::discovery::engine) enum NewcomerGapCount {
    /// Its drained exit counted it (or matched an exit that did).
    Exit,
    /// It ended before its scan did, and a preflight counted it.
    Unscanned,
    /// The end-of-run sweep counted it while it was still pending.
    Finish,
}

impl NewcomerGapCount {
    /// Whether the counted generation has ended, so that nothing waits for it.
    pub(in crate::discovery::engine) fn has_ended(self) -> bool {
        matches!(self, Self::Exit | Self::Unscanned)
    }
}
