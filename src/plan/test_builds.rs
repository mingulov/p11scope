//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Short forms of [`build_from_sources_with_policy`] for tests.

use super::*;

/// An initial detailed, named plan: no pre-arm pieces, no broad pass.
pub(crate) fn build_from_sources(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
) -> AttachPlan {
    build_from_sources_for_policy(scanned, manifests, pinned, AdmissionPolicy::detailed())
}

pub(crate) fn build_from_sources_for_policy(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    admission_policy: AdmissionPolicy,
) -> AttachPlan {
    build_from_sources_for_policy_scoped(
        scanned,
        manifests,
        pinned,
        admission_policy,
        AdmissionScope::Named,
    )
}

pub(crate) fn build_from_sources_scoped(
    scanned: &[ReconciledModule],
    manifests: &[Manifest],
    pinned: &PinnedObjects,
    broad_admit: bool,
    admission_scope: AdmissionScope,
    counter_hint: bool,
) -> AttachPlan {
    build_from_sources_with_policy(
        scanned,
        manifests,
        &[],
        pinned,
        broad_admit,
        AdmissionPolicy::detailed(),
        admission_scope,
        counter_hint,
    )
}
