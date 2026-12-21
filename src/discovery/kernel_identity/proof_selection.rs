//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/kernel_identity.rs
//!
//! Overlay refusals, sticky kernel state and segment selection.

use super::*;

/// The userspace-refusal map for one request whose kernel run is
/// unavailable: every range under an overlay key — or under no examined
/// entry, fail closed — carries
/// [`super::super::sweep_attribution::RangeProof::OverlayRefused`] instead of a
/// userspace read. Empty when the request touches no overlay key.
pub(super) fn overlay_refused_ranges(
    request: &AcceptedRequest<'_>,
    overlay_keys: &BTreeSet<ObjectKey>,
) -> MappedIdentities {
    if overlay_keys.is_empty() {
        return MappedIdentities::new();
    }
    let by_range: BTreeMap<(u64, u64), ObjectKey> = request
        .entries()
        .iter()
        .map(|entry| ((entry.start, entry.end), ObjectKey::of(entry)))
        .collect();
    request
        .ranges()
        .iter()
        .filter(|range| {
            by_range
                .get(*range)
                .is_none_or(|key| overlay_keys.contains(key))
        })
        .map(|range| {
            (
                *range,
                super::super::sweep_attribution::RangeProof::OverlayRefused,
            )
        })
        .collect()
}

/// Sweep hook for a pass whose anchors never installed because every
/// anchor is capture-watched (all providers watched, no unwatched
/// anchor): no sweep kernel run exists, so every request answers
/// `UserspaceExceptOverlay` with `AnchorNotInstalled`, refusing exactly
/// its overlay ranges (no manufactured kernel proofs). The driver reads
/// the remaining ranges from userspace — identical to the userspace path
/// for non-overlay keys — and the private witness may prove the refused
/// overlay keys. Batches with no overlay key answer plain `Userspace`.
pub(crate) struct AnchorRefusedHook<'i> {
    pub(super) index: &'i KnownKeyIndex,
}

impl<'i> AnchorRefusedHook<'i> {
    pub(crate) fn new(index: &'i KnownKeyIndex) -> Self {
        Self { index }
    }
}

impl SegmentProof for AnchorRefusedHook<'_> {
    fn prove<'r>(
        &'r mut self,
        batch: &AcceptedBatch<'_>,
        _budget: &mut CaptureWorkBudget,
        _resources: &IoResources,
    ) -> ProofDecision<'r> {
        let refused: Vec<MappedIdentities> = batch
            .requests()
            .iter()
            .map(|request| overlay_refused_ranges(request, self.index.overlay_keys()))
            .collect();
        if refused.iter().all(MappedIdentities::is_empty) {
            ProofDecision::Userspace(RunFailure::AnchorNotInstalled)
        } else {
            ProofDecision::UserspaceExceptOverlay {
                reason: RunFailure::AnchorNotInstalled,
                refused,
            }
        }
    }
}

/// Session-level failure that persists through subsequent passes: an invalid
/// target stream, or three consecutive attempted overdue runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KernelSticky {
    StreamInvalid,
    Deadlines,
}

impl KernelSticky {
    pub(super) fn reason(self) -> RunFailure {
        match self {
            Self::StreamInvalid => RunFailure::StreamInvalid,
            Self::Deadlines => RunFailure::Deadline,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SegmentSelection {
    Kernel,
    Userspace(KernelFallbackReason),
}

/// The automatic cost gate for one resource-bounded segment: `proof_pids`
/// counts the segment's charged requests, never the whole sweep. `None` is
/// forced kernel, which bypasses this cost threshold only: resource, guard,
/// attempt-cap and run-failure policy still apply where the run is attempted.
/// `overlay_present` forces the kernel run however small the batch: an
/// overlay key never takes the userspace-identity fallback.
pub(crate) fn select_proof_run(
    proof_pids: usize,
    auto_threshold: Option<usize>,
    overlay_present: bool,
) -> SegmentSelection {
    if overlay_present {
        return SegmentSelection::Kernel;
    }
    match auto_threshold {
        Some(threshold) if proof_pids < threshold => {
            SegmentSelection::Userspace(KernelFallbackReason::BelowThreshold)
        }
        _ => SegmentSelection::Kernel,
    }
}

impl From<crate::attach::identity_iter::ReadError> for RunFailure {
    fn from(error: crate::attach::identity_iter::ReadError) -> Self {
        match error {
            crate::attach::identity_iter::ReadError::Deadline => Self::Deadline,
            crate::attach::identity_iter::ReadError::TooLarge => Self::StreamInvalid,
            crate::attach::identity_iter::ReadError::Errno(_) => Self::AttachOrRead,
        }
    }
}

/// Only this module can mint a complete target result. The borrow prevents
/// reconfiguration/release while the shared driver finishes this batch.
pub(crate) struct ValidatedTargetSegment<'r> {
    pub(super) binding: &'r PassBinding,
    pub(super) batch: Arc<()>,
    pub(super) answers: Vec<Option<MappedIdentities>>,
}

pub(crate) enum ProofDecision<'r> {
    Kernel(ValidatedTargetSegment<'r>),
    Userspace(RunFailure),
    /// The kernel run is unavailable for a batch touching overlay keys:
    /// `refused` holds one per-request map whose overlay ranges carry
    /// [`super::super::sweep_attribution::RangeProof::OverlayRefused`] (no
    /// userspace reads for them); the caller proves the remaining ranges
    /// from userspace. The ledger already notes `reason`, like
    /// [`ProofDecision::Userspace`].
    UserspaceExceptOverlay {
        reason: RunFailure,
        refused: Vec<MappedIdentities>,
    },
}

impl ProofDecision<'_> {
    pub(crate) fn answer(
        &self,
        batch: &AcceptedBatch<'_>,
        position: usize,
    ) -> Option<&MappedIdentities> {
        match self {
            Self::Kernel(segment)
                if Arc::ptr_eq(&segment.batch, batch.token()) && segment.binding.generation > 0 =>
            {
                segment.answers.get(position).and_then(Option::as_ref)
            }
            Self::UserspaceExceptOverlay { refused, .. } => refused.get(position),
            _ => None,
        }
    }
}

impl Drop for InstalledAnchorPass<'_, '_> {
    fn drop(&mut self) {
        self.session.fallback.end_pass();
        self.session.binding = None;
        self.session.scope.invalidate();
        // Explicit Drop keeps the exclusive session borrow alive through
        // arena -> examined File destruction, even when the guard is unused.
        drop(self.pass.take());
    }
}
