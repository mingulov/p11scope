//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/confirm_shards.rs
//!
//! Accepted requests, batches and witness qualification.

use super::*;

/// Minted only after the shared preparation has committed its charges. The
/// driver keeps the original Io/pin while these request views are borrowed.
pub(crate) struct AcceptedRequest<'a> {
    pub(super) pid: u32,
    pub(super) ranges: &'a [(u64, u64)],
    pub(super) entries: &'a [MapEntry],
    pub(super) pidfd: Option<std::os::fd::BorrowedFd<'a>>,
    pub(super) kind: AcceptedKind,
    /// The validated survivor for a zombie-group confirm, borrowed from
    /// the preparation that minted it. `Some` exactly for zombie-group
    /// member requests, which only ever run as single-request TID runs.
    pub(super) member: Option<&'a RetainedGroupMember>,
}

#[derive(Clone, Copy)]
pub(crate) enum AcceptedKind {
    Confirm,
    Idle,
}

impl AcceptedRequest<'_> {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
    pub(crate) fn ranges(&self) -> &[(u64, u64)] {
        self.ranges
    }
    pub(crate) fn entries(&self) -> &[MapEntry] {
        self.entries
    }
    pub(crate) fn pidfd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.pidfd
    }
    pub(crate) fn kind(&self) -> AcceptedKind {
        self.kind
    }
    pub(crate) fn member(&self) -> Option<&RetainedGroupMember> {
        self.member
    }
}

pub(crate) struct AcceptedBatch<'a> {
    pub(super) requests: Vec<AcceptedRequest<'a>>,
    pub(super) token: Arc<()>,
}

impl AcceptedBatch<'_> {
    pub(crate) fn requests(&self) -> &[AcceptedRequest<'_>] {
        &self.requests
    }
    pub(crate) fn token(&self) -> &Arc<()> {
        &self.token
    }
}

pub(crate) trait SegmentProof {
    fn prove<'r>(
        &'r mut self,
        batch: &AcceptedBatch<'_>,
        budget: &mut CaptureWorkBudget,
        resources: &IoResources,
    ) -> crate::discovery::kernel_identity::ProofDecision<'r>;
}

/// Whether refused candidate `index` (counted across the whole pass,
/// in segment order) falls in this pass's witness window: the
/// per-pass budget covers one budget of consecutive candidates
/// starting at `start`, modulo the previous pass's refused count. The
/// window walks over refused candidates rather than sweep positions,
/// so sparse refused sets still rotate instead of pinning one tail
/// caller every pass.
pub(super) fn witness_window_member(
    index: usize,
    start: u64,
    denominator: usize,
    per_pass: u32,
) -> bool {
    let candidates = denominator.max(1) as u64;
    // Distance forward from `start` to `index` modulo the count (a
    // wrapping subtraction would skew past `u64::MAX`, since 2^64 is
    // not a multiple of the count); members sit within one budget.
    let position = (index as u64) % candidates;
    let start = start % candidates;
    let distance = if position >= start {
        position - start
    } else {
        candidates - (start - position)
    };
    distance < u64::from(per_pass)
}

/// Prove overlay-refused ranges via the private witness session (K1-R2,
/// live capture watched providers): one query per (pid, key) over every
/// refused range of the key; SameFile replaces all that key's refused
/// ranges with [`RangeProof::Witnessed`] (join), anything else keeps
/// refused (named loss, never a userspace join). Ranges under no entry,
/// non-overlay keys, keys without a pinned file, candidates outside
/// this pass's window, and budget exhaustion all keep refused
/// (fail-closed). Every grouped key counts into `refused_counter`
/// (the pass-wide candidate index), whether or not it is queried.
#[allow(clippy::too_many_arguments)]
pub(super) fn witness_overlay_refused(
    pid: u32,
    mapped: &mut MappedIdentities,
    entries: &[MapEntry],
    index: &KnownKeyIndex,
    pins: &PinnedObjects,
    witness: &mut dyn SweepWitness,
    budget: &mut CaptureWorkBudget,
    window_start: u64,
    window_denominator: usize,
    refused_counter: &mut usize,
) {
    use crate::discovery::overlay_witness::{WitnessFailure, WitnessVerdict};
    use scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC;
    use scopekit_identity::file::mapped::MappedFile;

    let by_range: BTreeMap<(u64, u64), ObjectKey> = entries
        .iter()
        .map(|entry| ((entry.start, entry.end), ObjectKey::of(entry)))
        .collect();
    let mut by_key: BTreeMap<ObjectKey, Vec<(u64, u64)>> = BTreeMap::new();
    for (range, proof) in mapped.iter() {
        if *proof != RangeProof::OverlayRefused {
            continue;
        }
        let Some(key) = by_range.get(range) else {
            continue;
        };
        if !index.is_overlay_key(*key) {
            continue;
        }
        by_key.entry(*key).or_default().push(*range);
    }
    // Stable key order: the pass-wide window (not a local rotation)
    // decides which candidates prove this pass.
    let keys: Vec<(ObjectKey, Vec<(u64, u64)>)> = by_key.into_iter().collect();
    for (key, ranges) in keys {
        let member = witness_window_member(
            *refused_counter,
            window_start,
            window_denominator,
            witness.queries_per_pass(),
        );
        *refused_counter += 1;
        if !member {
            continue;
        }
        let Some((object, expected)) = index.match_pin(key) else {
            continue;
        };
        let Some(file) = pins.file_for(object) else {
            continue;
        };
        // No new read: identity from the index, magic synthesized overlay
        // (key_is_identity is false for overlay either way).
        let held = MappedFile {
            identity: expected,
            fs_magic: Some(OVERLAYFS_SUPER_MAGIC),
        };
        if ranges.is_empty() {
            continue;
        }
        match witness.prove(pid, &file, &held, key, &ranges, budget) {
            WitnessVerdict::SameFile => {
                for range in ranges {
                    mapped.insert(range, RangeProof::Witnessed);
                }
            }
            WitnessVerdict::Failed(WitnessFailure::Dead) => {
                for range in ranges {
                    mapped.insert(range, RangeProof::WitnessDead);
                }
            }
            _ => {}
        }
    }
}

/// Whether a hook decision with overlay refusals takes a witness query:
/// a partial kernel answer (any refused range; the helper no-ops when
/// there is none) or an unavailable run with no sweep route
/// ([`RunFailure::AnchorNotInstalled`]). Attempt-cap, deadline, stream
/// and other run failures keep the named loss with no query.
pub(super) fn witness_qualifies(
    decision: &crate::discovery::kernel_identity::ProofDecision<'_>,
) -> bool {
    use crate::discovery::kernel_identity::{ProofDecision, RunFailure};
    match decision {
        ProofDecision::Kernel(_) => true,
        ProofDecision::UserspaceExceptOverlay { reason, .. } => {
            *reason == RunFailure::AnchorNotInstalled
        }
        ProofDecision::Userspace(_) => false,
    }
}
