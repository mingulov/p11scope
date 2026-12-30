//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Range proof results and the member probe seam.

use super::*;
use std::collections::btree_map::Entry;

/// `map_files` identities read for the mapped ranges that needed them,
/// keyed by `(start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Slot(pub u32);

/// Evidence answers a requested range only; keys, permissions and paths
/// continue to come from the pinned maps snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RangeProof {
    MapFiles(StatFileId),
    Kernel(Slot),
    KernelNone,
    NotMapped,
    Unavailable(String),
    /// The kernel run was unavailable for an overlay key, so the ladder
    /// refused the userspace proof without reading it: never an edge.
    /// Distinct from [`RangeProof::Unavailable`] (a read was attempted and
    /// failed), which keeps its own loss even for overlay keys.
    OverlayRefused,
    /// The K1 private witness session proved this overlay range is the
    /// held file in the kernel (no attach-set exclusions): joins like a
    /// sweep kernel proof. Only the sweep witness mints this, under its
    /// per-pass budget; budget exhaustion keeps [`RangeProof::OverlayRefused`].
    Witnessed,
    /// The kernel said that the range is another file than those held.
    AnotherFile,
    /// The kernel witness never answered for this overlay range and will
    /// not be asked again: a final failure (a dead session, nothing to
    /// prove). Distinct from [`RangeProof::OverlayRefused`] (unanswered
    /// for now, asked again next pass).
    WitnessDead,
    /// The same as witnessed for the file of which the held one is a copy.
    WitnessedBelow,
}

impl From<Result<StatFileId, String>> for RangeProof {
    fn from(result: Result<StatFileId, String>) -> Self {
        match result {
            Ok(identity) => Self::MapFiles(identity),
            Err(error) if error == RANGE_NOT_MAPPED => Self::NotMapped,
            Err(error) => Self::Unavailable(error),
        }
    }
}

pub(crate) type MappedIdentities = BTreeMap<(u64, u64), RangeProof>;

/// A confirmation read that held: the generation the pin proved and the
/// maps snapshot read while it held, between two equal exe reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfirmedRead {
    pub start_time: u64,
    pub exe: ExeIdentity,
    pub entries: Vec<MapEntry>,
    /// The `map_files` identity of every confirmed caller range
    /// ([`is_caller_range`]) whose key needs that proof, read while the pin
    /// held.
    pub mapped: MappedIdentities,
}

/// What one confirmation concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Confirmation {
    Confirmed(ConfirmedRead),
    /// The process is provably gone: an ordinary exit, never a loss.
    Exited,
    Lost(AttributionLoss, String),
}

/// The `/proc` side of the confirmation, behind a seam.
pub(crate) trait MemberProbe {
    /// Confirm `pid`, statting the `map_files` entry of every confirmed
    /// caller range ([`proof_ranges`]) whose key is in `prove`.
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation;
    /// The `map_files` identities of `ranges` for a process with no match
    /// to confirm: only examined keys are being proven, so no pin is
    /// needed — a range that does not stat to an examined identity counts
    /// as unexamined.
    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities;
    /// A recorded failure, if this probe replays one: replay probes
    /// drain their carried `Lost` confirmation here so the
    /// no-usable-match early return files it instead of dropping it as
    /// examined-clean. Live probes have nothing recorded and return
    /// `None` without reading. A carried `Confirmed`/`Exited` is left
    /// for the normal confirm path.
    fn take_ready_loss(&mut self) -> Option<(AttributionLoss, String)> {
        None
    }
}

/// One object an unselected process was attributed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MatchedObject {
    pub key: ObjectKey,
    pub object: PinnedObjectId,
    /// The confirmed mapping's pathname as the target renders it (lossy
    /// UTF-8; control-escaped wherever text is rendered).
    pub path: String,
    /// `duplicate_exec_coverage` over the confirmed entries of this key:
    /// parity with the deep scan's double-load evidence.
    pub double_loaded: bool,
}

/// One unselected process attributed by exact maps identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SweptMember {
    pub pid: u32,
    pub start_time: u64,
    pub exe: ExeIdentity,
    pub objects: Vec<MatchedObject>,
    /// Caller keys (keys with a caller range) in the confirmation snapshot
    /// no deep scan examined this pass.
    pub unexamined: usize,
}

/// One pass's sweep attribution over the unselected processes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SweepAttribution {
    pub members: Vec<SweptMember>,
    /// Per unselected pid (matched or not): caller keys no deep scan
    /// examined this pass. Only nonzero counts are kept.
    pub unexamined: BTreeMap<u32, usize>,
    /// The distinct caller keys behind `unexamined`.
    pub unexamined_objects: BTreeSet<ObjectKey>,
    /// Unselected pids whose phase-1 snapshot was unavailable.
    pub unavailable: usize,
    /// Losses by category: each pid counts once per category.
    pub losses: BTreeMap<AttributionLoss, usize>,
    /// The per-pid reason for the process table ([`Self::note_loss`]).
    pub member_losses: BTreeMap<u32, (AttributionLoss, String)>,
    /// Unselected pids that exited before their confirmation.
    pub exited: BTreeSet<u32>,
    /// Confirmation reads attempted.
    pub probed: usize,
}

impl SweepAttribution {
    /// Distinct provider-candidate keys no deep scan examined (the capped
    /// record's `k`).
    pub(crate) fn unexamined_keys(&self) -> usize {
        self.unexamined_objects.len()
    }

    pub(super) fn note_unexamined(&mut self, pid: u32, keys: &BTreeSet<ObjectKey>) {
        if !keys.is_empty() {
            self.unexamined.insert(pid, keys.len());
            self.unexamined_objects.extend(keys.iter().copied());
        }
    }

    /// Count one loss: a pid counts once per category. The process table
    /// names its first loss that fails the pass, else its first loss, so that
    /// a missing proof on an overlay never hides another loss.
    pub(super) fn note_loss(
        &mut self,
        pid: u32,
        loss: AttributionLoss,
        detail: String,
        seen: &mut BTreeSet<AttributionLoss>,
    ) {
        if seen.insert(loss) {
            *self.losses.entry(loss).or_default() += 1;
        }
        match self.member_losses.entry(pid) {
            Entry::Vacant(first) => {
                first.insert((loss, detail));
            }
            Entry::Occupied(mut stored) => {
                if loss.fails_the_pass() && !stored.get().0.fails_the_pass() {
                    stored.insert((loss, detail));
                }
            }
        }
    }
}
