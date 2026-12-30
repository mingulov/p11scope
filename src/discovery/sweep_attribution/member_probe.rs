//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Fallback refusals and the OS member probe.

use super::*;

/// The original-file witness's confirm IO: every `map_files` proof is
/// refused, so a confirm that loses its kernel run yields unavailable
/// proofs instead of a userspace `(dev, ino)` edge. Everything else
/// (pins, maps, exe, generation checks, member custody) delegates
/// untouched — including [`ConfirmIo::borrowed_pidfd`], without which
/// the kernel run itself would fall back.
pub(crate) struct WitnessNoFallback<Io> {
    pub(super) inner: Io,
}

impl<Io> WitnessNoFallback<Io> {
    pub(crate) fn new(inner: Io) -> Self {
        Self { inner }
    }
}

/// The refusal every userspace proof attempt gets. Fixed: the witness
/// maps it to the gap, never to an edge.
pub(crate) const WITNESS_NO_USERSPACE_PROOF: &str =
    "the original-file witness refuses userspace proof";

impl<Io: ConfirmIo> ConfirmIo for WitnessNoFallback<Io> {
    type Pin = Io::Pin;

    fn borrowed_pidfd<'a>(&self, pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        self.inner.borrowed_pidfd(pin)
    }

    fn mapped_file(&mut self, _pid: u32, _start: u64, _end: u64) -> Result<StatFileId, String> {
        Err(WITNESS_NO_USERSPACE_PROOF.to_string())
    }

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        self.inner.open(pid)
    }

    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        self.inner.start_time(pin)
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        self.inner.still_the_same(pin)
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        self.inner.exe(pid)
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        self.inner.maps(pid, budget)
    }

    fn gone(&self, pid: u32) -> bool {
        self.inner.gone(pid)
    }

    fn mint_member(
        &mut self,
        pid: u32,
        pin: &Self::Pin,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), Confirmation> {
        self.inner.mint_member(pid, pin, budget)
    }

    fn take_member(&mut self) -> Option<RetainedGroupMember> {
        self.inner.take_member()
    }

    fn return_member(&mut self, pid: u32, member: Option<RetainedGroupMember>) {
        self.inner.return_member(pid, member);
    }
}

impl crate::discovery::confirm_shards::ShardableIo for OsConfirmIo<'_> {
    type Maps = std::fs::File;

    fn open_maps(&mut self, pid: u32) -> std::io::Result<Self::Maps> {
        // The survivor's maps, not the dead leader's empty ones. `maps`
        // delegates to this opener, so both route together.
        if let Some(member) = self.member_for(pid) {
            return member.open_maps().map_err(std::io::Error::other);
        }
        std::fs::File::open(format!("/proc/{pid}/maps"))
    }

    fn maps_now(&self) -> Option<u64> {
        crate::attach::monotonic_ns()
    }
}

/// The production probe: proof stats on the collection's pool, if any.
#[derive(Default)]
pub(crate) struct OsMemberProbe<'p> {
    pub pool: Option<&'p ProofStatPool>,
}

impl MemberProbe for OsMemberProbe<'_> {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        let mut io = OsConfirmIo::with_pool(self.pool);
        confirm_with(&mut io, pid, prove, budget)
    }

    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        let mut io = OsConfirmIo::with_pool(self.pool);
        stat_unpinned(&mut io, pid, ranges, budget)
    }
}

/// The files on an overlay that are held open, by the key that maps show: the
/// one that the key names, then the one of which it is a copy.
pub(crate) type OverlayFilesOf<'a> =
    dyn Fn(ObjectKey) -> [Option<(std::sync::Arc<std::fs::File>, MappedFile)>; 2] + 'a;

/// Another probe with the kernel's proof for files on an overlay, as the scan
/// pass has it: every range that such a file may be in is asked about.
pub(crate) struct WitnessedProbe<'a> {
    pub inner: &'a mut dyn MemberProbe,
    pub witness: &'a mut dyn crate::discovery::overlay_witness::SweepWitness,
    pub files_of: &'a OverlayFilesOf<'a>,
}

impl MemberProbe for WitnessedProbe<'_> {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        use crate::discovery::overlay_witness::{WitnessFailure, WitnessVerdict};
        let mut read = match self.inner.confirm(pid, prove, budget) {
            Confirmation::Confirmed(read) => read,
            other => return other,
        };
        let mut asked = false;
        for key in prove {
            let files = (self.files_of)(*key);
            if files.iter().all(Option::is_none) {
                continue;
            }
            let ranges = proof_ranges(&read.entries, &BTreeSet::from([*key]));
            if ranges.is_empty()
                || ranges
                    .iter()
                    .any(|range| read.mapped.get(range) == Some(&RangeProof::NotMapped))
            {
                continue;
            }
            asked = true;
            let mut proof = RangeProof::OverlayRefused;
            let proofs = [RangeProof::Witnessed, RangeProof::WitnessedBelow];
            for (file, proven) in files.iter().zip(proofs) {
                let Some((file, held)) = file else { continue };
                match (self.witness).prove(pid, file, held, *key, &ranges, budget) {
                    WitnessVerdict::SameFile => {
                        proof = proven;
                        break;
                    }
                    WitnessVerdict::OtherFile => proof = RangeProof::AnotherFile,
                    WitnessVerdict::Failed(WitnessFailure::Dead) => {
                        proof = RangeProof::WitnessDead;
                        break;
                    }
                    WitnessVerdict::Failed(_) => {
                        proof = RangeProof::OverlayRefused;
                        break;
                    }
                }
            }
            read.mapped
                .extend(ranges.into_iter().map(|range| (range, proof.clone())));
        }
        if !asked {
            return Confirmation::Confirmed(read);
        }
        // The answers are about the process that was read if it still is that.
        match self.inner.confirm(pid, prove, budget) {
            Confirmation::Confirmed(after)
                if (after.start_time, &after.exe, &after.entries)
                    == (read.start_time, &read.exe, &read.entries) =>
            {
                Confirmation::Confirmed(read)
            }
            Confirmation::Confirmed(_) => Confirmation::Lost(
                AttributionLoss::MappingChanged,
                "the mappings changed while the kernel was asked about them".into(),
            ),
            other => other,
        }
    }

    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        self.inner.stat_ranges(pid, ranges, budget)
    }
}
