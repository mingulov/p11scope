//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/sweep_attribution.rs
//!
//! Prepare and finish a confirmation over the I/O seam.

use super::*;

/// The OS operations one confirmation needs, behind a seam so the
/// decision order is unit-testable.
pub(crate) trait ConfirmIo {
    type Pin;
    /// Borrow the original retained pin for a per-PID iterator. A missing
    /// pidfd requires userspace; never reopen one from a numeric PID.
    fn borrowed_pidfd<'a>(&self, _pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        None
    }
    /// The `map_files` identity of `[start, end)` in `pid`; `Err` equal to
    /// [`RANGE_NOT_MAPPED`] when no mapping (or no process) is there now.
    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<FileIdentity, String>;
    /// [`Self::mapped_file`] of every range, in order (one result per
    /// range). Production reads them on the proof-stat pool.
    fn mapped_files(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
    ) -> Vec<Result<FileIdentity, String>> {
        ranges
            .iter()
            .map(|&(start, end)| self.mapped_file(pid, start, end))
            .collect()
    }
    fn mapped_files_reserved(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        lease: Option<FdLease>,
    ) -> Vec<Result<FileIdentity, String>> {
        let results = self.mapped_files(pid, ranges);
        drop(lease);
        results
    }
    fn open(&mut self, pid: u32) -> Result<Self::Pin, String>;
    fn start_time(&self, pin: &Self::Pin) -> Option<u64>;
    fn still_the_same(&self, pin: &Self::Pin) -> bool;
    fn exe(&self, pid: u32) -> Option<ExeIdentity>;
    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String>;
    fn gone(&self, pid: u32) -> bool;
    /// Mint (and stash) the validated group member for a zombie-leader
    /// confirm, so reads route to the live survivor. Called once per
    /// prepare, right after `open`, with the confirm pin the member's
    /// original must derive from (never a fresh numeric reopen); `Ok`
    /// with no stash means the ordinary path (a live leader, no lone
    /// survivor, or any custody refusal — a zombie then stays exited).
    /// `Err` only when the proof could not be attempted (spent budget
    /// or deadline), which the caller reports as the loss instead of
    /// an exit.
    fn mint_member(
        &mut self,
        _pid: u32,
        _pin: &Self::Pin,
        _budget: &mut CaptureWorkBudget,
    ) -> Result<(), Confirmation> {
        Ok(())
    }
    /// Move the stashed member into the preparation. Called once per
    /// prepare, after the reads it served.
    fn take_member(&mut self) -> Option<RetainedGroupMember> {
        None
    }
    /// Return a taken member to the stash for range proofs. The
    /// preparation takes the member for the finish, but userspace range
    /// proofs route via the stash: the driver returns it before the
    /// reads and takes it back before the finish. The default drops
    /// (IOs without a stash); live confirms carry `None` either way.
    fn return_member(&mut self, _pid: u32, _member: Option<RetainedGroupMember>) {
        drop(_member);
    }
}

/// The proof reads of `ranges` keyed by range. A range whose result is
/// missing (never expected) is left out, which every consumer reads as
/// unproven: fail closed.
pub(crate) fn read_ranges_reserved<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    ranges: &[(u64, u64)],
    resources: Option<&IoResources>,
) -> MappedIdentities {
    if ranges.is_empty() {
        return MappedIdentities::new();
    }
    let lease = match resources.map(IoResources::transient).transpose() {
        Ok(lease) => lease,
        Err(error) => {
            return ranges
                .iter()
                .map(|&range| (range, RangeProof::Unavailable(lease_refusal(error))))
                .collect();
        }
    };
    ranges
        .iter()
        .copied()
        .zip(
            io.mapped_files_reserved(pid, ranges, lease)
                .into_iter()
                .map(RangeProof::from),
        )
        .collect()
}

pub(super) fn read_ranges<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    ranges: &[(u64, u64)],
) -> MappedIdentities {
    read_ranges_reserved(io, pid, ranges, None)
}

/// The unpinned proof reads of `ranges` (each once): charged in order
/// first; out of budget, the rest stay unproven (unexamined), exactly as
/// reading one at a time would leave them.
pub(crate) fn stat_unpinned<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
) -> MappedIdentities {
    if budget.has_collection_work() {
        let mut answers = MappedIdentities::new();
        for &range in ranges {
            if answers.contains_key(&range) {
                continue;
            }
            if budget.spend(1).is_err() {
                break;
            }
            answers.insert(
                range,
                RangeProof::from(io.mapped_file(pid, range.0, range.1)),
            );
        }
        return answers;
    }
    let mut charged = Vec::new();
    let mut seen = BTreeSet::new();
    for &range in ranges {
        if !seen.insert(range) {
            continue;
        }
        if budget.spend(1).is_err() {
            break;
        }
        charged.push(range);
    }
    read_ranges(io, pid, &charged)
}

/// The opt-in adapter's idle fallback charges once and closes proof-directory
/// custody under the same owner. The default userspace function is unchanged.
pub(crate) fn stat_unpinned_reserved<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    ranges: &[(u64, u64)],
    budget: &mut CaptureWorkBudget,
    resources: &IoResources,
) -> MappedIdentities {
    let mut charged = Vec::new();
    let mut seen = BTreeSet::new();
    let mut answers = MappedIdentities::new();
    for &range in ranges {
        if !seen.insert(range) {
            continue;
        }
        if budget.spend(1).is_err() {
            break;
        }
        if budget.has_collection_work() {
            answers.extend(read_ranges_reserved(io, pid, &[range], Some(resources)));
        } else {
            charged.push(range);
        }
    }
    if !budget.has_collection_work() {
        answers = read_ranges_reserved(io, pid, &charged, Some(resources));
    }
    answers
}

/// One confirmation: pin, exe, maps re-read, exe again, then the pin must
/// still hold and both exe reads agree. Only then does the snapshot count.
pub(crate) fn lost_with<Io: ConfirmIo>(
    io: &Io,
    pid: u32,
    loss: AttributionLoss,
    detail: String,
) -> Confirmation {
    if io.gone(pid) {
        Confirmation::Exited
    } else {
        Confirmation::Lost(loss, detail)
    }
}

pub(super) fn stopped_confirmation() -> Confirmation {
    Confirmation::Lost(
        AttributionLoss::Budget,
        "cgroup confirmation stopped or shared work allowance exhausted".into(),
    )
}

pub(crate) fn prepare_confirmation<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
    resources: Option<&IoResources>,
) -> Result<PreparedConfirmation<Io::Pin>, Confirmation> {
    let controlled = budget.has_collection_work();
    if controlled && !budget.poll_collection(1) {
        return Err(stopped_confirmation());
    }
    let transient = resources
        .map(IoResources::transient)
        .transpose()
        .map_err(|error| {
            Confirmation::Lost(AttributionLoss::ConfirmUnreadable, lease_refusal(error))
        })?;
    let lease = resources
        .map(IoResources::pin)
        .transpose()
        .map_err(|error| {
            Confirmation::Lost(AttributionLoss::ConfirmUnreadable, lease_refusal(error))
        })?;
    let pin = io
        .open(pid)
        .map(|pin| ReservedPin { pin, _lease: lease })
        .map_err(|error| lost_with(io, pid, AttributionLoss::ConfirmUnreadable, error))?;
    if controlled && !budget.poll_collection(1) {
        return Err(stopped_confirmation());
    }
    // The open phase routes zombie leaders to member custody before any
    // read: exe, maps and map_files then serve the live survivor. The
    // mint derives its original from this confirm pin, never by number.
    io.mint_member(pid, &pin.pin, budget)?;
    let before = io.exe(pid).ok_or_else(|| {
        lost_with(
            io,
            pid,
            AttributionLoss::ConfirmUnreadable,
            "the exe identity could not be read".into(),
        )
    })?;
    if controlled && !budget.poll_collection(1) {
        return Err(stopped_confirmation());
    }
    let read = io.maps(pid, budget);
    let entries = read.map_err(|reason| {
        if budget_refusal(&reason) {
            Confirmation::Lost(AttributionLoss::Budget, reason)
        } else {
            lost_with(io, pid, AttributionLoss::ConfirmUnreadable, reason)
        }
    })?;
    if controlled && !budget.poll_collection(entries.len() as u64 + 1) {
        return Err(stopped_confirmation());
    }
    let ranges = proof_ranges(&entries, prove);
    // The scoped collector deliberately uses its immediate serial adapter:
    // spend its shared allowance at each proof read, so a returning read can
    // stop the suffix. Ordinary segments charge their full request set here.
    if !controlled {
        for _ in &ranges {
            budget
                .spend(1)
                .map_err(|reason| Confirmation::Lost(AttributionLoss::Budget, reason.into()))?;
        }
    }
    drop(transient);
    Ok(PreparedConfirmation {
        pin,
        before,
        entries,
        ranges,
        member: io.take_member(),
    })
}

/// Live final checks consume the original pin only after all segment proofs.
pub(crate) fn finish_confirmation<Io: ConfirmIo>(
    io: &Io,
    pid: u32,
    prepared: PreparedConfirmation<Io::Pin>,
    mapped: MappedIdentities,
    resources: Option<&IoResources>,
    budget: &mut CaptureWorkBudget,
) -> Confirmation {
    let controlled = budget.has_collection_work();
    if controlled && !budget.poll_collection(1) {
        return stopped_confirmation();
    }
    let _transient = match resources.map(IoResources::transient).transpose() {
        Ok(lease) => lease,
        Err(error) => {
            return Confirmation::Lost(AttributionLoss::ConfirmUnreadable, lease_refusal(error));
        }
    };
    // The member exe re-read serves zombie leaders, whose own exe link
    // is unreadable; live confirms see the ordinary read unchanged. A
    // carried member is the ONLY exe authority: when its re-proof
    // refuses (a same-binary nonleader exec released the survivor TID
    // while the TGID exe serves the same binary), falling back to the
    // TGID exe would confirm on pre-exec proofs.
    let after = match prepared.member.as_ref() {
        Some(member) => member.read_exe_identity(),
        None => io.exe(pid),
    };
    if controlled && !budget.poll_collection(1) {
        return stopped_confirmation();
    }
    if !io.still_the_same(&prepared.pin.pin) {
        return lost_with(
            io,
            pid,
            AttributionLoss::GenerationChanged,
            "the process generation changed during the confirmation read".into(),
        );
    }
    match after {
        Some(after) if after == prepared.before => {}
        Some(_) => {
            return Confirmation::Lost(
                AttributionLoss::ExecChanged,
                "the exe identity changed during the confirmation read (exec)".into(),
            );
        }
        None => {
            return lost_with(
                io,
                pid,
                AttributionLoss::ConfirmUnreadable,
                "the exe identity could not be re-read".into(),
            );
        }
    }
    if controlled && !budget.poll_collection(1) {
        return stopped_confirmation();
    }
    let Some(start_time) = io.start_time(&prepared.pin.pin) else {
        return Confirmation::Lost(
            AttributionLoss::ConfirmUnreadable,
            "the start time is unreadable; the generation cannot be joined".into(),
        );
    };
    Confirmation::Confirmed(ConfirmedRead {
        start_time,
        exe: prepared.before,
        entries: prepared.entries,
        mapped,
    })
}

pub(crate) fn confirm_with_resources<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
    resources: Option<&IoResources>,
) -> Confirmation {
    let mut prepared = match prepare_confirmation(io, pid, prove, budget, resources) {
        Ok(prepared) => prepared,
        Err(confirmation) => return confirmation,
    };
    // The preparation took the member for the finish, but range proofs
    // route via the IO stash: return it for the reads, take it back for
    // the finish. Live confirms carry `None`, so this is a no-op there.
    io.return_member(pid, prepared.member.take());
    let mapped = if budget.has_collection_work() {
        let mut mapped = MappedIdentities::new();
        for &range in &prepared.ranges {
            if let Err(reason) = budget.spend(1) {
                // The member stays stashed in the IO and drops with it;
                // the next mint clears any reuse.
                return Confirmation::Lost(AttributionLoss::Budget, reason.into());
            }
            mapped.extend(read_ranges_reserved(io, pid, &[range], resources));
        }
        mapped
    } else {
        read_ranges_reserved(io, pid, &prepared.ranges, resources)
    };
    prepared.member = io.take_member();
    finish_confirmation(io, pid, prepared, mapped, resources, budget)
}

pub(crate) fn confirm_with<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
) -> Confirmation {
    confirm_with_resources(io, pid, prove, budget, None)
}

/// The `map_files` error that means "no mapping is at this range now":
/// `ENOENT` from the entry (unmapped, or split or merged by a remap since
/// the maps read) or from the directory (the process is gone). Never a
/// missing privilege, which is `EPERM`/`EACCES`.
pub(crate) const RANGE_NOT_MAPPED: &str = "no mapping is at this range now (ENOENT: unmapped or remapped since the maps read, or the \
     process exited)";

pub(super) fn map_files_error(error: std::io::Error) -> String {
    if error.raw_os_error() == Some(libc::ENOENT) {
        RANGE_NOT_MAPPED.to_string()
    } else {
        error.to_string()
    }
}
