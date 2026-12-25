//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture.rs

use super::*;
use crate::process::TaskStat;

/// A clock reading usable as a drain floor: `u64::MAX` marks a failed
/// CLOCK_MONOTONIC read (`monotonic_ns`).
pub(super) fn drain_stamp(ns: u64) -> Option<u64> {
    (ns != u64::MAX).then_some(ns)
}

/// A sticky loss record: the earliest instant (and its reason) stands.
pub(super) fn keep_earliest(slot: &mut Option<(u64, String)>, at_ns: u64, reason: String) {
    if slot.as_ref().is_none_or(|(was, _)| at_ns < *was) {
        *slot = Some((at_ns, reason));
    }
}

/// One custody poll's verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CustodyPoll {
    Held,
    Exited,
    Unproven(String),
    Lost(String),
}

/// The leader thread's `/proc/<pid>/stat` record.
pub(super) fn read_leader_stat(pid: u32) -> std::io::Result<TaskStat> {
    let stat = scopekit_procfs::stat::read_stat_path(format!("/proc/{pid}/stat"))?;
    TaskStat::parse(stat.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "stat fields"))
}

/// The custody discipline: pidfd live, the leader thread's stat read, then
/// the pidfd live again (so the stat named the pinned generation).
pub(super) fn poll_custody_with(
    expected_start: Option<u64>,
    exited: impl Fn() -> std::result::Result<bool, String>,
    leader: impl FnOnce() -> std::io::Result<TaskStat>,
) -> CustodyPoll {
    match exited() {
        Ok(false) => {}
        Ok(true) => return CustodyPoll::Exited,
        Err(error) => return CustodyPoll::Lost(error),
    }
    let leader = leader();
    match exited() {
        Ok(false) => {}
        Ok(true) => return CustodyPoll::Exited,
        Err(error) => return CustodyPoll::Lost(error),
    }
    match leader {
        Err(error) => CustodyPoll::Unproven(format!(
            "the PID target's leader thread state is unreadable: {error}"
        )),
        Ok(stat) if stat.exiting() => CustodyPoll::Unproven(format!(
            "the PID target's thread-group leader is exiting (flags {:#x}): its OneProcess entries are going away",
            stat.flags()
        )),
        Ok(stat) if stat.dead() => CustodyPoll::Unproven(format!(
            "the PID target's thread-group leader exited (state {}) while other threads run: its OneProcess entries no longer fire",
            char::from(stat.state())
        )),
        Ok(stat) if expected_start.is_some_and(|start| start != stat.start_time()) => {
            CustodyPoll::Unproven(format!(
                "the PID target's start time changed from {} to {}",
                expected_start.unwrap_or_default(),
                stat.start_time()
            ))
        }
        Ok(_) => CustodyPoll::Held,
    }
}

/// One custody poll into the book. The instant is taken before the poll:
/// a held verdict proves custody up to the start of its reads, never past
/// them.
#[cfg(test)]
pub(super) fn poll_into(
    book: &mut CaptureBook,
    clock: &mut dyn FnMut() -> u64,
    poll: impl FnOnce() -> CustodyPoll,
) {
    let now_ns = clock();
    let poll = poll();
    book.absorb_poll(poll, now_ns);
}

pub(super) fn poll_custody(pin: Option<&PidPin>) -> CustodyPoll {
    let Some(pin) = pin else {
        return CustodyPoll::Lost("the PID pin is no longer held".into());
    };
    poll_custody_with(
        pin.start_time(),
        || pin.original_exited(),
        || read_leader_stat(pin.pid()),
    )
}

pub(super) fn defer(receipt: &mut ExtendReceipt, rest: &[AttachEndpoint]) {
    for endpoint in rest {
        receipt.deferred.endpoints.push(*endpoint);
        if !receipt.deferred.objects.contains(&endpoint.object) {
            receipt.deferred.objects.push(endpoint.object);
        }
    }
}

pub(super) fn monotonic_ns() -> u64 {
    // CLOCK_MONOTONIC cannot fail with valid arguments. Were it to, the
    // latest instant keeps a watch from claiming an interval it never had.
    crate::attach::monotonic_ns().unwrap_or(u64::MAX)
}
