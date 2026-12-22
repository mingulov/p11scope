//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Cold, bounded adjudication of a leader-exit hook under original custody.

use super::*;
use scopekit_procfs::stat::{PF_EXITING, STAT_LIMIT, parse_stat};
use scopekit_procfs::status::{STATUS_LIMIT, status_tgid};
use std::io::Read;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaderExitObservation {
    GroupExited,
    LiveNonleader,
    Unresolved,
}

/// Shared by all pending exits in one publication; every directory entry
/// and bounded metadata operation consumes it. Exhaustion never proves absence.
pub(crate) struct LeaderExitReadBudget {
    remaining: u32,
    deadline: Instant,
    /// The thread CPU time at which the work ends, when that is the limit.
    cpu_deadline: Option<Duration>,
    /// The caller's own deadline (`CLOCK_MONOTONIC` ns), for a further proof.
    until_ns: Option<u64>,
    clock: Clock,
}

/// The work of one final-exit proof, in CPU time of the calling thread: a
/// busy machine takes the CPU away for longer than the proof needs.
const FINAL_EXIT_CPU: Duration = Duration::from_millis(20);
/// The wall time every proof has, however late it starts.
const FINAL_EXIT_WALL: Duration = Duration::from_millis(20);
/// The end of a proof whose reads block, which costs no CPU time.
const FINAL_EXIT_BACKSTOP: Duration = Duration::from_millis(250);

/// Many final-exit proofs in a row without a deadline of their own. Each
/// has [`FINAL_EXIT_WALL`]; the time beyond it is shared, so blocked reads
/// cannot add up to a stall.
pub(crate) struct FinalExitSeries {
    extra: Duration,
    clock: Clock,
}

impl FinalExitSeries {
    pub(crate) fn new() -> Self {
        Self::with_clock(Clock::Os)
    }

    fn with_clock(clock: Clock) -> Self {
        Self {
            extra: FINAL_EXIT_BACKSTOP - FINAL_EXIT_WALL,
            clock,
        }
    }

    /// Run one proof, which is told how much wall time it has.
    pub(crate) fn prove(&mut self, proof: impl FnOnce(Duration) -> bool) -> bool {
        let start = self.clock.wall();
        let proven = proof(FINAL_EXIT_WALL + self.extra);
        let over = (self.clock.wall() - start).saturating_sub(FINAL_EXIT_WALL);
        self.extra = self.extra.saturating_sub(over);
        proven
    }
}

/// The wall clock and this thread's CPU clock.
enum Clock {
    Os,
    #[cfg(test)]
    Scripted(std::rc::Rc<std::cell::Cell<(Instant, Duration)>>),
}

impl Clock {
    fn wall(&self) -> Instant {
        match self {
            Self::Os => Instant::now(),
            #[cfg(test)]
            Self::Scripted(at) => at.get().0,
        }
    }

    fn thread_cpu(&self) -> Option<Duration> {
        match self {
            Self::Os => {
                let mut at = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                // SAFETY: an owned, writable timespec.
                let read =
                    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut at) } == 0;
                read.then(|| Duration::new(at.tv_sec as u64, at.tv_nsec as u32))
            }
            #[cfg(test)]
            Self::Scripted(at) => Some(at.get().1),
        }
    }
}

impl LeaderExitReadBudget {
    pub(crate) fn for_commit() -> Self {
        Self::new(128, Instant::now() + Duration::from_millis(2))
    }

    /// One final-exit proof after a failed per-process operation: rare
    /// (failures only), so it may walk a few hundred task entries. `until_ns`
    /// is the caller's own deadline (`CLOCK_MONOTONIC`): the proof ends there
    /// when that comes before the backstop, but a late one still has
    /// [`FINAL_EXIT_WALL`].
    pub(crate) fn for_final_exit_proof(until_ns: Option<u64>) -> Self {
        let left = until_ns.map_or(FINAL_EXIT_BACKSTOP, |until| {
            let now = crate::attach::monotonic_ns().unwrap_or(u64::MAX);
            Duration::from_nanos(until.saturating_sub(now))
        });
        Self::final_exit_proof_with(Clock::Os, left, until_ns)
    }

    fn final_exit_proof_with(clock: Clock, left: Duration, until_ns: Option<u64>) -> Self {
        Self {
            remaining: 1024,
            deadline: clock.wall() + left.clamp(FINAL_EXIT_WALL, FINAL_EXIT_BACKSTOP),
            // An unreadable clock leaves no work.
            cpu_deadline: Some(
                clock
                    .thread_cpu()
                    .map_or(Duration::ZERO, |at| at + FINAL_EXIT_CPU),
            ),
            until_ns,
            clock,
        }
    }

    pub(crate) fn until_ns(&self) -> Option<u64> {
        self.until_ns
    }

    fn new(remaining: u32, deadline: Instant) -> Self {
        Self {
            remaining,
            deadline,
            cpu_deadline: None,
            until_ns: None,
            clock: Clock::Os,
        }
    }

    pub(crate) fn spend(&mut self, units: u32) -> bool {
        let cpu_spent = self
            .cpu_deadline
            .is_some_and(|end| self.clock.thread_cpu().is_none_or(|at| at >= end));
        if cpu_spent || self.clock.wall() >= self.deadline || units > self.remaining {
            return false;
        }
        self.remaining -= units;
        true
    }

    #[cfg(test)]
    pub(crate) fn for_test(units: u32) -> Self {
        Self::new(units, Instant::now() + Duration::from_secs(10))
    }
}

#[derive(Clone, Copy)]
struct TaskStat {
    birth: u64,
    state: u8,
    flags: u32,
}

impl TaskStat {
    fn live_nonexiting(self) -> bool {
        matches!(
            self.state,
            b'R' | b'S' | b'D' | b'T' | b't' | b'I' | b'P' | b'W'
        ) && self.flags & PF_EXITING == 0
    }
}

trait ExitIo {
    type Tasks: Iterator<Item = Result<u32, ()>>;
    type Member;
    fn group_exited(&mut self) -> Result<bool, ()>;
    fn leader(&mut self) -> Result<TaskStat, ()>;
    fn tasks(&mut self) -> Result<Self::Tasks, ()>;
    fn hinted_member(&mut self, tid: u32) -> Result<TaskStat, ()>;
    fn open_member(&mut self, tid: u32) -> Result<Self::Member, ()>;
    fn member(&mut self, member: &Self::Member) -> Result<TaskStat, ()>;
    fn member_tgid(&mut self, member: &Self::Member) -> Result<u32, ()>;
}

fn observe_with<Io: ExitIo>(
    io: &mut Io,
    pid: u32,
    retained_birth: u64,
    work: &mut LeaderExitReadBudget,
) -> LeaderExitObservation {
    use LeaderExitObservation::*;
    if !work.spend(1) {
        return Unresolved;
    }
    match io.group_exited() {
        Ok(true) => return GroupExited,
        Ok(false) => {}
        Err(()) => return Unresolved,
    }
    if !work.spend(1)
        || !io
            .leader()
            .is_ok_and(|stat| stat.birth == retained_birth && stat.state == b'Z')
        || !work.spend(1)
    {
        return Unresolved;
    }
    let Ok(tasks) = io.tasks() else {
        return Unresolved;
    };
    for entry in tasks {
        if !work.spend(1) {
            return Unresolved;
        }
        let Ok(tid) = entry else {
            return Unresolved;
        };
        if tid == pid {
            continue;
        }
        if !work.spend(1) {
            return Unresolved;
        }
        let Ok(before) = io.hinted_member(tid) else {
            continue;
        };
        if !before.live_nonexiting() {
            continue;
        }
        if !work.spend(1) {
            return Unresolved;
        }
        let Ok(member) = io.open_member(tid) else {
            continue;
        };
        if !work.spend(2) {
            return Unresolved;
        }
        let (Ok(after), Ok(tgid)) = (io.member(&member), io.member_tgid(&member)) else {
            continue;
        };
        if before.birth != after.birth || !after.live_nonexiting() || tgid != pid {
            continue;
        }
        // The held member directory, its birth and original leader birth
        // close numeric reuse. A directory listing alone grants nothing.
        if !work.spend(3) {
            return Unresolved;
        }
        let (Ok(leader), Ok(final_member), Ok(exited)) =
            (io.leader(), io.member(&member), io.group_exited())
        else {
            return Unresolved;
        };
        if exited {
            return GroupExited;
        }
        if leader.birth == retained_birth
            && leader.state == b'Z'
            && final_member.birth == after.birth
            && final_member.live_nonexiting()
        {
            return LiveNonleader;
        }
    }
    // Empty/incomplete/raced task sets never prove a dead group. Only the
    // original pidfd can make that decision, including after the walk.
    if work.spend(1) && io.group_exited() == Ok(true) {
        GroupExited
    } else {
        Unresolved
    }
}

fn read_relative(
    directory: BorrowedFd<'_>,
    path: &std::ffi::CStr,
    limit: u64,
) -> Result<String, ()> {
    let fd = relative_proc_open(directory, path).map_err(|_| ())?;
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > limit {
        return Err(());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The task fields of one stat record, with its thread count.
fn task_fields(stat: &str) -> Result<(TaskStat, Option<u32>), ()> {
    let fields = parse_stat(stat.as_bytes()).map_err(|_| ())?;
    let task = TaskStat {
        birth: fields.start_time.ok_or(())?,
        state: fields.state_byte(),
        flags: fields.flags_u32().ok_or(())?,
    };
    let threads = fields
        .num_threads
        .and_then(|threads| u32::try_from(threads).ok());
    Ok((task, threads))
}

fn stat_at(directory: BorrowedFd<'_>, path: &std::ffi::CStr) -> Result<TaskStat, ()> {
    Ok(task_fields(&read_relative(directory, path, STAT_LIMIT)?)?.0)
}

struct OsExitIo<'a> {
    original: &'a PidPin,
    directory: ProcPin<'a>,
}

fn task_id(entry: io::Result<std::fs::DirEntry>) -> Result<u32, ()> {
    entry
        .map_err(|_| ())?
        .file_name()
        .to_string_lossy()
        .parse()
        .map_err(|_| ())
}

impl ExitIo for OsExitIo<'_> {
    type Tasks =
        std::iter::Map<std::fs::ReadDir, fn(io::Result<std::fs::DirEntry>) -> Result<u32, ()>>;
    type Member = OwnedFd;

    fn group_exited(&mut self) -> Result<bool, ()> {
        self.original.original_exited().map_err(|_| ())
    }
    fn leader(&mut self) -> Result<TaskStat, ()> {
        stat_at(self.directory.directory.as_fd(), c"stat")
    }
    fn tasks(&mut self) -> Result<Self::Tasks, ()> {
        let directory = std::fs::read_dir(format!(
            "/proc/self/fd/{}/task",
            self.directory.directory.as_raw_fd()
        ))
        .map_err(|_| ())?;
        Ok(directory.map(task_id))
    }
    fn hinted_member(&mut self, tid: u32) -> Result<TaskStat, ()> {
        let path = std::ffi::CString::new(format!("task/{tid}/stat")).map_err(|_| ())?;
        stat_at(self.directory.directory.as_fd(), &path)
    }
    fn open_member(&mut self, tid: u32) -> Result<Self::Member, ()> {
        let path = std::ffi::CString::new(format!("task/{tid}")).map_err(|_| ())?;
        relative_proc_open(self.directory.directory.as_fd(), &path).map_err(|_| ())
    }
    fn member(&mut self, member: &Self::Member) -> Result<TaskStat, ()> {
        stat_at(member.as_fd(), c"stat")
    }
    fn member_tgid(&mut self, member: &Self::Member) -> Result<u32, ()> {
        let text = read_relative(member.as_fd(), c"status", STATUS_LIMIT)?;
        status_tgid(&text).map_err(|_| ())
    }
}

impl PidPin {
    pub(crate) fn leader_exit_observation(
        &self,
        work: &mut LeaderExitReadBudget,
    ) -> LeaderExitObservation {
        // A start-time fallback cannot distinguish a zombie group from a
        // completed group. It never acquires new pidfd authority here.
        if self.pidfd().is_err() || !work.spend(1) {
            return LeaderExitObservation::Unresolved;
        }
        match self.original_exited() {
            Ok(true) => return LeaderExitObservation::GroupExited,
            Ok(false) => {}
            Err(_) => return LeaderExitObservation::Unresolved,
        }
        let Some(birth) = self.start_time() else {
            return LeaderExitObservation::Unresolved;
        };
        // Charge the existing retained-directory acquisition's bounded
        // opens/stat/pidfd brackets before any of them run.
        if !work.spend(8) {
            return LeaderExitObservation::Unresolved;
        }
        let Ok(directory) = self.open_proc_dir() else {
            return LeaderExitObservation::Unresolved;
        };
        observe_with(
            &mut OsExitIo {
                original: self,
                directory,
            },
            self.pid(),
            birth,
            work,
        )
    }
}

/// One task's exit-relevant state: its stat line.
#[derive(Clone, Copy)]
struct ExitingTask {
    stat: TaskStat,
    /// Stat field 20 (`num_threads`): the group's unreleased thread
    /// count, read under the task's `siglock` after its state field
    /// (`fs/proc/array.c` `do_task_stat`); 0 when the task was released
    /// mid-read. `None` when the field is malformed.
    threads: Option<u32>,
}

impl ExitingTask {
    /// Whether this task can never execute user code again: it is a
    /// zombie or dead, or it is already in `do_exit` (`PF_EXITING` is set
    /// there and never cleared). Both are irreversible. A merely pending
    /// `SIGKILL` does not count: a task running in user mode can execute
    /// a little more user code before the kernel takes the signal.
    fn past_user_mode(self) -> bool {
        self.dead() || self.stat.flags & PF_EXITING != 0
    }

    /// A zombie or dead state. Unlike `PF_EXITING` (the flags word is
    /// printed after the thread count), the state field is read before
    /// the count in the same `stat` read.
    fn dead(self) -> bool {
        matches!(self.stat.state, b'Z' | b'X' | b'x')
    }
}

trait FinalExitIo {
    type Tasks: Iterator<Item = Result<u32, ()>>;
    type Member;
    fn group_exited(&mut self) -> Result<bool, ()>;
    fn leader(&mut self) -> Result<ExitingTask, ()>;
    fn tasks(&mut self) -> Result<Self::Tasks, ()>;
    /// Open the member's `task/<tid>` directory and hold it. The handle
    /// pins the struct pid object, not the number (`free_pid` frees the
    /// number when the task detaches) and not the task: reads resolve
    /// the struct pid's task at read time, so a released member's reads
    /// fail, and a non-leader `exec` moves the leader's struct pid to
    /// the execing thread. `Ok(None)` only when the member is provably
    /// gone between the listing and this open (`ENOENT`/`ESRCH`); any
    /// other failure is `Err`.
    fn open_member(&mut self, tid: u32) -> Result<Option<Self::Member>, ()>;
    /// Read the held member's stat through its directory: whatever task
    /// owns the held struct pid now, never a recycled number's occupant.
    /// Any failure, including a release after the open, is `Err` and
    /// fails closed.
    fn member(&mut self, member: &Self::Member) -> Result<ExitingTask, ()>;
    /// The held member's `Tgid` through the same directory, so the stat
    /// and membership reads cannot straddle a reuse. Any failure is
    /// `Err` and fails closed.
    fn task_tgid(&mut self, member: &Self::Member) -> Result<u32, ()>;
}

/// Whether the retained thread group is in its final exit: either the
/// original pidfd reports the whole group gone, or the original leader
/// (same birth) and every member listed under it are past user mode.
///
/// A task in that state never runs user code again, so the group can make
/// no further provider call and no further `dlopen`. Thread creation needs
/// a creator that is not yet exiting, and the new thread is linked into
/// the group before `clone` returns to it.
///
/// The first walk opens each listed member's `task/<tid>` directory and
/// holds it; stat and `Tgid` are read through the held directory, so a
/// recycled number reads as a failure, never as a live occupant, and a
/// stat/status straddle cannot mix two threads. A member gone between
/// the first listing and its open stays out of the proven set: a tid
/// listed in the closing walk without a held handle fails.
///
/// The held directories alone do not prove the end: a non-leader `exec`
/// (`fs/exec.c` `de_thread`) moves the leader's struct pid to the
/// execing thread and copies the leader's start time into it, so the
/// held leader directory can describe a new, live task with the same
/// birth that creates a thread after the closing listing and then leaves
/// by a thread exit. Neither listing names that thread.
///
/// The closing step is therefore a thread census. The closing listing
/// is taken whole, then one leader `stat` read must show the original
/// birth, a zombie or dead state, and the group's unreleased thread count
/// `n` (read under the leader's `siglock`, after its state field, in the
/// same read; 0 when the leader was released mid-read). Every closing
/// tid is then re-read through its held handle after that count: same
/// birth, past user mode, `Tgid == pid`; a tid without a handle, or one
/// gone at its re-read, fails. A distinct non-leader member present
/// after the count was unreleased when it was taken, and every counted
/// thread is past user mode: the dead leader, and members proven past
/// in the first walk (past user mode is irreversible, and only the
/// leader's struct pid can change tasks, by an `exec` that a past task
/// cannot perform). So when those members number exactly `n - 1`, the
/// group had no live thread at the count and none can appear later:
/// thread creation and `exec` need a live thread in the group.
///
/// A leader still in `do_exit` (not yet a zombie) never proves the
/// census, because its `PF_EXITING` flag is printed after the count; the
/// pidfd proves such a group once the leader is a zombie and alone. Any
/// unreadable member, a reused leader, a count the members do not
/// account for, or an exhausted budget answers false: only a positive
/// proof counts.
fn final_exit_with<Io: FinalExitIo>(
    io: &mut Io,
    pid: u32,
    retained_birth: u64,
    work: &mut LeaderExitReadBudget,
) -> bool {
    if !work.spend(1) {
        return false;
    }
    match io.group_exited() {
        Ok(true) => return true,
        Ok(false) => {}
        Err(()) => return false,
    }
    let leader_dying = |io: &mut Io| {
        io.leader()
            .is_ok_and(|task| task.stat.birth == retained_birth && task.past_user_mode())
    };
    if !work.spend(1) || !leader_dying(io) || !work.spend(1) {
        return false;
    }
    let Ok(tasks) = io.tasks() else {
        return false;
    };
    // Every proven member by tid, with its birth and its held task
    // directory. A member already gone between the listing and its open
    // is left out: a tid that reappears in the closing listing without a
    // handle fails.
    let mut seen = std::collections::BTreeMap::new();
    for entry in tasks {
        if !work.spend(3) {
            return false;
        }
        let Ok(tid) = entry else {
            return false;
        };
        let held = match io.open_member(tid) {
            Ok(Some(held)) => held,
            Ok(None) => continue,
            Err(()) => return false,
        };
        match io.member(&held) {
            Ok(task) if task.past_user_mode() => {
                seen.insert(tid, (task.stat.birth, held));
            }
            Ok(_) | Err(()) => return false,
        }
    }
    // The closing listing, taken whole before the census count so every
    // re-read below happens after it.
    if !work.spend(1) {
        return false;
    }
    let Ok(again) = io.tasks() else {
        return false;
    };
    let mut closing = Vec::new();
    for entry in again {
        if !work.spend(1) {
            return false;
        }
        let Ok(tid) = entry else {
            return false;
        };
        closing.push(tid);
    }
    // The census count: one leader read with the original birth, a dead
    // state (read before the count) and the unreleased thread count.
    if !work.spend(1) {
        return false;
    }
    let threads = match io.leader() {
        Ok(leader) if leader.stat.birth == retained_birth && leader.dead() => leader.threads,
        Ok(_) | Err(()) => None,
    };
    let Some(threads) = threads.filter(|threads| *threads > 0) else {
        return false;
    };
    // Re-validate every closing tid through its held directory after the
    // count: a new tid, a recycled number, a recovered member, a member
    // that left this group, or a member gone at its re-read all fail.
    // Distinct non-leader members are counted once each.
    let mut counted = std::collections::BTreeSet::new();
    for tid in closing {
        if !work.spend(2) {
            return false;
        }
        let Some((first, held)) = seen.get(&tid) else {
            return false;
        };
        let Ok(task) = io.member(held) else {
            return false;
        };
        if task.stat.birth != *first || !task.past_user_mode() {
            return false;
        }
        if io.task_tgid(held) != Ok(pid) {
            return false;
        }
        if tid != pid {
            counted.insert(tid);
        }
    }
    // Every thread the count names is accounted for: the dead leader and
    // `n - 1` distinct members proven past.
    if counted.len() as u64 + 1 != u64::from(threads) {
        return false;
    }
    // Close the walk on the same original leader: a reused or recovered
    // leader never inherits the proof.
    if !work.spend(2) {
        return false;
    }
    io.group_exited() == Ok(true) || leader_dying(io)
}

fn read_relative_io(
    directory: BorrowedFd<'_>,
    path: &std::ffi::CStr,
    limit: u64,
) -> io::Result<String> {
    // SAFETY: live directory fd and NUL-terminated, internally selected path.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a newly owned fd.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("proc member exceeds its bound"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn open_task_dir(directory: BorrowedFd<'_>, tid: u32) -> Result<Option<OwnedFd>, ()> {
    let path = std::ffi::CString::new(format!("task/{tid}")).map_err(|_| ())?;
    // SAFETY: live directory fd and NUL-terminated, internally selected path.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(None);
        }
        return Err(());
    }
    // SAFETY: openat returned a newly owned fd.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn parse_exiting_task(stat: &str) -> Result<ExitingTask, ()> {
    let (stat, threads) = task_fields(stat)?;
    Ok(ExitingTask { stat, threads })
}

impl FinalExitIo for OsExitIo<'_> {
    type Tasks =
        std::iter::Map<std::fs::ReadDir, fn(io::Result<std::fs::DirEntry>) -> Result<u32, ()>>;
    type Member = OwnedFd;

    fn group_exited(&mut self) -> Result<bool, ()> {
        self.original.original_exited().map_err(|_| ())
    }
    fn leader(&mut self) -> Result<ExitingTask, ()> {
        let directory = self.directory.directory.as_fd();
        let stat = read_relative_io(directory, c"stat", STAT_LIMIT).map_err(|_| ())?;
        parse_exiting_task(&stat)
    }
    fn tasks(&mut self) -> Result<Self::Tasks, ()> {
        ExitIo::tasks(self)
    }
    fn open_member(&mut self, tid: u32) -> Result<Option<Self::Member>, ()> {
        open_task_dir(self.directory.directory.as_fd(), tid)
    }
    fn member(&mut self, member: &Self::Member) -> Result<ExitingTask, ()> {
        let stat = read_relative_io(member.as_fd(), c"stat", STAT_LIMIT).map_err(|_| ())?;
        parse_exiting_task(&stat)
    }
    fn task_tgid(&mut self, member: &Self::Member) -> Result<u32, ()> {
        let text = read_relative_io(member.as_fd(), c"status", STATUS_LIMIT).map_err(|_| ())?;
        status_tgid(&text).map_err(|_| ())
    }
}

impl PidPin {
    /// Bounded final-exit proof for this retained generation (see
    /// `final_exit_with`). A start-time fallback pin never qualifies.
    pub(crate) fn final_exit_in_progress(&self, work: &mut LeaderExitReadBudget) -> bool {
        if self.pidfd().is_err() || !work.spend(1) {
            return false;
        }
        match self.original_exited() {
            Ok(true) => return true,
            Ok(false) => {}
            Err(_) => return false,
        }
        let Some(birth) = self.start_time() else {
            return false;
        };
        if !work.spend(8) {
            return false;
        }
        let Ok(directory) = self.open_proc_dir() else {
            return false;
        };
        final_exit_with(
            &mut OsExitIo {
                original: self,
                directory,
            },
            self.pid(),
            birth,
            work,
        )
    }
}

#[cfg(test)]
mod tests;
