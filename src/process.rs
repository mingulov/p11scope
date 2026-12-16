//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded Linux process identity tracking for node-wide captures.

use crate::discovery::scan::{
    CaptureWorkBudget, MountinfoProgress, MountinfoStep, read_mountinfo, read_mountinfo_resumable,
};
use crate::semantics::ProcessKey;
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceRefusal, SemanticResourceReserver,
};
#[cfg(test)]
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

// Staged DR04 backend; no live caller metadata publication is wired yet.
#[allow(dead_code)]
pub(crate) mod cgroup_context;
pub(crate) mod leader_exit;
pub(crate) mod metered_io;
mod view_filesystem;
use std::sync::{Arc, Weak};
pub(crate) use view_filesystem::{
    MappedOpenError, ViewFilesystem, cold_filesystem_deadline, observer_mount_namespace,
    snapshot_leader_is_zombie, with_cold_snapshot_filesystem,
};
#[cfg(test)]
pub(crate) use view_filesystem::{PinnedMountinfoGuard, pin_mountinfo_for_test};

pub(crate) const MAX_TRACKED: usize = 16_384;
/// Producer history bound: one registry slot per lifetime identity ticket,
/// tracking the ticket budget exactly (ADR identity-design Decision 4).
pub(crate) const PRODUCER_HISTORY_LIMIT: usize =
    p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as usize;
#[cfg(test)]
const RESERVED_FDS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrackingEvidence {
    pub fallbacks: u64,
    pub failures: u64,
    pub evictions: u64,
}

// SYSPLAN residual F-44: the pid-keyed acquisition ladder (`identify` /
// `poll_exited` / `Mode` / `Record`) is legacy test support, not a
// production path — `history_tests.rs` pins that production trackers never
// touch it, and wiring production through its `Untracked` fallback would
// resurrect the F-16 fallback the revalidation retired. It is `cfg(test)`
// so the shipped binary contains none of it; the `retire` dead end (zero
// callers anywhere) is deleted outright. Live pidfd use survives intact in
// `PidPin`, the production pin path below.
#[cfg(test)]
pub struct Identified {
    pub key: ProcessKey,
    pub retired: Option<ProcessKey>,
}

#[cfg(test)]
enum Mode {
    PidFd(OwnedFd),
    ProcStat,
    Untracked,
}

#[cfg(test)]
struct Record {
    key: ProcessKey,
    start_time: Option<u64>,
    last_seen: u64,
    mode: Mode,
}

pub struct Tracker {
    history: crate::history::Registry,
    // Optional control provenance; producer event admission never calls it.
    #[cfg(test)]
    _control_adapter: Option<Box<dyn crate::history::TaskMembership>>,
    #[cfg(test)]
    records: BTreeMap<u32, Record>,
    #[cfg(test)]
    pidfd_limit: usize,
    #[cfg(test)]
    process_limit: usize,
    #[cfg(test)]
    sequence: u64,
    evidence: TrackingEvidence,
}

impl Tracker {
    #[cfg(test)]
    pub fn new() -> Self {
        let limit = raise_nofile().unwrap_or(RESERVED_FDS);
        Self::with_limits(
            limit.saturating_sub(RESERVED_FDS).min(MAX_TRACKED),
            MAX_TRACKED,
        )
    }

    #[cfg(test)]
    pub fn with_limits(pidfd_limit: usize, process_limit: usize) -> Self {
        Self {
            history: crate::history::Registry::disabled(),
            _control_adapter: None,
            records: BTreeMap::new(),
            pidfd_limit: pidfd_limit.min(process_limit),
            process_limit,
            sequence: 0,
            evidence: TrackingEvidence::default(),
        }
    }

    /// One private consumer context owns one retained EVENTS map. Its domain
    /// is supplied by that context; it grants historical semantics only.
    pub(crate) fn for_producer(domain: crate::events::EventsDomain, limit: usize) -> Self {
        // Every return/entry link pair burns fds against RLIMIT_NOFILE, and
        // the capture path never ran through Tracker::new, so raise here:
        // a 1024 soft limit dies near slot 256 otherwise.
        let _ = raise_nofile();
        Self {
            history: crate::history::Registry::new(domain, limit),
            #[cfg(test)]
            _control_adapter: None,
            #[cfg(test)]
            records: BTreeMap::new(),
            #[cfg(test)]
            pidfd_limit: 0,
            #[cfg(test)]
            process_limit: 0,
            #[cfg(test)]
            sequence: 0,
            evidence: TrackingEvidence::default(),
        }
    }
    /// Existing proof harness constructor: optional control adapter is retained
    /// separately, with no event-driven candidate lookup or liveness sampling.
    #[cfg(test)]
    pub(crate) fn with_membership(
        domain: u64,
        limit: usize,
        _fd_limit: usize,
        adapter: Box<dyn crate::history::TaskMembership>,
    ) -> Self {
        let mut tracker =
            Self::for_producer(crate::events::EventsDomain::test_standin(domain), limit);
        tracker._control_adapter = Some(adapter);
        tracker
    }
    #[cfg(test)]
    pub(crate) fn producer_domain(&self) -> u64 {
        self.history.domain()
    }
    pub(crate) fn admit_history(
        &mut self,
        domain: u64,
        pid: u32,
        image: p11scope_ebpf_common::ImageIdentity,
        event_ts_ns: u64,
    ) -> (Option<ProcessKey>, Vec<ProcessKey>, bool) {
        self.history.admit(domain, pid, image, event_ts_ns)
    }
    /// Stashes the live session-pseudonym counter on the task, which is
    /// never freed (see [`crate::history::Registry::save_pseudonym_counter`]).
    pub(crate) fn save_pseudonym_counter(&mut self, key: ProcessKey, counter: u64) {
        self.history.save_pseudonym_counter(key, counter);
    }
    /// The stashed counter for `key`'s task, if any was ever stashed.
    pub(crate) fn sticky_pseudonym_counter(&self, key: ProcessKey) -> Option<u64> {
        self.history.sticky_pseudonym_counter(key)
    }
    /// Free slots in the tracker's pending-exit queue (transfer cap).
    pub(crate) fn exit_tap_space(&self) -> usize {
        self.history.exit_tap_space()
    }
    /// Queues engine-tapped exits stamped with the EVENTS producer
    /// position read at transfer time.
    pub(crate) fn note_exit_taps(
        &mut self,
        taps: impl IntoIterator<Item = crate::history::ExitTap>,
        tap_producer: usize,
    ) {
        self.history.note_exit_taps(taps, tap_producer);
    }
    /// Process keys whose exits are due at these EVENTS ring
    /// positions; at most `budget` exits examined, the rest carried.
    /// `final_drain` drops unmatched exits counted on first look (end
    /// of run: no later record can admit a match); otherwise they retry.
    pub(crate) fn retire_exits_due(
        &mut self,
        consumer_now: usize,
        producer_now: usize,
        budget: usize,
        final_drain: bool,
    ) -> std::collections::BTreeSet<ProcessKey> {
        self.history
            .retire_exits_due(consumer_now, producer_now, budget, final_drain)
    }
    /// `(tie_skipped, unmatched, reopened, late)` exit gap counters,
    /// for the A0 sampler.
    pub(crate) fn exit_gap_counts(&self) -> (u64, u64, u64, u64) {
        self.history.exit_gap_counts()
    }
    /// `(tie_skipped, unmatched, reopened, late)` exit gap counters.
    #[cfg(test)]
    pub(crate) fn exit_counters_for_test(&self) -> (u64, u64, u64, u64) {
        self.exit_gap_counts()
    }
    /// Pending (transferred, not yet retired) exit taps, for the A0 sampler.
    pub(crate) fn pending_exit_taps(&self) -> usize {
        self.history.pending_exit_taps()
    }
    /// Late-event re-arms not yet converted to synthetic exits.
    pub(crate) fn pending_exit_marks(&self) -> usize {
        self.history.pending_exit_marks()
    }
    /// Pending (transferred, not yet retired) exit taps.
    #[cfg(test)]
    pub(crate) fn pending_exit_taps_for_test(&self) -> usize {
        self.pending_exit_taps()
    }
    pub(crate) fn history_call(&mut self, key: ProcessKey) {
        self.history.mark_call(key);
    }
    /// A CALL of `pid` the history registry refused: that pid's exit
    /// call tally reads unknown.
    pub(crate) fn note_unadmitted_call(&mut self, pid: u32) {
        self.history.note_unadmitted_call(pid);
    }
    /// Exit call tallies emitted since the last take (see
    /// [`crate::history::ExitCallTally`]).
    pub(crate) fn take_exit_call_tallies(&mut self) -> Vec<crate::history::ExitCallTally> {
        self.history.take_exit_call_tallies()
    }
    pub(crate) fn history_root(&mut self, key: ProcessKey, affiliation: u64) {
        self.history.mark_root(key, affiliation);
    }
    pub(crate) fn check_root_event(&self, domain: u64, affiliation: u64) -> anyhow::Result<()> {
        self.history.check_root(domain, affiliation)
    }
    pub(crate) fn complete_root(
        &mut self,
        tail: &crate::events::ConsumedOriginalRootTail,
    ) -> anyhow::Result<Vec<ProcessKey>> {
        self.history.complete_root(tail)
    }
    pub(crate) fn history_birth(&mut self, parent: ProcessKey, child: ProcessKey) -> bool {
        self.history.birth(parent, child)
    }
    #[cfg(test)]
    pub(crate) fn confirm_history_retirement(&mut self, key: ProcessKey) -> Option<ProcessKey> {
        self.history.confirm_retirement(key)
    }

    #[cfg(test)]
    pub fn identify(&mut self, pid: u32) -> Identified {
        self.sequence = self.sequence.wrapping_add(1);
        if let Some(record) = self.records.get_mut(&pid) {
            let alive = match &record.mode {
                Mode::PidFd(fd) => !pidfd_ready(fd).unwrap_or(false),
                Mode::ProcStat => process_start_time(pid).ok() == record.start_time,
                Mode::Untracked => true,
            };
            if alive {
                record.last_seen = self.sequence;
                return Identified {
                    key: record.key,
                    retired: None,
                };
            }
        }

        let mut retired = self.records.remove(&pid).map(|record| record.key);
        if self.records.len() >= self.process_limit
            && let Some(evicted) = self.least_recent_pid()
        {
            let key = self.records.remove(&evicted).unwrap().key;
            retired = retired.or(Some(key));
            self.evidence.evictions = self.evidence.evictions.saturating_add(1);
        }

        self.make_pidfd_room();
        let start_time = process_start_time(pid).ok();
        let mode = if self.pidfd_count() < self.pidfd_limit {
            match pidfd_open(pid) {
                Ok(fd) => Mode::PidFd(fd),
                Err(_) if start_time.is_some() => {
                    self.evidence.fallbacks = self.evidence.fallbacks.saturating_add(1);
                    Mode::ProcStat
                }
                Err(_) => {
                    self.evidence.failures = self.evidence.failures.saturating_add(1);
                    Mode::Untracked
                }
            }
        } else if start_time.is_some() {
            self.evidence.fallbacks = self.evidence.fallbacks.saturating_add(1);
            Mode::ProcStat
        } else {
            self.evidence.failures = self.evidence.failures.saturating_add(1);
            Mode::Untracked
        };
        let generation = start_time.unwrap_or((1u64 << 63) | self.sequence);
        let key = ProcessKey {
            pid,
            generation,
            domain: 0,
            exec_id: 0,
        };
        self.records.insert(
            pid,
            Record {
                key,
                start_time,
                last_seen: self.sequence,
                mode,
            },
        );
        Identified { key, retired }
    }

    #[cfg(test)]
    pub fn poll_exited(&mut self) -> Vec<ProcessKey> {
        let dead: Vec<u32> = self
            .records
            .iter()
            .filter_map(|(pid, record)| {
                let dead = match &record.mode {
                    Mode::PidFd(fd) => pidfd_ready(fd).unwrap_or(false),
                    Mode::ProcStat => process_start_time(*pid).ok() != record.start_time,
                    Mode::Untracked => false,
                };
                dead.then_some(*pid)
            })
            .collect();
        dead.into_iter()
            .filter_map(|pid| self.records.remove(&pid).map(|r| r.key))
            .collect()
    }

    pub fn evidence(&self) -> TrackingEvidence {
        self.evidence
    }

    /// A0 lens (R9): admitted task cookies ever, via the registry.
    pub(crate) fn memory_tasks_row(&self) -> crate::memory_counters::CounterRow {
        self.history.memory_tasks_row()
    }

    #[cfg(test)]
    fn make_pidfd_room(&mut self) {
        if self.pidfd_count() < self.pidfd_limit || self.pidfd_limit == 0 {
            return;
        }
        let candidate = self
            .records
            .iter()
            .filter(|(_, record)| matches!(record.mode, Mode::PidFd(_)))
            .min_by_key(|(_, record)| record.last_seen)
            .map(|(pid, _)| *pid);
        if let Some(pid) = candidate {
            let record = self.records.get_mut(&pid).unwrap();
            if record.start_time.is_some() {
                record.mode = Mode::ProcStat;
                self.evidence.fallbacks = self.evidence.fallbacks.saturating_add(1);
            }
        }
    }

    #[cfg(test)]
    fn pidfd_count(&self) -> usize {
        self.records
            .values()
            .filter(|record| matches!(record.mode, Mode::PidFd(_)))
            .count()
    }

    #[cfg(test)]
    fn least_recent_pid(&self) -> Option<u32> {
        self.records
            .iter()
            .min_by_key(|(_, record)| record.last_seen)
            .map(|(pid, _)| *pid)
    }
}

#[cfg(test)]
impl Default for Tracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Capture-local process-generation identity. It is deliberately unrelated to the
/// numeric PID and is never serialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessViewId(pub u32);

/// Identity of the mount namespace in which one process view was scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MountNamespaceId {
    pub device: u64,
    pub inode: u64,
}

pub(crate) fn mount_namespace_id(pid: u32) -> Result<MountNamespaceId, String> {
    mount_namespace_id_io(pid).map_err(|error| {
        if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
            crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
        }
        format!("cannot identify process mount namespace: {error}")
    })
}

fn mount_namespace_id_io(pid: u32) -> io::Result<MountNamespaceId> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = std::fs::metadata(format!("/proc/{pid}/ns/mnt"))?;
    Ok(MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn ensure_same_mount_namespace(
    retained: MountNamespaceId,
    current: MountNamespaceId,
) -> Result<(), String> {
    if current == retained {
        Ok(())
    } else {
        Err("process mount namespace changed during discovery".into())
    }
}

/// The loading process's pinned identity for one loader mount-table
/// lookup: the pid the event pidfd named while it provably still lived,
/// its `/proc` start time (clock ticks since boot, unique per process
/// incarnation), and its mount namespace. The drain captures this from
/// its event-owned pidfd; staging re-proves it before and after reading
/// the loader's mount table, and refuses on any mismatch instead of
/// consulting a table that no longer belongs to the loader. Carried by
/// value — unlike [`PidPin`] it holds no descriptor, so queued
/// candidates pin an incarnation without spending file descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoaderPid {
    pid: u32,
    start_time: u64,
    mount_namespace: MountNamespaceId,
}

/// Why a [`LoaderPid`] no longer binds its lookup: the process exited
/// or its pid was reused (the start time differs or is unreadable), or
/// it moved to another mount namespace. Callers refuse with the
/// existing named gap either way; the kinds exist so tests prove each
/// trigger refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoaderPidMismatch {
    ExitedOrReused,
    NamespaceChanged,
}

impl LoaderPid {
    pub(crate) fn new(pid: u32, start_time: u64, mount_namespace: MountNamespaceId) -> Self {
        Self {
            pid,
            start_time,
            mount_namespace,
        }
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Re-proves the pinned incarnation right now: the pid's current
    /// start time and mount namespace must both still match what the
    /// drain captured. Any read failure — including the process being
    /// gone — is a mismatch: doubt refuses, never consults.
    pub(crate) fn verify(&self) -> Result<(), LoaderPidMismatch> {
        let current_start = process_start_time(self.pid).ok();
        if current_start != Some(self.start_time) {
            return Err(LoaderPidMismatch::ExitedOrReused);
        }
        let current_namespace = mount_namespace_id(self.pid).ok();
        if current_namespace != Some(self.mount_namespace) {
            return Err(LoaderPidMismatch::NamespaceChanged);
        }
        Ok(())
    }

    /// Pins one pid's claimed incarnation for tests, without pidfd
    /// bracketing (the test, not the drain, vouches for the pid).
    #[cfg(test)]
    pub(crate) fn for_test(pid: u32, start_time: u64, mount_namespace: MountNamespaceId) -> Self {
        Self::new(pid, start_time, mount_namespace)
    }

    /// The current test process's live pin. `None` when its proof reads
    /// fail — the test then cannot run.
    #[cfg(test)]
    pub(crate) fn for_self_for_test() -> Option<Self> {
        let pid = std::process::id();
        Some(Self::new(
            pid,
            process_start_time(pid).ok()?,
            mount_namespace_id(pid).ok()?,
        ))
    }

    /// A pin for an unallocated pid: every proof read fails, so
    /// verification always refuses.
    #[cfg(test)]
    pub(crate) fn dead_for_test(pid: u32) -> Self {
        Self::new(
            pid,
            0,
            MountNamespaceId {
                device: 0,
                inode: 0,
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn start_time_for_test(&self) -> u64 {
        self.start_time
    }

    #[cfg(test)]
    pub(crate) fn mount_namespace_for_test(&self) -> MountNamespaceId {
        self.mount_namespace
    }
}

#[cfg(test)]
thread_local! {
    static MOUNTINFO_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static MOUNTINFO_DISCARDS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many parked mount-table reads this thread discarded because the
/// mount namespace changed before they completed (resume seam).
#[cfg(test)]
pub(crate) fn mountinfo_discards_for_test() -> u64 {
    MOUNTINFO_DISCARDS.with(std::cell::Cell::get)
}

/// A resumable mount-table read parked at a pass's per-object leg (INV-2:
/// bounded per pass, resumed next pass). The open table fd is the resume
/// point (its file position) and the generation witness (`POLLPRI` once the
/// namespace's mount table changed after the open); `progress` holds the
/// bytes read so far. A changed generation discards the bytes: two
/// generations are never spliced into one table.
pub(crate) struct ParkedMountTable {
    file: std::fs::File,
    progress: MountinfoProgress,
    /// The held bytes' charge in the granting owner's pool, released with
    /// the slot (resume, discard or view drop).
    _lease: ResourceLease,
}

/// What one parked slot charges its owner's pool: the held table buffer,
/// the slot itself and the allocation padding. The open table fd is held
/// too; it counts against the capture's file-descriptor reserve, which
/// samples every open fd of the observer each tick.
fn parked_mount_table_charge(progress: &MountinfoProgress) -> usize {
    progress
        .held_bytes()
        .saturating_add(std::mem::size_of::<ParkedMountTable>())
        .saturating_add(OWNED_ALLOCATION_PADDING)
}

/// Parks one mount-table read in `slot`, charged to `parking`. A refused
/// reservation discards the read with a named gap instead of holding it
/// unpaid: the next pass restarts from byte zero.
fn park_mount_table(
    slot: &mut Option<ParkedMountTable>,
    parking: &SemanticResourceReserver,
    file: std::fs::File,
    progress: MountinfoProgress,
) -> Result<(), String> {
    match parking.reserve(parked_mount_table_charge(&progress)) {
        Ok(lease) => {
            *slot = Some(ParkedMountTable {
                file,
                progress,
                _lease: lease,
            });
            Ok(())
        }
        Err(_) => {
            #[cfg(test)]
            MOUNTINFO_DISCARDS.with(|discards| discards.set(discards.get() + 1));
            Err(format!(
                "{} ({} bytes read so far)",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
                progress.bytes_read()
            ))
        }
    }
}

/// Reads one retained view's mount table through its parked slot: resumes a
/// parked read when its generation is unchanged (discarding and restarting
/// it otherwise), parks again at this pass's per-object leg, and returns the
/// open fd with the complete table once EOF proves it.
///
/// Parking needs the owner's grant (`parking`): only an owner that keeps
/// the view across passes grants it, and every parked slot is charged to
/// that owner's pool. Without a grant the read is one-shot within the
/// per-object leg and refuses past it with its own reason, so a view that
/// is reopened every pass never promises a resume that cannot come.
fn read_view_mountinfo_resumable(
    pid: u32,
    parked: &std::sync::Mutex<Option<ParkedMountTable>>,
    parking: Option<&SemanticResourceReserver>,
    changed: fn(&std::fs::File) -> bool,
    budget: &mut CaptureWorkBudget,
    open: impl FnOnce() -> io::Result<std::fs::File>,
) -> Result<(std::fs::File, String), String> {
    let Some(parking) = parking else {
        return read_view_mountinfo(pid, budget, open);
    };
    let reason = |detail: &str| crate::discovery::scan::mount_table_read_reason(pid, detail);
    let mut slot = parked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let resumed = match slot.take() {
        Some(parked) if !changed(&parked.file) => Some(parked),
        Some(_) => {
            #[cfg(test)]
            MOUNTINFO_DISCARDS.with(|discards| discards.set(discards.get() + 1));
            None
        }
        None => None,
    };
    let (table, mut progress, was_resumed) = match resumed {
        Some(parked) => (parked.file, parked.progress, true),
        None => {
            let table =
                open().map_err(|error| format!("cannot open pid {pid}'s mount table: {error}"))?;
            #[cfg(test)]
            MOUNTINFO_READS.with(|reads| reads.set(reads.get() + 1));
            (table, MountinfoProgress::default(), false)
        }
    };
    match read_mountinfo_resumable(&table, budget, &mut progress).map_err(|error| reason(&error))? {
        MountinfoStep::Complete(text) => {
            // A resumed table spans passes: prove its generation held up to
            // EOF, or discard it rather than splice two generations.
            if was_resumed && changed(&table) {
                #[cfg(test)]
                MOUNTINFO_DISCARDS.with(|discards| discards.set(discards.get() + 1));
                return Err(reason(
                    crate::discovery::scan::MOUNTINFO_GENERATION_CHANGED_REASON,
                ));
            }
            Ok((table, text))
        }
        MountinfoStep::LegReached => {
            // Count the parked work: the gap names the bytes read so far,
            // and the remainder after them is the next pass's.
            let parked_bytes = progress.bytes_read();
            park_mount_table(&mut slot, parking, table, progress)
                .map_err(|error| reason(&error))?;
            Err(reason(&format!(
                "{} ({parked_bytes} bytes read so far)",
                crate::discovery::scan::MOUNTINFO_RESUME_REASON
            )))
        }
        MountinfoStep::Stopped(stop) => {
            // A healable budget stop (deadline, I/O or work ceiling) keeps
            // the progress: re-park it under the same generation witness,
            // so the next pass resumes instead of restarting from byte
            // zero. The stop's own reason stays the gap text, so callers
            // keep classifying it as the budget wait it is.
            park_mount_table(&mut slot, parking, table, progress)
                .map_err(|error| reason(&error))?;
            Err(reason(&stop))
        }
    }
}

/// How many `/proc/<pid>/mountinfo` tables this thread has read through a
/// retained process view (H-3 seam).
#[cfg(test)]
pub(crate) fn mountinfo_reads_for_test() -> u64 {
    MOUNTINFO_READS.with(std::cell::Cell::get)
}

/// Opens and reads one retained view's mount table, charged to `budget`. The
/// table fd is returned open: it stays pollable for later changes.
pub(crate) fn read_view_mountinfo(
    pid: u32,
    budget: &mut CaptureWorkBudget,
    open: impl FnOnce() -> io::Result<std::fs::File>,
) -> Result<(std::fs::File, String), String> {
    let table = open().map_err(|error| format!("cannot open pid {pid}'s mount table: {error}"))?;
    #[cfg(test)]
    MOUNTINFO_READS.with(|reads| reads.set(reads.get() + 1));
    let text = read_mountinfo(&table, budget)
        .map_err(|error| crate::discovery::scan::mount_table_read_reason(pid, &error))?;
    Ok((table, text))
}

/// Whether the mount namespace behind an open `/proc/<pid>/mountinfo` changed
/// since the fd was opened or last polled: the kernel reports
/// `POLLPRI|POLLERR` exactly then (proc(5), `mounts_poll`). A failed poll
/// counts as a change.
fn mount_table_changed(table: &std::fs::File) -> bool {
    let mut poll = libc::pollfd {
        fd: table.as_raw_fd(),
        events: libc::POLLPRI,
        revents: 0,
    };
    // SAFETY: one valid pollfd for an fd this function borrows, zero timeout.
    let ready = unsafe { libc::poll(&mut poll, 1, 0) };
    ready != 0 || poll.revents & (libc::POLLPRI | libc::POLLERR | libc::POLLNVAL) != 0
}

/// Reports whether this process's mount table changed after it was created,
/// so a test counting mount-table reads can tell a real change (which must be
/// read again) from a redundant read.
#[cfg(test)]
pub(crate) struct MountChangeWitness(std::fs::File);

#[cfg(test)]
impl MountChangeWitness {
    pub(crate) fn new() -> Self {
        Self(std::fs::File::open("/proc/self/mountinfo").unwrap())
    }

    pub(crate) fn changed(&self) -> bool {
        mount_table_changed(&self.0)
    }
}

/// One retained view's mount table, read once and reused for as long as the
/// kernel reports its mount namespace unchanged (H-3). A scan used to read
/// and parse `/proc/<pid>/mountinfo` once per mapped object.
///
/// Reuse is exact, not a heuristic: the table fd stays open, and
/// `/proc/<pid>/mountinfo` reports `POLLPRI` once the namespace's mount table
/// changes after the fd was opened or last polled (proc(5); the kernel's
/// `mounts_poll`). Every use first proves "unchanged since read" with a
/// zero-timeout poll, after the object was opened, so the answer is as fresh
/// as a table read after the open — the property `open_then_mountinfo`
/// exists for. Any change, or a failed poll, reads the table again. One
/// cache serves one view: another view, or a view of another pid, reads its
/// own table.
pub(crate) struct MountTableCache {
    table: Option<CachedMountTable>,
    changed: fn(&std::fs::File) -> bool,
}

struct CachedMountTable {
    owner: (ProcessViewId, u32),
    file: std::fs::File,
    text: String,
}

impl Default for MountTableCache {
    fn default() -> Self {
        Self {
            table: None,
            changed: mount_table_changed,
        }
    }
}

impl MountTableCache {
    /// A cache whose change detector is `changed` instead of `poll(2)`.
    #[cfg(test)]
    pub(crate) fn with_change_detector_for_test(changed: fn(&std::fs::File) -> bool) -> Self {
        Self {
            table: None,
            changed,
        }
    }

    /// Forgets the table, so the next use reads a fresh one.
    pub(crate) fn invalidate(&mut self) {
        self.table = None;
    }

    fn refresh(
        &mut self,
        owner: (ProcessViewId, u32),
        parked: &std::sync::Mutex<Option<ParkedMountTable>>,
        parking: Option<&SemanticResourceReserver>,
        budget: &mut CaptureWorkBudget,
        open: impl FnOnce() -> io::Result<std::fs::File>,
    ) -> Result<(), String> {
        if let Some(table) = &self.table
            && table.owner == owner
            && !(self.changed)(&table.file)
        {
            return Ok(());
        }
        self.table = None;
        let (file, text) =
            read_view_mountinfo_resumable(owner.1, parked, parking, self.changed, budget, open)?;
        self.table = Some(CachedMountTable { owner, file, text });
        Ok(())
    }

    fn text(&self) -> &str {
        self.table.as_ref().map_or("", |table| table.text.as_str())
    }
}

fn open_then_mountinfo_checked<T, M>(
    mut ensure_retained: impl FnMut() -> Result<(), String>,
    open: impl FnOnce() -> Result<T, String>,
    read_mountinfo: impl FnOnce() -> Result<M, String>,
) -> Result<(T, M), String> {
    ensure_retained()?;
    let opened = open()?;
    ensure_retained()?;
    let mountinfo = read_mountinfo()?;
    ensure_retained()?;
    Ok((opened, mountinfo))
}

fn run_while_same_with<T>(
    mut still_the_same: impl FnMut() -> bool,
    action: impl FnOnce() -> T,
) -> Result<T, String> {
    if !still_the_same() {
        return Err("process generation changed before target access".into());
    }
    let result = action();
    if !still_the_same() {
        return Err("process generation changed during target access".into());
    }
    Ok(result)
}

/// Allocation identity of one admitted view; carries no descriptor.
#[derive(Clone, Debug)]
pub(crate) struct ViewAdmission(std::sync::Arc<()>);
impl ViewAdmission {
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
    #[cfg(test)]
    pub(crate) fn test_new() -> Self {
        Self(std::sync::Arc::new(()))
    }
}

/// One accepted process generation and its filesystem view. Task 4 uses the pin
/// through scan/open/hash; the later lifecycle task can retain this value and recheck
/// it before subtracting this view's claims.
pub struct ProcessView {
    admission: ViewAdmission,
    id: ProcessViewId,
    mount_namespace: MountNamespaceId,
    pin: Arc<PidPin>,
    admitted_ns: u64,
    cold_filesystem_observed: std::sync::atomic::AtomicBool,
    /// This view's mount-table read parked at a pass's per-object leg, if
    /// any: the next pass's cached read resumes it (one slot per view).
    parked_mount_table: std::sync::Mutex<Option<ParkedMountTable>>,
    /// The owner's parking grant: set once by an owner that keeps this
    /// view across passes, with the pool every parked slot is charged to.
    /// Unset, the view's mount-table reads are one-shot.
    mount_table_parking: std::sync::OnceLock<SemanticResourceReserver>,
    /// The executable path sampled from `/proc/<pid>/exe` (readlink plus
    /// stat) at each memory scan start of a live group (never at
    /// admission, never in metrics captures)
    /// (allowlist-v3, "Processes that exited during their memory
    /// re-scan"): `None` until sampled, `Some(None)` when no read ever
    /// succeeded. A failed later read keeps the earlier path.
    sampled_exe: std::sync::Mutex<Option<Option<String>>>,
}

#[cfg(test)]
#[path = "process/cold_view_tests.rs"]
pub(crate) mod cold_view_tests;

fn validated_with_admission_time<T>(
    validate: impl FnOnce() -> Result<T, String>,
    now_ns: impl FnOnce() -> Option<u64>,
) -> Result<(T, u64), String> {
    let retained = validate()?;
    let admitted_ns =
        now_ns().ok_or_else(|| "cannot read monotonic process-view admission time".to_string())?;
    Ok((retained, admitted_ns))
}

impl ProcessView {
    pub fn open(id: ProcessViewId, pid: u32) -> Result<Self, String> {
        Self::open_with_budget(id, pid, &mut CaptureWorkBudget::default())
    }

    /// Whether this view's generation pin holds an original pidfd (cheap
    /// field read, no probe): callers use it to price a liveness probe
    /// before issuing it — one unit for a pidfd poll, worst-case five
    /// for a fallback `/proc` start-time proof (see
    /// `metered_pid_generation`).
    pub(crate) fn uses_pidfd_pin(&self) -> bool {
        self.pin.has_pidfd()
    }

    /// Tests only: re-pin this view to a claimed start time with no
    /// pidfd, staging a generation change (pid reuse) on a live pid.
    #[cfg(test)]
    pub(crate) fn restage_start_time_for_test(&mut self, start_time: u64) {
        self.pin = Arc::new(PidPin {
            pid: self.pin.pid,
            pidfd: None,
            start_time: Some(start_time),
            shared_charge: None,
        });
    }

    /// Original leader metadata only, for native-owner custody before an
    /// Inventory scan window exists. This never starts a cold task census or
    /// allocates a default discovery allowance. Cold discovery requires the
    /// separate constructor with its caller's actual budget.
    pub(crate) fn open_warm_only(id: ProcessViewId, pid: u32) -> Result<Self, String> {
        Self::open_with_filesystem(id, pid, |pin| {
            mount_namespace_id(pin.pid())
                .map(|namespace| (namespace, false))
                .map_err(|error| {
                    format!(
                        "warm-only process view lacks original leader filesystem metadata: \
                         {error}; cold filesystem proof requires an active capture allowance"
                    )
                })
        })
    }

    pub(crate) fn open_with_budget(
        id: ProcessViewId,
        pid: u32,
        work: &mut CaptureWorkBudget,
    ) -> Result<Self, String> {
        if let Some(reason) = work.check_deadline_now() {
            return Err(reason.into());
        }
        work.spend(1).map_err(str::to_owned)?;
        Self::open_with_filesystem(id, pid, |pin| {
            let filesystem = ViewFilesystem::open(pin, work)?;
            filesystem.validate(work)?;
            Ok((filesystem.namespace(), filesystem.is_cold()))
        })
    }

    fn open_with_filesystem(
        id: ProcessViewId,
        pid: u32,
        identify: impl FnOnce(&PidPin) -> Result<(MountNamespaceId, bool), String>,
    ) -> Result<Self, String> {
        let ((pin, mount_namespace, cold_filesystem), admitted_ns) = validated_with_admission_time(
            || {
                let pin = PidPin::open(pid)?;
                let (mount_namespace, cold_filesystem) = identify(&pin)?;
                if pin.original_exited()? {
                    return Err(format!(
                        "pid {pid} exited while its mount namespace was identified"
                    ));
                }
                Ok((pin, mount_namespace, cold_filesystem))
            },
            crate::attach::monotonic_ns,
        )?;
        Ok(Self {
            admission: ViewAdmission(std::sync::Arc::new(())),
            id,
            mount_namespace,
            // The already opened pin moves into its shared allocation
            // exactly once: no PID reopen, no duplicate pidfd.
            pin: Arc::new(pin),
            admitted_ns,
            cold_filesystem_observed: std::sync::atomic::AtomicBool::new(cold_filesystem),
            parked_mount_table: std::sync::Mutex::new(None),
            mount_table_parking: std::sync::OnceLock::new(),
            sampled_exe: std::sync::Mutex::new(None),
        })
    }

    /// Samples the executable path of this live view: one readlink plus
    /// stat of `/proc/<pid>/exe`, kept only when the view's generation
    /// still holds after the read. The engine calls it at a scan's start
    /// and never once the group is in its final exit.
    pub(crate) fn sample_exe(&self) {
        self.sample_exe_with(|pid| {
            crate::discovery::caller_registry::read_exe_identity(pid).and_then(|exe| exe.path)
        });
    }

    /// [`Self::sample_exe`] over the given exe reader (the seam tests use
    /// to stand in for a pid reused between the pin and the read).
    pub(crate) fn sample_exe_with(&self, read: impl FnOnce(u32) -> Option<String>) {
        let path = read(self.pid()).filter(|_| self.still_the_same());
        let mut sampled = self
            .sampled_exe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (path, sampled.as_ref()) {
            (Some(path), _) => *sampled = Some(Some(path)),
            (None, None) => *sampled = Some(None),
            (None, Some(_)) => {}
        }
    }

    /// The executable path retained by [`Self::sample_exe`]: `None` when
    /// never sampled, `Some(None)` when every read failed.
    pub(crate) fn sampled_exe(&self) -> Option<Option<String>> {
        self.sampled_exe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Grants this view's mount-table reads the right to park across
    /// passes, charged to `pool` (the owner keeps the view across passes).
    /// The first grant stands; a later one is ignored.
    pub(crate) fn grant_mount_table_parking(&self, pool: SemanticResourceReserver) {
        let _ = self.mount_table_parking.set(pool);
    }

    /// Whether an owner granted this view mount-table parking: only a
    /// view kept across passes holds the grant, and only a granted view
    /// may retain a parked fd. The pin loop projects one fd of headroom
    /// for the park a granted view may hold.
    pub(crate) fn mount_table_parking_granted(&self) -> bool {
        self.mount_table_parking.get().is_some()
    }

    /// Whether this view currently holds a parked mount-table read: its
    /// open table fd plus the progress beside it, bytes charged to the
    /// granting owner's pool. The engine debits a newly parked fd to the
    /// tick's fd reserve after the scan.
    pub(crate) fn has_parked_mount_table(&self) -> bool {
        self.parked_mount_table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Bytes of this view's parked mount-table read, if one is parked.
    #[cfg(test)]
    pub(crate) fn parked_mount_table_bytes_for_test(&self) -> Option<u64> {
        self.parked_mount_table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|parked| parked.progress.bytes_read())
    }

    pub(crate) fn retained_pin(&self) -> &PidPin {
        &self.pin
    }

    /// The view's original pin allocation, shared without another open or
    /// FD: repeated identity queries borrow this same allocation. It rides
    /// the view's own bounded custody (one view per retained owner, paid
    /// by the view's opening budget); there is no fresh budget and no
    /// long-lived observation cache.
    pub(crate) fn retained_pin_arc(&self) -> &Arc<PidPin> {
        &self.pin
    }
    pub(crate) fn view_admission(&self) -> ViewAdmission {
        self.admission.clone()
    }

    pub fn id(&self) -> ProcessViewId {
        self.id
    }

    pub fn pid(&self) -> u32 {
        self.pin.pid()
    }

    pub fn mount_namespace(&self) -> MountNamespaceId {
        self.mount_namespace
    }

    #[cfg(test)]
    pub(crate) fn first_use_birth_ticks(&self) -> Option<u64> {
        self.pin.start_time
    }

    pub(crate) fn admitted_ns(&self) -> u64 {
        self.admitted_ns
    }

    /// The `/proc` start time the view's pin retained (clock ticks since
    /// boot), `None` when it was unreadable: the generation a projection
    /// joins against the caller incarnation.
    pub(crate) fn start_time(&self) -> Option<u64> {
        self.pin.start_time()
    }

    pub(crate) fn matches_lifecycle_event(&self, pid: u32, hook_ts_ns: u64) -> bool {
        self.pid() == pid && hook_ts_ns >= self.admitted_ns
    }

    pub fn still_the_same(&self) -> bool {
        self.pin.still_the_same()
    }

    /// Tri-state generation sameness of this view's original process (see
    /// [`PidPin::generation_sameness`]): authority re-proof's generation
    /// check, where `Unknown` fails per-process instead of mismatching.
    pub(crate) fn generation_sameness(&self) -> GenerationProof {
        self.pin.generation_sameness()
    }

    pub(crate) fn original_exited(&self) -> Result<bool, String> {
        self.pin.original_exited()
    }

    /// One metered generation probe of this view's original process (see
    /// [`PidPin::metered_generation`]).
    pub(crate) fn metered_generation(
        &self,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<GenerationProof> {
        self.pin.metered_generation(admit)
    }

    pub(crate) fn original_generation_state(&self) -> Result<OriginalGenerationState, String> {
        self.pin.original_generation_state()
    }

    /// Whether this view already crossed into the cold retained-member
    /// filesystem proof (its leader exited).
    pub(crate) fn cold_filesystem_observed(&self) -> bool {
        self.cold_filesystem_observed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The closing generation proof of a warm view through the metered
    /// primitives: one `stat` of the mount-namespace link (compared with
    /// the namespace retained at admission), then one generation probe
    /// ([`Self::metered_generation`]), so the namespace read is proven to
    /// be the original process's. Each native call is one admitted unit
    /// and none retries. `None` is a refused admission.
    pub(crate) fn metered_closing_proof(
        &self,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<ClosingProof> {
        let namespace = match metered_io::stat_path(&format!("/proc/{}/ns/mnt", self.pid()), admit)?
        {
            Ok(stat) => MountNamespaceId {
                device: stat.st_dev,
                inode: stat.st_ino,
            },
            Err(error) if error.entry_absent() => return Some(ClosingProof::ColdTransition),
            Err(error) => {
                if error.denied() {
                    crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
                }
                return Some(ClosingProof::Failed(format!(
                    "cannot identify process mount namespace: {error}"
                )));
            }
        };
        if let Err(reason) = ensure_same_mount_namespace(self.mount_namespace, namespace) {
            return Some(ClosingProof::Failed(reason));
        }
        Some(match self.metered_generation(admit)? {
            GenerationProof::Current => ClosingProof::Current,
            GenerationProof::Changed => {
                ClosingProof::Failed("original process exited during filesystem access".into())
            }
            GenerationProof::Unknown => ClosingProof::Failed(
                "cannot prove the original process generation during filesystem access".into(),
            ),
        })
    }

    /// The closing proof of a view whose leader exited (now or earlier):
    /// cold retained-member custody only, which requires the original
    /// leader at Z and every member live, with the retained namespace and
    /// one shared root, through the metered primitives (one admitted unit
    /// per native call, see
    /// [`view_filesystem::metered_cold_closing_proof`]). It never takes the
    /// warm leader route, so a hidden namespace link on a live leader
    /// fails closed. `None` is a refused admission.
    pub(crate) fn cold_closing_proof(
        &self,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<Result<(), String>> {
        view_filesystem::metered_cold_closing_proof(&self.pin, self.mount_namespace, admit, || {
            self.cold_filesystem_observed
                .store(true, std::sync::atomic::Ordering::Release)
        })
    }

    /// Whether this view's original thread group has exited or can never
    /// run user code again (see `PidPin::final_exit_in_progress`).
    pub(crate) fn final_exit_in_progress(&self) -> bool {
        self.final_exit_in_progress_within(
            &mut leader_exit::LeaderExitReadBudget::for_final_exit_proof(),
        )
    }

    /// [`Self::final_exit_in_progress`] charged to a caller-owned budget.
    pub(crate) fn final_exit_in_progress_within(
        &self,
        work: &mut leader_exit::LeaderExitReadBudget,
    ) -> bool {
        self.pin.final_exit_in_progress(work)
    }

    pub(crate) fn run_while_same<T>(&self, action: impl FnOnce() -> T) -> Result<T, String> {
        run_while_same_with(|| self.still_the_same(), action)
    }

    fn filesystem(&self, work: &mut CaptureWorkBudget) -> Result<ViewFilesystem<'_>, String> {
        let filesystem = ViewFilesystem::open_for_view(
            &self.pin,
            self.cold_filesystem_observed
                .load(std::sync::atomic::Ordering::Acquire),
            work,
            || {
                self.cold_filesystem_observed
                    .store(true, std::sync::atomic::Ordering::Release)
            },
        )?;
        if filesystem.is_cold() {
            self.cold_filesystem_observed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(filesystem)
    }

    fn ensure_filesystem(
        &self,
        filesystem: &ViewFilesystem<'_>,
        work: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        if self
            .cold_filesystem_observed
            .load(std::sync::atomic::Ordering::Acquire)
            && !filesystem.is_cold()
        {
            return Err(
                "a retained view crossed leader exit and requires fresh member custody".into(),
            );
        }
        ensure_same_mount_namespace(self.mount_namespace, filesystem.namespace())?;
        filesystem.validate(work)
    }

    pub(crate) fn with_filesystem<T>(
        &self,
        work: &mut CaptureWorkBudget,
        action: impl FnOnce(&ViewFilesystem<'_>, &mut CaptureWorkBudget) -> Result<T, String>,
    ) -> Result<T, String> {
        let filesystem = self.filesystem(work)?;
        self.ensure_filesystem(&filesystem, work)?;
        let outcome = action(&filesystem, work);
        self.ensure_filesystem(&filesystem, work)?;
        outcome
    }

    /// Opens one object through this retained process view before reading the
    /// matching mount table. The fd keeps its mount alive while its exact `mnt_id`
    /// is resolved, and both process generation and mount namespace are rechecked.
    pub(crate) fn open_then_mountinfo<T>(
        &self,
        open: impl FnOnce(&ViewFilesystem<'_>) -> Result<T, String>,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(T, String), String> {
        let filesystem = self.filesystem(budget)?;
        let work = std::cell::RefCell::new(budget);
        open_then_mountinfo_checked(
            || self.ensure_filesystem(&filesystem, &mut work.borrow_mut()),
            || open(&filesystem),
            || {
                read_view_mountinfo(self.pid(), &mut work.borrow_mut(), || {
                    filesystem.open_mountinfo()
                })
                .map(|(_, text)| text)
            },
        )
    }

    /// [`Self::open_then_mountinfo`] against `mounts`, which reads this view's
    /// table once and proves it unchanged — after `open` — on every later use.
    pub(crate) fn open_then_cached_mountinfo<'c, T>(
        &self,
        open: impl FnOnce(&ViewFilesystem<'_>) -> Result<T, String>,
        mounts: &'c mut MountTableCache,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(T, &'c str), String> {
        let owner = (self.id(), self.pid());
        let filesystem = self.filesystem(budget)?;
        let work = std::cell::RefCell::new(budget);
        let (opened, ()) = open_then_mountinfo_checked(
            || self.ensure_filesystem(&filesystem, &mut work.borrow_mut()),
            || open(&filesystem),
            || {
                mounts.refresh(
                    owner,
                    &self.parked_mount_table,
                    self.mount_table_parking.get(),
                    &mut work.borrow_mut(),
                    || filesystem.open_mountinfo(),
                )
            },
        )?;
        Ok((opened, mounts.text()))
    }
}

pub fn stale_view_ids(views: &[ProcessView]) -> Vec<ProcessViewId> {
    views
        .iter()
        .filter(|view| !view.still_the_same())
        .map(ProcessView::id)
        .collect()
}

#[cfg(test)]
pub(crate) fn reused_process_view_for_test(
    id: ProcessViewId,
    pid: u32,
) -> Result<ProcessView, String> {
    let mut view = ProcessView::open(id, pid)?;
    let retained = process_start_time(pid)
        .map_err(|error| format!("cannot build reused-pid test view: {error}"))?
        .wrapping_add(1);
    view.pin = Arc::new(PidPin {
        shared_charge: None,
        pid,
        pidfd: None,
        start_time: Some(retained),
    });
    Ok(view)
}

#[cfg(test)]
pub(crate) fn unprovable_process_view_for_test(
    id: ProcessViewId,
    pid: u32,
) -> Result<ProcessView, String> {
    let mut view = ProcessView::open(id, pid)?;
    view.pin = Arc::new(PidPin {
        shared_charge: None,
        pid,
        pidfd: None,
        start_time: None,
    });
    Ok(view)
}

/// A view pinned by `/proc` start time only. An unreaped zombie still
/// matches this weak generation check; it has no original pidfd authority
/// for full-image custody or cold filesystem proof.
#[cfg(test)]
pub(crate) fn start_time_pinned_process_view_for_test(
    id: ProcessViewId,
    pid: u32,
) -> Result<ProcessView, String> {
    let mut view = ProcessView::open(id, pid)?;
    let retained = process_start_time(pid)
        .map_err(|error| format!("cannot build start-time-pinned test view: {error}"))?;
    view.pin = Arc::new(PidPin {
        shared_charge: None,
        pid,
        pidfd: None,
        start_time: Some(retained),
    });
    Ok(view)
}

/// Test-only observer for live generation probes
/// (`PidPin::generation_sameness`: one pidfd poll, or one
/// `/proc/<pid>/stat` read on the fallback pin), so twins can count the
/// probes a code path issues.
#[cfg(test)]
pub(crate) mod generation_probe_test {
    use std::cell::Cell;

    thread_local! {
        static PROBES: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) fn probe() {
        PROBES.with(|probes| probes.set(probes.get() + 1));
    }

    /// Probes issued on this thread so far.
    pub(crate) fn count() -> u64 {
        PROBES.with(Cell::get)
    }
}

/// A generation probe's verdict, metered or direct: the original
/// process is still the same, it provably exited or its pid was reused,
/// or the probe proved nothing (an error, an interrupted call, an
/// unpinned start time). Unknown never creates resume state and never
/// retires it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenerationProof {
    Current,
    Changed,
    Unknown,
}

/// A process start time read through the metered row reader: one
/// `/proc/<pid>/stat` open (with its close) and one read for the
/// single-row file. `None` is a refused admission; a missing process
/// reads `NotFound`.
pub(crate) fn metered_start_time(
    pid: u32,
    admit: &mut dyn FnMut() -> bool,
) -> Option<metered_io::Native<u64>> {
    // The whole record, parsed past the task name's closing parenthesis:
    // a task name can hold a newline, so no row reader applies.
    const MAX_STAT_BYTES: usize = 4096;
    Some(
        metered_io::read_record(&format!("/proc/{pid}/stat"), MAX_STAT_BYTES, admit)?.and_then(
            |record| {
                start_time_from_stat(&String::from_utf8_lossy(&record))
                    .map_err(metered_io::Unproven::new)
            },
        ),
    )
}

/// One metered generation verdict for `pid` against its retained start
/// time: the whole `/proc/<pid>/stat` record (open with its close, reads
/// to end of file: four units), then only on a failed read one pid probe
/// (one unit). A start time that reads equal is current and a different
/// one is a reuse; a failed read proves nothing unless the pid probe
/// proves no process holds the pid (hidepid or a namespace boundary can
/// hide a live process's stat). `None` is a refused admission.
pub(crate) fn metered_pid_generation(
    pid: u32,
    retained: u64,
    admit: &mut dyn FnMut() -> bool,
) -> Option<GenerationProof> {
    Some(match metered_start_time(pid, admit)? {
        Ok(current) if current == retained => GenerationProof::Current,
        Ok(_) => GenerationProof::Changed,
        Err(_) => match metered_io::pid_absent(pid, admit)? {
            Ok(true) => GenerationProof::Changed,
            Ok(false) | Err(_) => GenerationProof::Unknown,
        },
    })
}

/// The closing generation proof of a warm view.
#[derive(Debug)]
pub(crate) enum ClosingProof {
    /// Same mount namespace, original process current.
    Current,
    /// The namespace link is gone: the leader may have left survivors,
    /// so only the cold retained-member proof can decide.
    ColdTransition,
    /// The proof failed or proved nothing, with its reason.
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OriginalGenerationState {
    Current,
    Exited,
    Reused,
}

/// A process identity that survives PID reuse. `pidfd_open` is exact; the
/// `/proc/<pid>/stat` start time is the documented fallback where pidfds are
/// unavailable. Both already back `Tracker`; `PidPin` exposes them for the
/// discovery path, which must drop any per-pid action whose target was recycled.
pub struct PidPin {
    pid: u32,
    pidfd: Option<OwnedFd>,
    start_time: Option<u64>,
    shared_charge: Option<Arc<CustodyCharge>>,
}

/// Accounting only. The same peer follows all strong process custody and every
/// paired weak view; it cannot establish process or semantic authority.
pub(crate) struct CustodyCharge {
    _storage: ResourceLease,
}

impl CustodyCharge {
    fn arc_bytes<T>() -> Option<usize> {
        // Pinned alloc::sync::ArcInner is repr(C, align(2)), two atomic usize
        // counters then data. Match its header.extend(data).pad_to_align().
        std::alloc::Layout::new::<[std::sync::atomic::AtomicUsize; 2]>()
            .extend(std::alloc::Layout::new::<T>())
            .ok()
            .map(|(layout, _)| layout.pad_to_align().size())
    }

    pub(crate) fn requested_bytes<Pin>(inline_bytes: usize) -> Option<usize> {
        Self::arc_bytes::<Pin>()?
            .checked_add(Self::arc_bytes::<Self>()?)?
            .checked_add(2 * OWNED_ALLOCATION_PADDING)?
            .checked_add(inline_bytes)
    }

    pub(crate) fn reserve<Pin>(
        reserve: &SemanticResourceReserver,
        inline_bytes: usize,
    ) -> Result<Arc<Self>, SemanticResourceRefusal> {
        let bytes = Self::requested_bytes::<Pin>(inline_bytes).unwrap_or(usize::MAX);
        // No Arc allocation precedes this reservation.
        let storage = reserve.reserve(bytes)?;
        Ok(Arc::new(Self { _storage: storage }))
    }
}

/// A weak process identity paired with the charge for its still-live allocation.
/// Field order matters: release the Weak allocation before refunding its lease.
pub(crate) struct WeakProcessCustody {
    original: Weak<PidPin>,
    _charge: Arc<CustodyCharge>,
}

impl WeakProcessCustody {
    pub(crate) fn matches_original(&self, original: &Arc<PidPin>) -> bool {
        self.original
            .upgrade()
            .is_some_and(|held| Arc::ptr_eq(&held, original))
    }

    /// Tests-only custody over a caller-held live pin: downgrades the
    /// pin with a test-pool charge, so `matches_original` passes for
    /// that pin through the real upgrade + ptr_eq check. Reclaim-path
    /// scenes only (I4): production custody comes from acquisition.
    #[cfg(test)]
    pub(crate) fn pinned_for_test(pin: &Arc<PidPin>) -> Self {
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let charge = CustodyCharge::reserve::<PidPin>(&pool.reserver(), 0)
            .expect("the test pool charges one custody");
        Self {
            original: Arc::downgrade(pin),
            _charge: charge,
        }
    }
}

impl PidPin {
    pub(crate) fn install_shared_custody_charge(&mut self, charge: Arc<CustodyCharge>) {
        assert!(
            self.shared_charge.is_none(),
            "original custody is charged exactly once"
        );
        self.shared_charge = Some(charge);
    }

    pub(crate) fn downgrade_shared(original: &Arc<Self>) -> Option<WeakProcessCustody> {
        let charge = Arc::clone(original.shared_charge.as_ref()?);
        Some(WeakProcessCustody {
            original: Arc::downgrade(original),
            _charge: charge,
        })
    }
}

/// Acquisition seam shared by the strict proc owner and its race regressions.
fn acquire_proc_dir_with<T>(
    has_pidfd: bool,
    birth: Option<u64>,
    mut alive: impl FnMut() -> Result<bool, String>,
    open: impl FnOnce() -> Result<T, String>,
    directory_birth: impl FnOnce(&T) -> Result<u64, String>,
) -> Result<T, String> {
    if !has_pidfd {
        return Err("full-image custody requires the original pidfd".into());
    }
    let birth =
        birth.ok_or_else(|| "full-image custody requires the admission start time".to_string())?;
    if !alive()? {
        return Err("original process exited before proc acquisition".into());
    }
    let directory = open()?;
    if !alive()? {
        return Err("original process exited during proc acquisition".into());
    }
    if directory_birth(&directory)? != birth {
        return Err("proc acquisition crossed a process generation change".into());
    }
    if !alive()? {
        return Err("original process exited while proc identity was read".into());
    }
    Ok(directory)
}

/// A proc directory acquired under original-pidfd custody. It pins a struct
/// pid, not an mm: only the full-image scan brackets authorize its ranges.
pub(crate) struct ProcPin<'a> {
    pin: &'a PidPin,
    directory: OwnedFd,
}

fn relative_proc_open(directory: BorrowedFd<'_>, path: &std::ffi::CStr) -> Result<OwnedFd, String> {
    // SAFETY: live directory fd and NUL-terminated, internally selected path.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(format!(
            "opening retained proc member: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: openat returned a newly owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl PidPin {
    pub(crate) fn open_proc_dir(&self) -> Result<ProcPin<'_>, String> {
        if !crate::pidns::numbering().agrees() {
            return Err("full-image custody requires observer/proc/kernel PID agreement".into());
        }
        let path = std::ffi::CString::new(format!("/proc/{}", self.pid)).unwrap();
        let directory = acquire_proc_dir_with(
            self.pidfd.is_some(),
            self.start_time,
            || self.original_exited().map(|exited| !exited),
            || {
                // SAFETY: internally formed numeric proc path, no symlink.
                let fd = unsafe {
                    libc::open(
                        path.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                    )
                };
                if fd < 0 {
                    return Err(format!(
                        "acquiring proc directory: {}",
                        io::Error::last_os_error()
                    ));
                }
                // SAFETY: open returned a new owned directory descriptor.
                Ok(unsafe { OwnedFd::from_raw_fd(fd) })
            },
            |directory| {
                let stat = relative_proc_open(directory.as_fd(), c"stat")?;
                let text = read_stat_bytes(std::fs::File::from(stat))
                    .map_err(|error| format!("reading retained proc stat: {error}"))?;
                start_time_from_stat(&text)
                    .map_err(|error| format!("parsing retained proc stat: {error}"))
            },
        )?;
        Ok(ProcPin {
            pin: self,
            directory,
        })
    }
}

impl ProcPin<'_> {
    fn before_io(&self, deadline: std::time::Instant) -> Result<(), String> {
        if std::time::Instant::now() >= deadline {
            return Err("full-image scan deadline exhausted".into());
        }
        if self.pin.original_exited()? {
            return Err("original process exited during full-image scan".into());
        }
        Ok(())
    }

    /// One relative maps open retained to real EOF. `max_bytes` includes all
    /// maps rows, not just selected ranges; truncation never means completion.
    pub(crate) fn read_maps(
        &self,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        self.read_maps_with(deadline, max_bytes, || {})
    }

    /// The retained process's `mountinfo`, read like [`Self::read_maps`]
    /// (bounded, against the deadline, to real EOF).
    pub(crate) fn read_mountinfo(
        &self,
        deadline: std::time::Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        self.read_retained(c"mountinfo", deadline, max_bytes, || {})
    }

    fn read_maps_with(
        &self,
        deadline: std::time::Instant,
        max_bytes: usize,
        after_read: impl FnMut(),
    ) -> Result<Vec<u8>, String> {
        self.read_retained(c"maps", deadline, max_bytes, after_read)
    }

    fn read_retained(
        &self,
        name: &std::ffi::CStr,
        deadline: std::time::Instant,
        max_bytes: usize,
        mut after_read: impl FnMut(),
    ) -> Result<Vec<u8>, String> {
        use std::io::Read as _;
        if max_bytes == 0 || max_bytes > 8 * 1024 * 1024 {
            return Err(format!("invalid {} byte bound", name.to_string_lossy()));
        }
        self.before_io(deadline)?;
        let fd = relative_proc_open(self.directory.as_fd(), name)?;
        self.before_io(deadline)?;
        let mut file = std::fs::File::from(fd);
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            self.before_io(deadline)?;
            let count = file
                .read(&mut buffer)
                .map_err(|error| format!("reading retained {}: {error}", name.to_string_lossy()))?;
            after_read();
            self.before_io(deadline)?;
            if count == 0 {
                return Ok(bytes);
            }
            if count > max_bytes.saturating_sub(bytes.len()) {
                return Err(format!(
                    "retained {} exceeds its byte bound",
                    name.to_string_lossy()
                ));
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
    }

    #[cfg(test)]
    pub(crate) fn test_open_at<'a>(
        pin: &'a PidPin,
        path: &std::path::Path,
    ) -> Result<ProcPin<'a>, String> {
        let directory = acquire_proc_dir_with(
            pin.pidfd.is_some(),
            pin.start_time,
            || pin.original_exited().map(|exited| !exited),
            || {
                std::fs::File::open(path)
                    .map(OwnedFd::from)
                    .map_err(|error| error.to_string())
            },
            |directory| {
                let stat = relative_proc_open(directory.as_fd(), c"stat")?;
                let text = read_stat_bytes(std::fs::File::from(stat))
                    .map_err(|error| error.to_string())?;
                start_time_from_stat(&text).map_err(|error| error.to_string())
            },
        )?;
        Ok(ProcPin { pin, directory })
    }

    /// Opens the file one mapped range names, read-only, through its
    /// `map_files` link (the kernel follows the VMA's own file, so no
    /// pathname is re-resolved). Needs `CAP_SYS_ADMIN` (or
    /// `CAP_CHECKPOINT_RESTORE`); a refusal is returned, never retried.
    pub(crate) fn open_mapped_file(
        &self,
        start: u64,
        end: u64,
        deadline: std::time::Instant,
    ) -> Result<std::fs::File, String> {
        if start >= end || start & 4095 != 0 || end & 4095 != 0 {
            return Err("invalid mapped range".into());
        }
        self.before_io(deadline)?;
        let path = std::ffi::CString::new(format!("map_files/{start:x}-{end:x}")).unwrap();
        // SAFETY: retained directory, typed internally generated range
        // path; without O_NOFOLLOW the open follows the map_files link.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(format!(
                "opening retained mapped file: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: openat returned a newly owned fd.
        let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        self.before_io(deadline)?;
        Ok(file)
    }

    /// Typed range confirmation only; no raw descriptor or arbitrary-path API.
    pub(crate) fn mapped_file_identity(
        &self,
        start: u64,
        end: u64,
        deadline: std::time::Instant,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, String> {
        if start >= end || start & 4095 != 0 || end & 4095 != 0 {
            return Err("invalid mapped range".into());
        }
        self.before_io(deadline)?;
        let path = std::ffi::CString::new(format!("map_files/{start:x}-{end:x}")).unwrap();
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: retained directory, typed internally generated range path,
        // output buffer; flags=0 follows this procfs map_files link.
        let result = unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                path.as_ptr(),
                stat.as_mut_ptr(),
                0,
            )
        };
        if result != 0 {
            return Err(format!(
                "confirming retained mapped file: {}",
                io::Error::last_os_error()
            ));
        }
        self.before_io(deadline)?;
        // SAFETY: successful fstatat initialized the complete stat buffer.
        let stat = unsafe { stat.assume_init() };
        Ok(crate::discovery::instances::MappedFileIdentity {
            dev: stat.st_dev,
            ino: stat.st_ino,
        })
    }
}

#[cfg(test)]
mod proc_custody_tests {
    use super::acquire_proc_dir_with;
    use crate::fixture_guard::DieWithParent as _;
    use std::cell::Cell;

    #[test]
    fn pid_reuse_between_pin_and_proc_open_refuses() {
        let calls = Cell::new(0);
        let result = acquire_proc_dir_with(
            true,
            Some(11),
            || {
                calls.set(calls.get() + 1);
                Ok(calls.get() == 1)
            },
            || Ok(22),
            |directory| Ok(*directory),
        );
        assert!(result.is_err(), "replacement proc directory was accepted");
    }

    #[test]
    fn changed_admission_birth_during_proc_open_refuses() {
        let result = acquire_proc_dir_with(
            true,
            Some(11),
            || Ok(true),
            || Ok(22),
            |directory| Ok(*directory),
        );
        assert!(result.is_err(), "a changed admission birth was accepted");
    }

    #[test]
    fn strict_proc_acquisition_requires_birth_and_original_pidfd() {
        for (pidfd, birth) in [(false, Some(11)), (true, None)] {
            let result = acquire_proc_dir_with(
                pidfd,
                birth,
                || Ok(true),
                || Ok(11),
                |directory| Ok(*directory),
            );
            assert!(result.is_err());
        }
    }

    #[test]
    fn stable_proc_acquisition_keeps_directory_after_final_liveness_check() {
        let calls = Cell::new(0);
        let result = acquire_proc_dir_with(
            true,
            Some(11),
            || {
                calls.set(calls.get() + 1);
                Ok(true)
            },
            || Ok(11),
            |directory| Ok(*directory),
        );
        assert_eq!(result.unwrap(), 11);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn original_pin_death_during_actual_maps_read_refuses() {
        struct ReapOnDrop(std::process::Child);
        impl Drop for ReapOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = ReapOnDrop(
            std::process::Command::new("sleep")
                .arg("30")
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        let pin = super::PidPin::open(child.0.id()).unwrap();
        let proc = pin.open_proc_dir().unwrap();
        let mut killed = false;
        let result = proc.read_maps_with(
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            8 * 1024 * 1024,
            || {
                if !killed {
                    child.0.kill().unwrap();
                    child.0.wait().unwrap();
                    killed = true;
                }
            },
        );
        assert!(killed && result.is_err());
    }
}

impl PidPin {
    /// A second custody handle on the same pinned generation: the pidfd is
    /// duplicated (`F_DUPFD_CLOEXEC`), never reopened by PID, so it names
    /// exactly the process the original names.
    pub(crate) fn try_clone(&self) -> Result<Self, String> {
        let pidfd = match &self.pidfd {
            Some(pidfd) => Some(
                pidfd
                    .try_clone()
                    .map_err(|error| format!("duplicating the pidfd of {}: {error}", self.pid))?,
            ),
            None => None,
        };
        Ok(Self {
            pid: self.pid,
            pidfd,
            start_time: self.start_time,
            shared_charge: None,
        })
    }
}

/// The kernel's current pid ceiling: a pid above it never named a process.
/// `None` when the sysctl is unreadable — the failure text then falls back
/// to the in-range wording, which stays true either way.
fn max_pid() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/kernel/pid_max")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Explains why `pid` could not be pinned without naming the `pidfd`/`/proc`
/// plumbing: an above-maximum pid is a typo, while an in-range pid with no
/// live process either exited before attach or is an in-range typo — each
/// names the check to run next.
fn pin_failure(pid: u32) -> String {
    match max_pid() {
        Some(max) if pid > max => format!(
            "cannot pin pid {pid}: no such pid (above this host's maximum {max}); check for a typo"
        ),
        _ => format!(
            "cannot pin pid {pid}: no live process with that pid (it exited, or the pid is a typo); check with `ps -p {pid}`"
        ),
    }
}

/// A named `--pid` with no live process behind it. Every command reports
/// it as one complete stderr line with exit 1 and no added context.
/// Typed so each boundary (`run`, `inspect`, `inventory`, `main`) can
/// pass it through instead of wrapping it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingNamedProcess {
    pub pid: u32,
}

impl std::fmt::Display for MissingNamedProcess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "no process with PID {} (it exited, or the PID is mistyped)",
            self.pid
        )
    }
}

impl std::error::Error for MissingNamedProcess {}

impl PidPin {
    pub fn open(pid: u32) -> Result<Self, String> {
        let start_time = process_start_time(pid).ok();
        let pidfd = pidfd_open(pid).ok();
        if pidfd.is_none() && start_time.is_none() {
            return Err(pin_failure(pid));
        }
        // TGID-only scope: a non-leader TID view would let the exit
        // proof's kill arm report its thread gone while the group
        // lives. A pidfd proves TGID by itself (`pidfd_open` on a live
        // TID fails `ENOENT`); a fallback pin must read `Tgid == pid`.
        if pidfd.is_none() && tgid_of(pid) != Some(pid) {
            return Err(format!(
                "cannot pin pid {pid}: it names a non-leader thread, not a process \
                 (TID scope is unsupported; pass the thread-group leader)"
            ));
        }
        Ok(Self {
            pid,
            pidfd,
            start_time,
            shared_charge: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_proc_only(pid: u32) -> Self {
        Self {
            pid,
            pidfd: None,
            start_time: Some(1),
            shared_charge: None,
        }
    }

    /// Tests-only: the held pidfd's raw number, if this pin holds one.
    /// The terminal-close twins prove real last-owner FD liveness with
    /// it (`fcntl` reads the descriptor table; a stale number fails
    /// `EBADF` instead of touching another file).
    #[cfg(test)]
    pub(crate) fn pidfd_raw_for_test(&self) -> Option<std::os::fd::RawFd> {
        self.pidfd.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Tests-only pidfd custody with no retained start time: the
    /// shape `open` yields when the pidfd succeeds but the `/proc`
    /// start-time read does not.
    #[cfg(test)]
    pub(crate) fn test_pidfd_only(pid: u32) -> Self {
        Self {
            pid,
            pidfd: pidfd_open(pid).ok(),
            start_time: None,
            shared_charge: None,
        }
    }

    /// Tests-only pidfd-fallback-shaped pin: the admission pin with
    /// its pidfd missing but the caller's admitted start time, so the
    /// sampler's fallback-refusal twin refuses only for the missing
    /// pidfd.
    #[cfg(test)]
    pub(crate) fn test_pidfd_fallback(pid: u32, start_time: Option<u64>) -> Self {
        Self {
            pid,
            pidfd: None,
            start_time,
            shared_charge: None,
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether this pin holds the original pidfd: generation-strong
    /// custody. A fallback pin (the pidfd open was refused) compares
    /// start-time ticks only, which cannot prove a generation.
    pub(crate) fn has_pidfd(&self) -> bool {
        self.pidfd.is_some()
    }

    /// The `/proc` start time retained at `open` (clock ticks since boot),
    /// the same basis caller incarnations carry; `None` when unreadable.
    pub(crate) fn start_time(&self) -> Option<u64> {
        self.start_time
    }

    /// False when the process exited, the pid was reused, or the
    /// generation could not be proven since `open`.
    pub fn still_the_same(&self) -> bool {
        matches!(self.generation_sameness(), GenerationProof::Current)
    }

    /// Tri-state generation sameness without a metered admission: one
    /// pidfd poll, or one `/proc/<pid>/stat` start-time comparison on the
    /// fallback pin. A failed read is [`GenerationProof::Unknown`], never
    /// a change; [`still_the_same`](Self::still_the_same) is the bool
    /// projection (`Current` only). Authority re-proof uses this so an
    /// unproven generation fails per-process instead of mismatching the
    /// loader pin. (The old bool compared `None == None` for a fallback
    /// pin with no retained start time over a dead pid and answered
    /// "same"; the tri-state answers `Unknown` there.)
    pub(crate) fn generation_sameness(&self) -> GenerationProof {
        #[cfg(test)]
        generation_probe_test::probe();
        match &self.pidfd {
            Some(fd) => pidfd_generation_with(|| pidfd_ready(fd)),
            None => proc_generation_with(self.start_time, process_start_time(self.pid)),
        }
    }

    /// One metered generation probe through the metered primitives:
    /// a single pidfd poll (one unit; a readable pidfd proves the exit),
    /// or on the fallback pin [`metered_pid_generation`] (at most five
    /// units). `None` is a refused admission. A failed or interrupted
    /// call, or a fallback pin with no retained start time, is
    /// [`GenerationProof::Unknown`], never a change.
    pub(crate) fn metered_generation(
        &self,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<GenerationProof> {
        #[cfg(test)]
        generation_probe_test::probe();
        match &self.pidfd {
            Some(fd) => Some(
                match metered_io::poll_ready_once(std::os::fd::AsFd::as_fd(fd), admit)? {
                    Ok(false) => GenerationProof::Current,
                    Ok(true) => GenerationProof::Changed,
                    Err(_) => GenerationProof::Unknown,
                },
            ),
            None => {
                let Some(retained) = self.start_time else {
                    return Some(GenerationProof::Unknown);
                };
                metered_pid_generation(self.pid, retained, admit)
            }
        }
    }

    pub(crate) fn original_exited(&self) -> Result<bool, String> {
        let exited = match &self.pidfd {
            Some(fd) => pidfd_exited_with(|| pidfd_ready(fd)),
            None => proc_generation_exited(
                self.start_time
                    .ok_or_else(|| "fallback process pin has no start time".to_string())?,
                process_start_time(self.pid),
            ),
        };
        exited.map_err(|error| {
            format!(
                "cannot check whether original pid {} exited: {error}",
                self.pid
            )
        })
    }

    pub(crate) fn original_generation_state(&self) -> Result<OriginalGenerationState, String> {
        let pidfd_ready = self.pidfd.as_ref().map(pidfd_ready);
        original_generation_state_with(pidfd_ready, self.start_time, || {
            process_start_time(self.pid)
        })
        .map_err(|error| {
            format!(
                "cannot classify the original generation of pid {}: {error}",
                self.pid
            )
        })
    }

    /// Proves that this pin retained the original pidfd and that the kernel
    /// still grants signal authority for that exact process generation.
    pub(crate) fn probe_signal_authority(&self) -> Result<(), String> {
        self.send_signal(0)
    }

    pub(crate) fn pidfd(&self) -> io::Result<BorrowedFd<'_>> {
        self.pidfd
            .as_ref()
            .map(AsFd::as_fd)
            .ok_or_else(|| io::Error::other("process pin has no original pidfd"))
    }

    /// Sends through the retained original pidfd. A `/proc` fallback pin is
    /// identity evidence only and can never become signal authority.
    pub(crate) fn send_signal(&self, signal: i32) -> Result<(), String> {
        let fd = self
            .pidfd
            .as_ref()
            .ok_or_else(|| "process pin has no original pidfd signal authority".to_string())?;
        pidfd_send_signal(fd, signal)
            .map_err(|error| format!("pidfd signal {signal} for pid {} failed: {error}", self.pid))
    }

    pub(crate) fn wait_ready(&self, timeout: Option<std::time::Duration>) -> io::Result<bool> {
        let fd = self
            .pidfd
            .as_ref()
            .ok_or_else(|| io::Error::other("process pin has no original pidfd"))?;
        let timeout_ms = match timeout {
            None => -1,
            Some(duration) => i32::try_from(duration.as_millis()).unwrap_or(i32::MAX),
        };
        pidfd_ready_with_timeout(fd, timeout_ms)
    }
}

/// The pidfd arm of [`PidPin::generation_sameness`]: a readable pidfd
/// proves the exit, an unreadable one proves nothing.
fn pidfd_generation_with(ready: impl FnOnce() -> io::Result<bool>) -> GenerationProof {
    match ready() {
        Ok(false) => GenerationProof::Current,
        Ok(true) => GenerationProof::Changed,
        Err(_) => GenerationProof::Unknown,
    }
}

/// The `/proc` fallback arm of [`PidPin::generation_sameness`]: the
/// current start time compared with the retained one. An unreadable
/// `/proc` entry is [`GenerationProof::Unknown`] even with no retained
/// start time (never the old `None == None` "same").
fn proc_generation_with(retained: Option<u64>, current: io::Result<u64>) -> GenerationProof {
    match (retained, current) {
        (Some(kept), Ok(now)) if now == kept => GenerationProof::Current,
        (Some(_), Ok(_)) => GenerationProof::Changed,
        // No retained baseline (or an unreadable current value) proves
        // nothing: a readable start time alone cannot prove reuse.
        _ => GenerationProof::Unknown,
    }
}

fn pidfd_exited_with(ready: impl FnOnce() -> io::Result<bool>) -> io::Result<bool> {
    ready()
}

fn proc_generation_exited(retained: u64, current: io::Result<u64>) -> io::Result<bool> {
    match current {
        Ok(current) => Ok(current != retained),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

fn original_generation_state_with(
    pidfd_ready: Option<io::Result<bool>>,
    retained_start: Option<u64>,
    current_start: impl FnOnce() -> io::Result<u64>,
) -> io::Result<OriginalGenerationState> {
    let pidfd_exited = match pidfd_ready {
        Some(Ok(false)) => return Ok(OriginalGenerationState::Current),
        Some(Ok(true)) => true,
        Some(Err(error)) => return Err(error),
        None => false,
    };

    match current_start() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(OriginalGenerationState::Exited)
        }
        Err(error) => Err(error),
        Ok(current) => {
            let retained = retained_start.ok_or_else(|| {
                io::Error::other(
                    "cannot distinguish original exit from PID reuse without a start time",
                )
            })?;
            if current != retained {
                Ok(OriginalGenerationState::Reused)
            } else if pidfd_exited {
                Ok(OriginalGenerationState::Exited)
            } else {
                Ok(OriginalGenerationState::Current)
            }
        }
    }
}

pub(crate) fn raise_nofile() -> io::Result<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid writable rlimit pointer and constant resource id.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let raised = libc::rlimit {
        rlim_cur: limit.rlim_max,
        rlim_max: limit.rlim_max,
    };
    // Best effort: a constrained runtime may reject the raise; retain the
    // current soft limit and continue with a smaller pidfd budget.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
        Ok(limit.rlim_max.min(usize::MAX as libc::rlim_t) as usize)
    } else {
        Ok(limit.rlim_cur.min(usize::MAX as libc::rlim_t) as usize)
    }
}

/// The `Tgid` of `pid` from `/proc/<pid>/status`: the pid of its
/// thread-group leader. `None` when unreadable or malformed — callers
/// fail closed.
fn tgid_of(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
}

fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: Linux pidfd_open syscall takes scalar pid/flags and returns a new fd.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: successful syscall returned a uniquely owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn pidfd_ready(fd: &OwnedFd) -> io::Result<bool> {
    pidfd_ready_with_timeout(fd, 0)
}

fn pidfd_ready_with_timeout(fd: &OwnedFd, timeout_ms: i32) -> io::Result<bool> {
    pidfd_poll_retry_with(timeout_ms, std::time::Instant::now, |timeout| {
        poll_pidfd_once(fd, timeout)
    })
}

/// Bounded retries across transient kernel refusals of a fail-fast probe
/// (a pidfd poll, a rooted open). `EAGAIN`/`EINTR` are
/// "try again" signals and `ENOMEM` clears when transient pressure passes;
/// anything else — including a genuinely missing process — reports at once.
/// The bound keeps a persistently refusing kernel fail-fast.
pub(crate) const TRANSIENT_PROBE_RETRIES: u32 = 64;

/// Whether this probe error is worth one more attempt: transient
/// scheduling or allocation pressure, or signal delivery — never a
/// verdict about the process or file itself.
pub(crate) fn is_transient_probe_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::OutOfMemory
    )
}

/// Retries an interrupted pidfd readiness poll, preserving the caller's
/// timeout: a non-blocking probe (0) and an infinite wait (negative)
/// retry the same timeout, while a finite wait retries against a
/// deadline, so signals can never stretch it into an infinite one.
/// `Interrupted` retries unbounded; transient pressure retries bounded;
/// any other failure propagates unchanged.
fn pidfd_poll_retry_with(
    timeout_ms: i32,
    mut now: impl FnMut() -> std::time::Instant,
    mut poll: impl FnMut(i32) -> io::Result<bool>,
) -> io::Result<bool> {
    // Interruption retries unbounded (a signal is always safe to ride
    // through); pressure retries are defensive-only (a single-pidfd poll
    // cannot return ENOMEM) and bounded, so a persistently refusing
    // kernel stays fail-fast instead of hanging liveness itself.
    let mut transient_retries = 0;
    if timeout_ms <= 0 {
        loop {
            match poll(timeout_ms) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if is_transient_probe_error(&error)
                        && transient_retries < TRANSIENT_PROBE_RETRIES =>
                {
                    transient_retries += 1;
                    std::thread::yield_now();
                    continue;
                }
                result => return result,
            }
        }
    }
    let start = now();
    let deadline = start
        .checked_add(std::time::Duration::from_millis(timeout_ms as u64))
        .unwrap_or(start);
    loop {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Ok(false);
        }
        let remaining_ms = remaining
            .as_millis()
            .max(1)
            .min(u128::from(i32::MAX as u32)) as i32;
        match poll(remaining_ms) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if is_transient_probe_error(&error)
                    && transient_retries < TRANSIENT_PROBE_RETRIES =>
            {
                transient_retries += 1;
                std::thread::yield_now();
                continue;
            }
            result => return result,
        }
    }
}

fn poll_pidfd_once(fd: &OwnedFd, timeout_ms: i32) -> io::Result<bool> {
    let mut pollfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd and a finite or conventional infinite timeout.
    let result = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else if pollfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        Err(io::Error::other(format!(
            "original pidfd poll failed: revents={:#x}",
            pollfd.revents
        )))
    } else {
        Ok(result > 0 && pollfd.revents & libc::POLLIN != 0)
    }
}

fn pidfd_send_signal(fd: &OwnedFd, signal: i32) -> io::Result<()> {
    // SAFETY: fd is the retained pidfd; siginfo is null and flags are zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether this pid names no process at all right now. It is the only exit
/// proof available for a generation that was never pinned: a pid that still
/// answers is not proven gone — it may even have been reused — so a caller
/// that cannot prove the end keeps its loss.
pub(crate) fn generation_gone(pid: u32) -> bool {
    gone_from(process_start_time(pid))
}

/// True when `pid` provably names no process at all: a `kill(pid, 0)`
/// that answers `ESRCH`. Unlike `/proc` reads this channel is
/// unaffected by `hidepid` mounts, so it proves an exit where
/// `/proc` `ENOENT` is ambiguous. Anything else answers false: a
/// live pid (signal delivered or `EPERM`), a zombie (still answers),
/// an unrepresentable pid, or an unexpected error. Only `ESRCH` is
/// proof, never the absence of a `/proc` entry. The caller must pass
/// a TGID: a non-leader TID answers `ESRCH` once its thread is
/// reaped while the group lives ([`PidPin::open`] refuses TID views).
pub(crate) fn process_proven_exited(pid: u32) -> bool {
    // `kill` takes a `pid_t`: convert exactly, never wrapping — a
    // negative `pid_t` would address a process GROUP. Zero addresses
    // the caller's own group, so it proves nothing either.
    let Ok(target) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if target <= 0 {
        return false;
    }
    if unsafe { libc::kill(target, 0) } == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// Whether the view's whole original thread group provably exited:
/// the proof behind the zero-byte exit wording and the errno'd
/// mem-open silent path. It holds when the retained pidfd reports the
/// group gone, when the leader and every member are past user mode
/// ([`PidPin::final_exit_in_progress`]: held member task directories
/// with birth and `Tgid` re-validation, failing closed on a
/// listed-but-gone member, closed by a thread census — a zombie leader
/// whose unreleased thread count is exactly accounted for by proven
/// members, so a non-leader `exec` that hands the leader's pid and start
/// time to a live thread cannot pass), or when `kill` answers `ESRCH`
/// ([`process_proven_exited`], hidepid-proof). Pidfd authority only for
/// the pin arm: a start-time fallback pin's mismatch means the pid was
/// reused by a live process, which is NOT an exit. A fallback pin with
/// an unreadable task set, an exhausted proof budget, or a zombie
/// leader with live members is unproven, never exited.
///
/// Requires a TGID view: [`PidPin::open`] refuses non-leader TIDs, so
/// the kill arm never proves a thread gone while its group lives.
///
/// Two documented exceptions keep their own proof: the cold-churn
/// mem arm (a zombie-aware leader read, not a whole-group proof) and
/// the engine's `generation_dead` silence for unreadable members
/// (owned by MT-EXIT-SCAN; this helper governs the mid-scan exit
/// decision, that path owns its per-class accounting). Silent paths
/// must use this proof or a documented exception, never an empty maps
/// re-read alone: a zombie-leader group shows empty TGID maps while
/// alive, and a leader running `exit_mm` empties its TGID maps while
/// members keep the mm — either would drop gaps for a live group.
pub(crate) fn whole_group_proven_exited(view: &ProcessView) -> bool {
    // Pidfd authority only: without it a mismatch is pid reuse.
    if view.retained_pin().pidfd().is_ok() && view.original_exited() == Ok(true) {
        return true;
    }
    // Leader and every member past user mode. Pidfd only inside: a
    // fallback pin never qualifies, and an exhausted budget is false.
    if view.final_exit_in_progress() {
        return true;
    }
    process_proven_exited(view.pid())
}

/// Whether the view's leader is inside its own teardown: the same
/// generation (birth match), not yet a zombie or dead, but already in
/// `do_exit` (`PF_EXITING`). Such a group proves nothing yet — the census
/// needs the zombie — but it is not live either: it will prove within its
/// page-teardown window (~160 ms at 1 GiB), so the engine holds its
/// refusals and re-proves once after a bounded wait instead of filing
/// loud gaps. A live leader (no `PF_EXITING`), a zombie or dead leader, a
/// reused pid, an unreadable stat and a fallback pin without a retained
/// birth all read false and stay on the immediate loud path.
pub(crate) fn leader_exiting_not_zombie(view: &ProcessView) -> bool {
    let Some(retained) = view.start_time() else {
        return false;
    };
    let Ok(stat) = read_proc_stat(view.pid()) else {
        return false;
    };
    let Ok(birth) = start_time_from_stat(&stat) else {
        return false;
    };
    if birth != retained {
        return false;
    };
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    let mut fields = stat[end + 1..].split_whitespace();
    let state = fields.next().unwrap_or("");
    if stat_state_is_dead(state) {
        return false;
    }
    stat_flags_from_stat_text(&stat).is_some_and(|flags| flags & leader_exit::PF_EXITING != 0)
}

/// The whole `/proc/<pid>/stat` in (almost always) one `read`:
/// `read_to_string` grows from 32 bytes, so it issues ~5 tiny reads per
/// stat (~13 us vs ~10 us measured, exp-pass-profile). Same bytes on
/// success — a stat bigger than the buffer falls back to `read_to_end` —
/// and the same `InvalidData` on non-UTF-8 and `NotFound` for a reaped
/// pid (exit detection in `gone_from`).
fn read_proc_stat(pid: u32) -> io::Result<String> {
    let file = std::fs::File::open(format!("/proc/{pid}/stat"))?;
    read_stat_bytes(file)
}

/// The read loop behind [`read_proc_stat`], over any reader so the
/// interrupted-read retry is unit-testable without `/proc`.
fn read_stat_bytes<R: io::Read>(mut file: R) -> io::Result<String> {
    const STAT_BUF_BYTES: usize = 4096;
    let mut buf = [0u8; STAT_BUF_BYTES];
    let mut len = 0;
    loop {
        // `read_to_string` retries an interrupted read; so does this.
        let n = match file.read(&mut buf[len..]) {
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if n == 0 {
            break;
        }
        len += n;
        if len == buf.len() {
            // Absurdly large (never observed; comm caps the size):
            // finish with `read_to_string` semantics.
            let mut all = buf.to_vec();
            file.read_to_end(&mut all)?;
            return String::from_utf8(all)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stat utf8"));
        }
    }
    String::from_utf8(buf[..len].to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stat utf8"))
}

/// True when `pid` names a zombie: the generation exited but its parent
/// has not reaped it, so `/proc/<pid>/stat` still parses while the
/// process is dead. Any read or parse failure answers false — an
/// unreadable pid is merely unknown here, and `generation_gone` covers
/// the reaped case. The inventory adapter treats zombies as exited:
/// without this, an unreaped target (the observer is often its parent)
/// re-admits every pass under a fresh caller ID.
pub(crate) fn process_is_zombie(pid: u32) -> bool {
    let Ok(stat) = read_proc_stat(pid) else {
        return false;
    };
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    stat[end + 1..]
        .split_whitespace()
        .next()
        .is_some_and(|state| state == "Z")
}

/// True when `pid` is a kernel thread (`PF_KTHREAD` in its stat
/// flags): no user address space, hence no exe link. Any read or parse
/// failure answers false — an unreadable pid is merely unknown here.
pub(crate) fn process_is_kthread(pid: u32) -> bool {
    read_proc_stat(pid)
        .ok()
        .and_then(|stat| stat_flags_from_stat_text(&stat))
        .is_some_and(|flags| flags & PF_KTHREAD != 0)
}

/// True when a `/proc/<pid>/stat` state word proves the generation dead:
/// zombie (`Z`) or dead (`X`, `x`). A live, sleeping, stopped, or parked
/// task never carries these words, so the verdict is reuse-safe.
pub(crate) fn stat_state_is_dead(state: &str) -> bool {
    state == "Z" || state == "X" || state == "x"
}

/// True when a `/proc/<pid>/stat` read affirmatively shows a live
/// leader: the read succeeds, the line frames past `comm`, and the
/// state word is a single letter that is not a dead word. A denied or
/// malformed read answers false: an inconclusive read proves nothing,
/// so the leader-alive proof withholds it while ordinary observation
/// continues. This is the affirmative dual of [`generation_dead`]:
/// unknown is neither dead nor live.
pub(crate) fn leader_stat_live(pid: u32) -> bool {
    let Ok(stat) = read_proc_stat(pid) else {
        return false;
    };
    stat_state_live_word(&stat)
}

/// Whether a stat line's state word shows a live task: framed past the
/// LAST `)` with a single ASCII-letter state that is not dead. Split
/// from the read so malformed framings are unit-testable without
/// `/proc`. A garbage word (multi-letter, digits, symbols) is unknown,
/// never live; an unfamiliar single letter reads live (a scheduled
/// entity), while the dead words stay refused.
fn stat_state_live_word(stat: &str) -> bool {
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    let Some(state) = stat[end + 1..].split_whitespace().next() else {
        return false;
    };
    state.len() == 1
        && state.bytes().all(|byte| byte.is_ascii_alphabetic())
        && !stat_state_is_dead(state)
}

/// Whether the generation `(pid, start_time)` has ended for good: no
/// process holds the pid, another generation (a different start time)
/// holds it, or it is an unreaped zombie leader whose task directory
/// lists no thread but itself (every member exited). A zombie leader
/// with a listed member, a live state and an unreadable stat line or
/// task directory prove nothing.
pub(crate) fn pid_generation_ended(pid: u32, start_time: u64) -> bool {
    let stat = match read_proc_stat(pid) {
        Ok(stat) => stat,
        Err(error) => return error.kind() == io::ErrorKind::NotFound,
    };
    match start_time_from_stat(&stat) {
        Ok(birth) if birth != start_time => true,
        Ok(_) => {
            let zombie = stat
                .rfind(')')
                .is_some_and(|end| stat[end + 1..].split_whitespace().next() == Some("Z"));
            zombie && leader_is_sole_task(pid)
        }
        Err(_) => false,
    }
}

/// Whether `/proc/<pid>/task` lists exactly the leader's own tid (one
/// bounded directory read; any read failure answers false).
pub(crate) fn leader_is_sole_task(pid: u32) -> bool {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    let leader = pid.to_string();
    let mut seen_leader = false;
    for entry in entries.take(2) {
        let Ok(entry) = entry else {
            return false;
        };
        if entry.file_name().to_str() != Some(leader.as_str()) {
            return false;
        }
        seen_leader = true;
    }
    seen_leader
}

/// True when `pid` is provably dead: reaped (`/proc/<pid>/stat` is gone),
/// zombie (state `Z`), or dead (state `X`). A single stat read classifies
/// all three, so a reap or exit between two reads cannot strand a dead
/// generation as unknown; any other read or parse failure answers false
/// (fail-closed: the caller keeps its unknown). Discovery skip sites use
/// this so an unreaped exit stays silent like a reaped one.
pub(crate) fn generation_dead(pid: u32) -> bool {
    let stat = match read_proc_stat(pid) {
        Ok(stat) => stat,
        Err(error) => return error.kind() == io::ErrorKind::NotFound,
    };
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    stat[end + 1..]
        .split_whitespace()
        .next()
        .is_some_and(stat_state_is_dead)
}

/// Whether a member whose scan failed is gone for skip purposes. The pin's
/// `original_exited` verdict stands, but a fallback pin (pidfd refused:
/// FD pressure, seccomp) still matches an unreaped zombie's start time,
/// so a fresh `generation_dead` read covers the zombie the pin cannot see.
/// Reuse-safe like `generation_dead`: either verdict only fires when the
/// original generation is provably dead.
pub(crate) fn scan_failure_gone(original_exited: bool, pid: u32) -> bool {
    original_exited || generation_dead(pid)
}

fn gone_from(start_time: io::Result<u64>) -> bool {
    start_time.is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

pub(crate) fn process_start_time(pid: u32) -> io::Result<u64> {
    let stat = read_proc_stat(pid)?;
    start_time_from_stat(&stat)
}

/// `(start_time, ppid)` from one `/proc/<pid>/stat` line in a single
/// pass: one `rfind(')')` past comm, one field walk keeping ppid (field
/// 4) on the way to starttime (field 22). Each field parses
/// independently — a malformed ppid keeps the good start_time (and vice
/// versa) instead of collapsing the pair. The comm field is skipped,
/// never retained.
pub(crate) fn stat_pair_from_stat(stat: &str) -> (Option<u64>, Option<u32>) {
    let Some(end) = stat.rfind(')') else {
        return (None, None);
    };
    let mut ppid = None;
    let mut start_time = None;
    for (index, field) in stat[end + 1..].split_whitespace().enumerate() {
        if index == 1 {
            ppid = field.parse::<u32>().ok();
        } else if index == 19 {
            start_time = field.parse::<u64>().ok();
            break;
        }
    }
    (start_time, ppid)
}

pub(crate) fn start_time_from_stat(stat: &str) -> io::Result<u64> {
    stat_pair_from_stat(stat)
        .0
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stat starttime"))
}

/// `(start_time, ppid)` from ONE `/proc/<pid>/stat` read: the generation
/// and its parent share the line, so pid reuse between two reads cannot
/// mix them. Each field is `None` independently when the line is
/// unreadable or that field is malformed, so a good start_time survives
/// a malformed ppid.
pub(crate) fn process_stat_pair(pid: u32) -> (Option<u64>, Option<u32>) {
    let Ok(stat) = read_proc_stat(pid) else {
        return (None, None);
    };
    stat_pair_from_stat(&stat)
}

/// `PF_KTHREAD` (`include/linux/sched.h`): set in `/proc/<pid>/stat` field 9
/// (flags) only for kernel threads, which have no user address space.
pub(crate) const PF_KTHREAD: u32 = 0x0020_0000;

/// Flags word (field 9) of a `/proc/<pid>/stat` line, parsed after the LAST
/// `)` of the comm field (comm may contain spaces and `)`). `None` on any
/// malformed input — callers fail closed.
pub(crate) fn stat_flags_from_stat_text(stat: &str) -> Option<u32> {
    let end = stat.rfind(')')?;
    stat[end + 1..]
        .split_whitespace()
        .nth(6)?
        .parse::<u32>()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture_guard::DieWithParent as _;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::Command;
    use std::time::{Duration, Instant};

    /// A loader pin verifies its live incarnation and refuses every
    /// other shape: a changed start time (exit or PID reuse, however
    /// the pid was reallocated), a changed mount namespace, and an
    /// unallocated pid. Each trigger refuses even though the pid
    /// itself may still name a live process.
    #[test]
    fn loader_pid_pin_verifies_the_live_self_and_rejects_a_changed_incarnation() {
        let live = LoaderPid::for_self_for_test().expect("pin the live test process");
        assert_eq!(live.verify(), Ok(()));
        let reused = LoaderPid::for_test(
            live.pid(),
            live.start_time_for_test().wrapping_add(1),
            live.mount_namespace_for_test(),
        );
        assert_eq!(reused.verify(), Err(LoaderPidMismatch::ExitedOrReused));
        let moved_namespace = {
            let namespace = live.mount_namespace_for_test();
            LoaderPid::for_test(
                live.pid(),
                live.start_time_for_test(),
                MountNamespaceId {
                    device: namespace.device ^ 1,
                    inode: namespace.inode,
                },
            )
        };
        assert_eq!(
            moved_namespace.verify(),
            Err(LoaderPidMismatch::NamespaceChanged)
        );
        assert_eq!(
            LoaderPid::dead_for_test(u32::MAX).verify(),
            Err(LoaderPidMismatch::ExitedOrReused)
        );
    }

    #[test]
    fn tracker_tasks_row_moves_with_admission() {
        let domain = crate::events::EventsDomain::test_standin(7);
        let id = domain.id();
        let mut tracker = Tracker::for_producer(domain, 100);
        assert_eq!(tracker.memory_tasks_row().len, 0);
        let image = |cookie: u64| p11scope_ebpf_common::ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        };
        assert!(tracker.admit_history(id, 4242, image(1), 0).0.is_some());
        assert!(tracker.admit_history(id, 4243, image(2), 0).0.is_some());
        assert_eq!(tracker.memory_tasks_row().len, 2);
        // Re-admitting a live cookie admits no second task.
        assert!(tracker.admit_history(id, 4242, image(1), 0).0.is_some());
        assert_eq!(tracker.memory_tasks_row().len, 2);
        assert!(tracker.memory_tasks_row().bytes > 0);
    }

    #[test]
    fn mountinfo_is_read_only_after_the_fd_is_open_with_retained_rechecks() {
        let events = RefCell::new(Vec::new());
        let (opened, mountinfo) = open_then_mountinfo_checked(
            || {
                events.borrow_mut().push("check");
                Ok(())
            },
            || {
                events.borrow_mut().push("open");
                Ok(17)
            },
            || {
                events.borrow_mut().push("mountinfo");
                Ok::<String, String>("17 1 8:1 / / rw - ext4 /dev/root rw\n".into())
            },
        )
        .unwrap();

        assert_eq!(opened, 17);
        assert!(mountinfo.starts_with("17 1 8:1"));
        assert_eq!(
            *events.borrow(),
            ["check", "open", "check", "mountinfo", "check"],
            "a table read before the fd open, or without both later rechecks, can authorize the wrong mount"
        );
    }

    #[test]
    fn a_changed_mount_namespace_after_open_is_rejected_before_table_use() {
        let retained = MountNamespaceId {
            device: 1,
            inode: 11,
        };
        let changed = MountNamespaceId {
            device: 1,
            inode: 12,
        };
        let checks = Cell::new(0);
        let table_reads = Cell::new(0);
        let error = open_then_mountinfo_checked(
            || {
                let current = if checks.get() == 0 { retained } else { changed };
                checks.set(checks.get() + 1);
                ensure_same_mount_namespace(retained, current)
            },
            || Ok(()),
            || {
                table_reads.set(table_reads.get() + 1);
                Ok(String::new())
            },
        )
        .expect_err("a namespace switch after open must fail closed");

        assert!(error.contains("mount namespace changed"), "{error}");
        assert_eq!(checks.get(), 2, "the fd open needs an immediate recheck");
        assert_eq!(
            table_reads.get(),
            0,
            "a changed view must not supply a table"
        );
    }

    /// Mutation caught: deleting either generation check around a target operation
    /// would let the caller continue to its next `/proc/<pid>` action after reuse.
    #[test]
    fn a_generation_change_stops_before_the_next_target_action() {
        let checks = Cell::new(0);
        let actions = Cell::new(0);
        let first = run_while_same_with(
            || {
                checks.set(checks.get() + 1);
                checks.get() == 1
            },
            || actions.set(actions.get() + 1),
        );
        let mut later_action = false;
        if first.is_ok() {
            later_action = true;
        }

        assert!(
            first.is_err(),
            "a change during the action must fail closed"
        );
        assert_eq!(checks.get(), 2, "the action needs pre/post checks");
        assert_eq!(actions.get(), 1, "only the guarded action may have run");
        assert!(
            !later_action,
            "no later target action may follow the mismatch"
        );
    }

    /// Mutation caught: treating a failed pidfd readiness check as `Ok(false)`
    /// would authorize a process generation whose identity could not be verified.
    #[test]
    fn a_pidfd_poll_error_is_never_generation_evidence() {
        assert_eq!(
            pidfd_generation_with(|| Ok(false)),
            GenerationProof::Current
        );
        assert_eq!(pidfd_generation_with(|| Ok(true)), GenerationProof::Changed);
        assert_eq!(
            pidfd_generation_with(|| Err(io::Error::from(io::ErrorKind::Interrupted))),
            GenerationProof::Unknown
        );
    }

    /// The `/proc` fallback mapping: only an equal start time is
    /// `Current`; an unreadable entry is `Unknown` even with no retained
    /// start time (the old bool answered "same" there via `None == None`),
    /// and a missing baseline never proves `Changed` (no retained value
    /// for the readable current one to differ from).
    #[test]
    fn proc_fallback_maps_unreadable_start_time_to_unknown() {
        assert_eq!(
            proc_generation_with(Some(7), Ok(7)),
            GenerationProof::Current
        );
        assert_eq!(
            proc_generation_with(Some(7), Ok(8)),
            GenerationProof::Changed
        );
        assert_eq!(proc_generation_with(None, Ok(8)), GenerationProof::Unknown);
        let missing = || Err(io::Error::from(io::ErrorKind::NotFound));
        assert_eq!(
            proc_generation_with(Some(7), missing()),
            GenerationProof::Unknown
        );
        assert_eq!(
            proc_generation_with(None, missing()),
            GenerationProof::Unknown
        );
    }

    /// End to end over a real child: a pidfd pin reads `Current` while
    /// the child lives and `Changed` once it is reaped. The fallback arm
    /// reads `Current` for the live test process with its real start
    /// time, `Changed` for a wrong one, and `Unknown` over a pid that can
    /// never exist (an unreadable `/proc` entry proves no generation; the
    /// reaped-pid shape stays with the pidfd-denial helper phases, which
    /// control the lifecycle instead of racing pid reuse).
    #[test]
    fn generation_sameness_tracks_a_live_child_and_an_unreadable_proc_entry() {
        let (pin, mut child) = live_pin_and_child();
        assert_eq!(pin.generation_sameness(), GenerationProof::Current);
        assert!(pin.still_the_same());
        child.0.kill().expect("stop the child");
        child.0.wait().expect("reap the child");
        assert_eq!(pin.generation_sameness(), GenerationProof::Changed);
        assert!(!pin.still_the_same());

        let own = std::process::id();
        let own_start = process_start_time(own).expect("the test process start time");
        let current = PidPin::test_pidfd_fallback(own, Some(own_start));
        assert_eq!(current.generation_sameness(), GenerationProof::Current);
        let wrong_start = PidPin::test_pidfd_fallback(own, Some(u64::MAX));
        assert_eq!(wrong_start.generation_sameness(), GenerationProof::Changed);
        let unallocated = PidPin::test_pidfd_fallback(1_000_000_000, Some(1));
        assert_eq!(unallocated.generation_sameness(), GenerationProof::Unknown);
    }

    #[test]
    fn root_fence_owned_poll_error_is_not_a_timeout() {
        // Own both pipe ends: dropping the reader makes poll report POLLERR.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let fd: OwnedFd = writer.into();
        assert!(pidfd_ready_with_timeout(&fd, 0).is_err());
    }

    #[test]
    fn original_exit_probe_distinguishes_exit_from_transport_failure() {
        assert!(!pidfd_exited_with(|| Ok(false)).unwrap());
        assert!(pidfd_exited_with(|| Ok(true)).unwrap());
        assert_eq!(
            pidfd_exited_with(|| Err(io::Error::from(io::ErrorKind::Interrupted)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );

        assert!(!proc_generation_exited(10, Ok(10)).unwrap());
        assert!(proc_generation_exited(10, Ok(11)).unwrap());
        assert!(
            proc_generation_exited(10, Err(io::Error::from(io::ErrorKind::NotFound)),).unwrap()
        );
        assert_eq!(
            proc_generation_exited(10, Err(io::Error::from(io::ErrorKind::PermissionDenied)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    /// A no-op SIGURG disposition for EINTR injection, restored on drop.
    /// Signals are aimed at one thread with `pthread_kill`, so concurrent
    /// tests are undisturbed; the handler does nothing, which is
    /// behaviorally identical to SIGURG's default ignore.
    struct SigurgNoop {
        previous: libc::sigaction,
    }

    extern "C" fn sigurg_noop_handler(_signal: libc::c_int) {}

    impl SigurgNoop {
        fn install() -> Self {
            // SAFETY: zeroed sigaction with an empty mask and no flags (in
            // particular no SA_RESTART, so a signal during poll surfaces as
            // EINTR exactly like the second SIGINT in production).
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction =
                sigurg_noop_handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: installing a signal-safe no-op handler; the old
            // disposition is restored by Drop, including on panic.
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGURG, &action, &mut previous) },
                0
            );
            Self { previous }
        }
    }

    impl Drop for SigurgNoop {
        fn drop(&mut self) {
            // SAFETY: restoring the previously installed disposition.
            unsafe {
                libc::sigaction(libc::SIGURG, &self.previous, std::ptr::null_mut());
            }
        }
    }

    /// Sends SIGURG at `target` until `stop` is set. The tight loop keeps a
    /// signal pending nearly always, so a `poll` on the target thread is
    /// interrupted the way the second SIGINT interrupts teardown.
    fn pummel_with_sigurg(
        target: libc::pthread_t,
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        // musl's `pthread_t` is a raw pointer, which is not `Send`.
        struct Target(libc::pthread_t);
        // SAFETY: the handle is only passed back to `pthread_kill`, which
        // accepts it from any thread of the process.
        unsafe impl Send for Target {}
        impl Target {
            fn get(&self) -> libc::pthread_t {
                self.0
            }
        }
        let target = Target(target);
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                // SAFETY: pthread_kill to a live test thread with a valid signal.
                unsafe {
                    libc::pthread_kill(target.get(), libc::SIGURG);
                }
            }
        })
    }

    /// A `sleep` child that is always killed and reaped, including when
    /// an assertion panics: leaked sleeps would hold their pids for 30 s.
    struct SleepChild(std::process::Child);

    impl Drop for SleepChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn live_pin_and_child() -> (PidPin, SleepChild) {
        let child = Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .expect("a live child to pin");
        let pin = PidPin::open(child.id()).expect("pinning the live child");
        assert!(
            pin.pidfd().is_ok(),
            "the test needs a pidfd pin: a /proc fallback never EINTRs, so it cannot prove the retry"
        );
        (pin, SleepChild(child))
    }

    #[test]
    fn leader_exit_probe_real_single_thread_and_fallback_stay_unresolved_until_exit() {
        use leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
        let (pin, mut child) = live_pin_and_child();
        assert_eq!(
            pin.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
            LeaderExitObservation::Unresolved
        );
        let fallback = PidPin {
            pid: pin.pid(),
            pidfd: None,
            start_time: pin.start_time(),
            shared_charge: None,
        };
        assert_eq!(
            fallback.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
            LeaderExitObservation::Unresolved
        );
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert_eq!(
            pin.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
            LeaderExitObservation::GroupExited
        );
    }

    #[test]
    fn leader_exit_probe_real_zombie_leader_keeps_one_or_two_live_workers() {
        use leader_exit::{LeaderExitObservation, LeaderExitReadBudget};
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("workers.c");
        let executable = dir.path().join("workers");
        std::fs::write(
            &source,
            r#"
#include <pthread.h>
#include <unistd.h>
static void *worker(void *unused) {
    (void)unused;
    for (;;) pause();
    return 0;
}
int main(int argc, char **argv) {
    (void)argv;
    pthread_t threads[2];
    int n = argc > 1 ? 2 : 1;
    for (int i = 0; i < n; i++)
        if (pthread_create(&threads[i], 0, worker, 0) != 0) return 2;
    pthread_exit(0);
}
"#,
        )
        .unwrap();
        assert!(
            Command::new("gcc")
                .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-O1"])
                .arg(&source)
                .arg("-o")
                .arg(&executable)
                .status()
                .unwrap()
                .success()
        );
        for two in [false, true] {
            let mut command = Command::new(&executable);
            if two {
                command.arg("two");
            }
            command.die_with_parent();
            let child = SleepChild(command.spawn().unwrap());
            let pin = PidPin::open(child.0.id()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !process_is_zombie(pin.pid()) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(
                process_is_zombie(pin.pid()),
                "fixture reaches the real zombie-leader boundary"
            );
            assert_eq!(
                pin.leader_exit_observation(&mut LeaderExitReadBudget::for_test(128)),
                LeaderExitObservation::LiveNonleader,
                "two_workers={two}"
            );
            assert_eq!(pin.original_exited(), Ok(false));
        }
    }

    /// A signal landing in a finite pidfd wait retries to the deadline
    /// instead of failing: the second SIGINT during teardown must not
    /// turn the exit probe into an error that drops the report.
    #[test]
    fn a_signal_during_a_finite_pidfd_wait_does_not_fail_the_wait() {
        let (pin, _child) = live_pin_and_child();
        let _sigurg = SigurgNoop::install();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // SAFETY: pthread_self names the calling test thread.
        let target = unsafe { libc::pthread_self() };
        let sender = pummel_with_sigurg(target, Arc::clone(&stop));
        let start = Instant::now();
        let ready = pin.wait_ready(Some(Duration::from_millis(400)));
        let elapsed = start.elapsed();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.join().expect("the sender thread joins");
        assert!(
            !ready.expect("a signal during a finite wait retries, never fails"),
            "a live child is never ready"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "a finite wait stays finite: {elapsed:?}"
        );
    }

    /// Timeout-zero exit probes under signals also retry: `original_exited`
    /// is the teardown observation, and one EINTR there used to veto the
    /// whole report.
    #[test]
    fn signals_during_timeout_zero_exit_probes_do_not_fail_them() {
        let (pin, _child) = live_pin_and_child();
        let _sigurg = SigurgNoop::install();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // SAFETY: pthread_self names the calling test thread.
        let target = unsafe { libc::pthread_self() };
        let sender = pummel_with_sigurg(target, Arc::clone(&stop));
        let mut failures = 0u32;
        let mut first = None;
        for _ in 0..2000 {
            match pin.original_exited() {
                Ok(false) => {}
                other => {
                    failures += 1;
                    if first.is_none() {
                        first = Some(format!("{other:?}"));
                    }
                }
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        sender.join().expect("the sender thread joins");
        assert_eq!(
            failures, 0,
            "2000 live-child probes under signals, first failure: {first:?}"
        );
    }

    /// Healthy twin: a finite wait with no signals times out unready.
    #[test]
    fn a_finite_pidfd_wait_without_signals_times_out_unready() {
        let (pin, _child) = live_pin_and_child();
        assert!(
            !pin.wait_ready(Some(Duration::from_millis(50)))
                .expect("an unobstructed wait succeeds")
        );
    }

    /// Healthy twin: timeout-zero probes with no signals report a live child.
    #[test]
    fn timeout_zero_exit_probes_without_signals_report_a_live_child() {
        let (pin, _child) = live_pin_and_child();
        assert_eq!(pin.original_exited(), Ok(false));
    }

    /// Scripted twin of the live probe test: interrupted non-blocking
    /// polls retry with the same timeout until one succeeds.
    #[test]
    fn pidfd_poll_retries_interrupted_probes_until_one_succeeds() {
        let scripted = RefCell::new(VecDeque::from([
            Err(io::Error::from(io::ErrorKind::Interrupted)),
            Err(io::Error::from_raw_os_error(libc::EINTR)),
            Ok(false),
        ]));
        let seen = RefCell::new(Vec::new());
        let ready = pidfd_poll_retry_with(0, Instant::now, |timeout| {
            seen.borrow_mut().push(timeout);
            scripted.borrow_mut().pop_front().expect("a scripted poll")
        })
        .expect("retries end in the scripted result");
        assert!(!ready);
        assert_eq!(*seen.borrow(), vec![0, 0, 0]);
    }

    /// A finite wait under constant interruption still ends at its
    /// deadline: signals retry, they never stretch the wait into an
    /// infinite one.
    #[test]
    fn pidfd_poll_stops_retrying_a_finite_wait_at_its_deadline() {
        let start = Instant::now();
        let ticks = Cell::new(0u32);
        let seen = RefCell::new(Vec::new());
        let ready = pidfd_poll_retry_with(
            500,
            || {
                let tick = ticks.get();
                ticks.set(tick + 1);
                start + Duration::from_millis(u64::from(tick) * 100)
            },
            |timeout| {
                seen.borrow_mut().push(timeout);
                Err(io::Error::from_raw_os_error(libc::EINTR))
            },
        )
        .expect("an expired deadline is a timeout, not an error");
        assert!(!ready);
        let seen = seen.borrow();
        assert!(
            seen.len() <= 7,
            "retries stop at the deadline: {} polls",
            seen.len()
        );
        assert!(
            seen.windows(2).all(|pair| pair[1] <= pair[0]),
            "remaining timeouts never grow: {seen:?}"
        );
        assert!(
            seen.iter().all(|timeout| *timeout > 0),
            "a live deadline always polls positively: {seen:?}"
        );
    }

    /// Only interruption retries: any other poll failure propagates with
    /// its kind intact, after the interruptions before it.
    #[test]
    fn pidfd_poll_propagates_non_interrupt_errors_unchanged() {
        let scripted = RefCell::new(VecDeque::from([
            Err(io::Error::from_raw_os_error(libc::EINTR)),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ]));
        let calls = Cell::new(0u32);
        let error = pidfd_poll_retry_with(0, Instant::now, |_| {
            calls.set(calls.get() + 1);
            scripted.borrow_mut().pop_front().expect("a scripted poll")
        })
        .expect_err("a non-interrupt failure must propagate");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.get(), 2);
    }

    /// Only scheduling/allocation pressure and signal delivery retry: a
    /// missing process, a refusal, or a malformed read never does.
    #[test]
    fn transient_probe_errors_cover_pressure_and_signals_only() {
        for transient in [
            io::Error::from(io::ErrorKind::WouldBlock),
            io::Error::from_raw_os_error(libc::EAGAIN),
            io::Error::from(io::ErrorKind::Interrupted),
            io::Error::from_raw_os_error(libc::EINTR),
            io::Error::from(io::ErrorKind::OutOfMemory),
            io::Error::from_raw_os_error(libc::ENOMEM),
        ] {
            assert!(
                is_transient_probe_error(&transient),
                "{transient:?} must retry"
            );
        }
        for permanent in [
            io::Error::from(io::ErrorKind::NotFound),
            io::Error::from_raw_os_error(libc::ENOENT),
            io::Error::from(io::ErrorKind::PermissionDenied),
            io::Error::from(io::ErrorKind::IsADirectory),
            io::Error::from(io::ErrorKind::InvalidData),
        ] {
            assert!(
                !is_transient_probe_error(&permanent),
                "{permanent:?} must report at once"
            );
        }
    }

    /// Scripted twin of the interruption test: allocation pressure retries
    /// with the same timeout until one probe succeeds.
    #[test]
    fn pidfd_poll_retries_out_of_memory_until_one_succeeds() {
        let scripted = RefCell::new(VecDeque::from([
            Err(io::Error::from_raw_os_error(libc::ENOMEM)),
            Err(io::Error::from(io::ErrorKind::OutOfMemory)),
            Ok(false),
        ]));
        let seen = RefCell::new(Vec::new());
        let ready = pidfd_poll_retry_with(0, Instant::now, |timeout| {
            seen.borrow_mut().push(timeout);
            scripted.borrow_mut().pop_front().expect("a scripted poll")
        })
        .expect("retries end in the scripted result");
        assert!(!ready);
        assert_eq!(*seen.borrow(), vec![0, 0, 0]);
    }

    /// A persistently pressured kernel stays fail-fast: the bound caps the
    /// retries and the last pressure error reports unchanged.
    #[test]
    fn pidfd_poll_gives_up_out_of_memory_after_the_bound() {
        let calls = Cell::new(0u32);
        let error = pidfd_poll_retry_with(0, Instant::now, |_| {
            calls.set(calls.get() + 1);
            Err(io::Error::from_raw_os_error(libc::ENOMEM))
        })
        .expect_err("exhausted retries must propagate");
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(calls.get(), TRANSIENT_PROBE_RETRIES + 1);
    }

    /// Mutation caught: classifying a changed `/proc` start time as an exit
    /// would grant a later process at the reused numeric PID terminal authority.
    #[test]
    fn original_generation_state_distinguishes_exit_from_pid_reuse() {
        let current_reads = Cell::new(0);
        assert_eq!(
            original_generation_state_with(Some(Ok(false)), None, || {
                current_reads.set(current_reads.get() + 1);
                Ok(10)
            })
            .unwrap(),
            OriginalGenerationState::Current
        );
        assert_eq!(
            current_reads.get(),
            0,
            "a live pidfd is already exact generation evidence"
        );

        assert_eq!(
            original_generation_state_with(None, Some(10), || Ok(10)).unwrap(),
            OriginalGenerationState::Current
        );
        assert_eq!(
            original_generation_state_with(None, Some(10), || Ok(11)).unwrap(),
            OriginalGenerationState::Reused
        );
        assert_eq!(
            original_generation_state_with(None, Some(10), || {
                Err(io::Error::from(io::ErrorKind::NotFound))
            })
            .unwrap(),
            OriginalGenerationState::Exited
        );
        assert_eq!(
            original_generation_state_with(Some(Ok(true)), Some(10), || Ok(10)).unwrap(),
            OriginalGenerationState::Exited,
            "an exited pidfd can still have a same-generation zombie in /proc"
        );

        assert_eq!(
            original_generation_state_with(
                Some(Err(io::Error::from(io::ErrorKind::Interrupted))),
                Some(10),
                || Ok(10)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            original_generation_state_with(None, Some(10), || {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            })
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            original_generation_state_with(None, None, || Ok(10))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other,
            "missing retained start time is unknown, never exit"
        );
    }

    #[test]
    fn original_pidfd_is_the_only_signal_authority() {
        let mut child = Command::new("sleep")
            .arg("10")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pin = PidPin::open(child.id()).unwrap();
        pin.probe_signal_authority().unwrap();
        assert_eq!(
            pin.pidfd().unwrap().as_raw_fd(),
            pin.pidfd.as_ref().unwrap().as_raw_fd()
        );
        pin.send_signal(libc::SIGTERM).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));

        let fallback = PidPin {
            shared_charge: None,
            pid: std::process::id(),
            pidfd: None,
            start_time: process_start_time(std::process::id()).ok(),
        };
        assert!(fallback.probe_signal_authority().is_err());
        assert_eq!(fallback.pidfd().unwrap_err().kind(), io::ErrorKind::Other);
        assert!(fallback.send_signal(0).is_err());
    }

    #[test]
    fn nofile_raise_is_monotonic_and_reports_a_usable_budget() {
        fn soft_limit() -> libc::rlim_t {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: same valid-pointer pattern as raise_nofile.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit.rlim_cur
        }
        let before = soft_limit();
        let budget = raise_nofile().expect("raise reports a budget");
        assert!(
            soft_limit() >= before,
            "raise must never shrink the soft limit"
        );
        assert!(
            budget >= RESERVED_FDS,
            "budget must cover reserved fds: {budget}"
        );
    }

    #[test]
    fn low_pidfd_budget_demotes_without_global_failure() {
        let mut child = Command::new("sleep")
            .arg("1")
            .die_with_parent()
            .spawn()
            .unwrap();
        let mut tracker = Tracker::with_limits(1, 4);
        tracker.identify(std::process::id());
        tracker.identify(child.id());
        assert!(tracker.evidence().fallbacks >= 1);
        assert_eq!(tracker.evidence().failures, 0);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn whole_process_exit_becomes_a_retirement() {
        let mut child = Command::new("sleep")
            .arg("1")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut tracker = Tracker::with_limits(4, 4);
        let key = tracker.identify(pid).key;
        child.kill().unwrap();
        child.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if tracker.poll_exited().contains(&key) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "pidfd/fallback did not observe child exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn process_view_records_its_monotonic_admission_boundary() {
        let before = crate::attach::monotonic_ns().unwrap();
        let view = ProcessView::open(ProcessViewId(7), std::process::id()).unwrap();
        let after = crate::attach::monotonic_ns().unwrap();

        assert!((before..=after).contains(&view.admitted_ns()));
    }

    #[test]
    fn lifecycle_event_must_follow_this_exact_view_admission() {
        let view = ProcessView::open(ProcessViewId(8), std::process::id()).unwrap();

        assert!(!view.matches_lifecycle_event(view.pid(), view.admitted_ns().saturating_sub(1),));
        assert!(!view.matches_lifecycle_event(view.pid().wrapping_add(1), u64::MAX));
        assert!(view.matches_lifecycle_event(view.pid(), view.admitted_ns()));
    }

    #[test]
    fn admission_clock_is_read_only_after_identity_validation() {
        let order = Cell::new(0);
        let (retained, admitted_ns) = validated_with_admission_time(
            || {
                order.set(1);
                Ok("new generation")
            },
            || {
                assert_eq!(order.get(), 1);
                Some(2)
            },
        )
        .unwrap();

        assert_eq!(retained, "new generation");
        assert_eq!(admitted_ns, 2);
        assert!(1 < admitted_ns, "an older generation event is excluded");
    }

    /// fix5 review, finding 4. Exit proof has to *be* proof: a `/proc` entry
    /// that is refused (hidepid, a foreign user) or unparsable says nothing
    /// about whether the process is still there, and every other suppression
    /// in this family degrades to "still a loss" on error. Only NotFound —
    /// the pid names no process — is the proof.
    #[test]
    fn only_a_missing_process_is_proof_of_exit() {
        assert!(gone_from(Err(io::Error::from(io::ErrorKind::NotFound))));
        assert!(!gone_from(Ok(12345)));
        assert!(
            !gone_from(Err(io::Error::from_raw_os_error(libc::EACCES))),
            "a refused /proc entry is not an exit"
        );
        assert!(
            !gone_from(Err(io::Error::new(io::ErrorKind::InvalidData, "stat comm"))),
            "an unparsable stat line is not an exit"
        );
        assert!(
            !generation_gone(std::process::id()),
            "this process is alive"
        );
    }

    /// One parse of one stat line yields both the generation and its
    /// parent; a malformed ppid keeps the good start_time instead of
    /// collapsing the pair, and comm soup never leaks into the fields.
    #[test]
    fn stat_pair_parses_once_and_degrades_fieldwise() {
        let stat = "123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0";
        assert_eq!(stat_pair_from_stat(stat), (Some(300), Some(1)));
        assert_eq!(start_time_from_stat(stat).unwrap(), 300);
        let bad_ppid = "123 (a) b (c) S xx 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 300 0";
        assert_eq!(
            stat_pair_from_stat(bad_ppid),
            (Some(300), None),
            "a malformed ppid keeps the good start_time"
        );
        let bad_start = "123 (a) b (c) S 1 2 3 4 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 xx 0";
        assert_eq!(stat_pair_from_stat(bad_start), (None, Some(1)));
        assert_eq!(stat_pair_from_stat(""), (None, None));
        assert_eq!(stat_pair_from_stat("123 no-paren-here"), (None, None));
        assert_eq!(
            stat_pair_from_stat("123 (x) S 1"),
            (None, Some(1)),
            "a present ppid parses even when starttime is missing"
        );
    }

    /// The single-read stat helper returns the same content
    /// `read_to_string` would: same comm, same starttime (compared
    /// field-wise — the scheduler state and the fault/rss counters
    /// move between any two live reads, so they are not compared; CI
    /// observed `R` vs `S` across the two reads). A missing pid stays
    /// `NotFound` so exit detection keeps working.
    #[test]
    fn single_read_stat_matches_read_to_string() {
        fn stable(stat: &str) -> (String, String) {
            let comm_end = stat.rfind(')').unwrap();
            let mut tail = stat[comm_end + 1..].split_whitespace();
            // The live scheduler word is read (so the starttime index
            // below stays put) but never compared.
            let _state = tail.next().unwrap();
            (
                stat[..=comm_end].to_string(),
                tail.nth(18).unwrap().to_string(),
            )
        }
        let me = std::process::id();
        let via_helper = read_proc_stat(me).unwrap();
        let via_std = std::fs::read_to_string(format!("/proc/{me}/stat")).unwrap();
        assert_eq!(stable(&via_helper), stable(&via_std));
        assert!(!process_is_zombie(me));
        assert!(process_start_time(me).is_ok());
        let missing = read_proc_stat(u32::MAX).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    /// Like `read_to_string`, the stat read loop retries an interrupted
    /// read instead of failing the stat (which `process_start_time`
    /// would report as "not gone"). Any other error still surfaces.
    #[test]
    fn stat_read_retries_interrupted_reads() {
        struct InterruptThenData {
            interrupts_left: usize,
            data: &'static [u8],
        }
        impl io::Read for InterruptThenData {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.interrupts_left > 0 {
                    self.interrupts_left -= 1;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "test intr"));
                }
                if self.data.is_empty() {
                    return Ok(0);
                }
                let n = self.data.len().min(out.len());
                out[..n].copy_from_slice(&self.data[..n]);
                self.data = &self.data[n..];
                Ok(n)
            }
        }
        let stat = read_stat_bytes(InterruptThenData {
            interrupts_left: 2,
            data: b"1 (x) R 0 0",
        })
        .unwrap();
        assert_eq!(stat, "1 (x) R 0 0");

        struct FailAfterInterrupt;
        impl io::Read for FailAfterInterrupt {
            fn read(&mut self, _out: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "test deny"))
            }
        }
        let denied = read_stat_bytes(FailAfterInterrupt).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    }

    /// Short reads (one byte at a time, an interrupt between every two)
    /// accumulate to the whole stat, a stat that fills the stack buffer
    /// exactly falls back to `read_to_end` and loses nothing, and a
    /// non-UTF-8 stat is `InvalidData` either way.
    #[test]
    fn stat_read_accumulates_short_reads_and_the_buffer_overflow() {
        struct Trickle {
            data: Vec<u8>,
            at: usize,
            interrupt_next: bool,
        }
        impl io::Read for Trickle {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.interrupt_next = !self.interrupt_next;
                if !self.interrupt_next {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "test intr"));
                }
                if self.at == self.data.len() || out.is_empty() {
                    return Ok(0);
                }
                out[0] = self.data[self.at];
                self.at += 1;
                Ok(1)
            }
        }
        let trickle = |data: Vec<u8>| Trickle {
            data,
            at: 0,
            interrupt_next: false,
        };
        let stat = "42 (a) Z 1 (b) S 1 42 42 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 777 0";
        assert_eq!(
            read_stat_bytes(trickle(stat.as_bytes().to_vec())).unwrap(),
            stat
        );
        for len in [4095, 4096, 4097, 9000] {
            let big: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let read = read_stat_bytes(io::Cursor::new(big.clone())).unwrap();
            assert_eq!(read.as_bytes(), big.as_slice(), "{len} bytes");
        }
        for len in [10, 5000] {
            let mut bad = vec![b'x'; len];
            bad[len - 1] = 0xff;
            let error = read_stat_bytes(io::Cursor::new(bad)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{len} bytes");
        }
    }

    /// A comm holding `)`, spaces and a fake `Z` state field: the state
    /// and starttime come from after the LAST `)`, so a live process with
    /// that comm is not a zombie and its start time is its own; killed
    /// but unreaped it is a zombie with the same start time; reaped it is
    /// gone.
    #[test]
    fn stat_fields_survive_a_comm_with_parens_spaces_and_a_fake_state() {
        let dir = tempfile::tempdir().unwrap();
        // Hermetic sleeper: this host's `/bin/sleep` is a uutils multicall
        // shim dispatching on AT_EXECFN (see run.rs `build_sleeper`), so it
        // exits 1 under a renamed link while GNU sleep survives. `comm` is
        // the basename the exec was given (at most 15 bytes).
        let source = dir.path().join("sleeper.c");
        let sleeper = dir.path().join("sleeper");
        std::fs::write(
            &source,
            "#include <unistd.h>\nint main(void) { for (;;) sleep(60); return 0; }\n",
        )
        .unwrap();
        assert!(
            Command::new("gcc")
                .args(["-O0", "-o"])
                .arg(&sleeper)
                .arg(&source)
                .status()
                .unwrap()
                .success()
        );
        let link = dir.path().join("a) Z 1 (b");
        std::os::unix::fs::symlink(&sleeper, &link).unwrap();
        let mut child = Command::new(&link).die_with_parent().spawn().unwrap();
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        let stat = loop {
            let stat = read_proc_stat(pid).unwrap();
            if stat.contains("(a) Z 1 (b)") || Instant::now() > deadline {
                break stat;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(stat.contains("(a) Z 1 (b) "), "comm not applied: {stat}");
        let own_start = process_start_time(std::process::id()).unwrap();
        let start = process_start_time(pid).unwrap();
        assert!(start >= own_start, "{start} < {own_start}: {stat}");
        assert!(!process_is_zombie(pid), "a live process read as a zombie");
        assert!(!generation_gone(pid));

        child.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !process_is_zombie(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(process_is_zombie(pid), "the killed child is unreaped");
        assert_eq!(process_start_time(pid).unwrap(), start);
        assert!(!generation_gone(pid));

        child.wait().unwrap();
        assert!(generation_gone(pid));
    }

    #[test]
    fn generation_dead_covers_reaped_and_zombie_but_not_live() {
        assert!(!generation_dead(std::process::id()));
        assert!(generation_dead(u32::MAX));
        let mut child = Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(!generation_dead(pid), "a live child reads dead");
        child.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !process_is_zombie(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(process_is_zombie(pid), "the killed child is unreaped");
        assert!(generation_dead(pid), "a zombie reads live");
        child.wait().unwrap();
        assert!(generation_dead(pid), "a reaped child reads live");
    }

    #[test]
    fn leader_stat_live_reports_live_but_not_zombie_reaped_or_absent_pids() {
        assert!(leader_stat_live(std::process::id()));
        assert!(!leader_stat_live(u32::MAX));
        assert!(!leader_stat_live(0));
        let mut child = Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(leader_stat_live(pid), "a live child reads not-live");
        child.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !process_is_zombie(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(process_is_zombie(pid), "the killed child is unreaped");
        assert!(!leader_stat_live(pid), "a zombie reads live");
        child.wait().unwrap();
        assert!(!leader_stat_live(pid), "a reaped child reads live");
    }

    #[test]
    fn leader_stat_live_word_accepts_only_a_framed_live_letter() {
        for live in ["R", "S", "D", "T", "t", "K", "W", "P", "Q"] {
            let stat = format!("7 (worker) {live} 1 0 0 0");
            assert!(stat_state_live_word(&stat), "{live} reads not-live");
        }
        for dead in ["Z", "X", "x"] {
            let stat = format!("7 (worker) {dead} 1 0 0 0");
            assert!(!stat_state_live_word(&stat), "{dead} reads live");
        }
        for malformed in [
            "",
            "garbage without a comm close",
            "7 (worker)",
            "7 (worker) ",
            "7 (worker) ?? 1",
            "7 (worker) RS 1",
            "7 (worker) 3 1",
            "7 (worker) ! 1",
        ] {
            assert!(!stat_state_live_word(malformed), "{malformed:?} reads live");
        }
        assert!(
            stat_state_live_word("7 (we)ird) S 1 0 0 0"),
            "a paren in comm still frames the live word"
        );
    }

    /// The shared whole-group exit proof: a reaped pid proves the end
    /// under either pin, while a live process, a reused pid and a
    /// zombie leader with live members stay unproven under either pin.
    #[test]
    fn whole_group_proof_covers_reaped_but_not_live_reused_or_zombie_leader() {
        use crate::process::cold_view_tests::ColdLeaderSubject;
        let live = std::process::id();
        let pidfd_live = ProcessView::open(ProcessViewId(90), live).unwrap();
        assert!(!whole_group_proven_exited(&pidfd_live));
        let fallback_live =
            start_time_pinned_process_view_for_test(ProcessViewId(91), live).unwrap();
        assert!(!whole_group_proven_exited(&fallback_live));
        let reused = reused_process_view_for_test(ProcessViewId(92), live).unwrap();
        assert!(
            !whole_group_proven_exited(&reused),
            "pid reuse is not an exit"
        );

        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let zombie = group.pid();
        assert!(process_is_zombie(zombie));
        let pidfd_zombie = ProcessView::open(ProcessViewId(93), zombie).unwrap();
        assert!(
            !whole_group_proven_exited(&pidfd_zombie),
            "a live member keeps the group unproven"
        );
        let fallback_zombie =
            start_time_pinned_process_view_for_test(ProcessViewId(94), zombie).unwrap();
        assert!(
            !whole_group_proven_exited(&fallback_zombie),
            "a fallback pin cannot prove past a zombie leader"
        );
        group.call_three();

        for weak in [false, true] {
            let mut child = Command::new("sleep")
                .arg("30")
                .die_with_parent()
                .spawn()
                .unwrap();
            let pid = child.id();
            let view = if weak {
                start_time_pinned_process_view_for_test(ProcessViewId(95), pid).unwrap()
            } else {
                ProcessView::open(ProcessViewId(96), pid).unwrap()
            };
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(process_proven_exited(pid), "the pid names no process");
            assert!(
                whole_group_proven_exited(&view),
                "a reaped pid proves the end (fallback: {weak})"
            );
        }
    }

    /// A non-leader TID is not a process scope: opening a view on it is
    /// refused, so the kill arm can never prove a thread gone while its
    /// group lives. The TID scope stays unsupported; the helper only
    /// ever sees TGID views.
    #[test]
    fn process_view_open_on_a_non_leader_tid_is_refused() {
        use crate::process::cold_view_tests::ColdLeaderSubject;
        let group = ColdLeaderSubject::spawn(1);
        let tid = group.tids[0];
        assert_ne!(tid, group.pid(), "the fixture names a real member tid");
        assert!(
            std::fs::metadata(format!("/proc/{}/task/{tid}", group.pid())).is_ok(),
            "the member thread is live"
        );
        assert!(
            ProcessView::open(ProcessViewId(97), tid).is_err(),
            "a non-leader TID view is refused"
        );
    }

    #[test]
    fn dead_states_cover_zombie_and_dead_only() {
        for dead in ["Z", "X", "x"] {
            assert!(stat_state_is_dead(dead), "{dead} reads live");
        }
        for live in ["R", "S", "D", "T", "t", "K", "W", "P", "I", ""] {
            assert!(!stat_state_is_dead(live), "{live} reads dead");
        }
    }

    #[test]
    fn proven_exited_proves_reaped_and_never_lived_pids() {
        // A reaped child and a pid that never lived both answer
        // `ESRCH` (`i32::MAX` is far above the kernel's pid ceiling).
        let mut child = Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(process_proven_exited(pid), "a reaped child proves live");
        assert!(
            process_proven_exited(i32::MAX as u32),
            "a pid that never lived proves live"
        );
    }

    #[test]
    fn proven_exited_fails_closed_on_live_and_unrepresentable_pids() {
        assert!(!process_proven_exited(std::process::id()));
        assert!(!process_proven_exited(0));
        assert!(!process_proven_exited(u32::MAX));
    }

    #[test]
    fn scan_failure_gone_covers_fallback_pinned_zombie() {
        assert!(
            !scan_failure_gone(false, std::process::id()),
            "a live pid reads gone at a scan-failure skip site"
        );
        assert!(
            scan_failure_gone(false, u32::MAX),
            "a reaped pid reads live at a scan-failure skip site"
        );
        let mut child = Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        child.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !process_is_zombie(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(process_is_zombie(pid), "the killed child is unreaped");
        // A faithful FD-pressure fallback pin: no pidfd, real start time.
        let pin = PidPin {
            pid,
            pidfd: None,
            start_time: process_start_time(pid).ok(),
            shared_charge: None,
        };
        let original_exited = pin.original_exited() == Ok(true);
        assert!(
            !original_exited,
            "the fallback pin must see the zombie as its generation (test setup)"
        );
        assert!(
            scan_failure_gone(original_exited, pid),
            "a zombie reads live at a scan-failure skip site without pidfd"
        );
        child.wait().unwrap();
    }

    #[test]
    fn overall_budget_evicts_lru_only() {
        let mut tracker = Tracker::with_limits(0, 1);
        let first = tracker.identify(std::process::id()).key;
        let second = tracker.identify(u32::MAX).key;
        assert_eq!(tracker.evidence().evictions, 1);
        assert_eq!(tracker.identify(u32::MAX).key, second);
        assert_ne!(first, second);
    }

    /// Real `pidfd_open` denial through a kernel seccomp filter. The filter
    /// checks the native x86-64 syscall ABI, so the regression is x86-64 only.
    #[cfg(target_arch = "x86_64")]
    mod pidfd_denial {
        use super::*;

        const PIDFD_DENIAL_HELPER: &str = "process::tests::pidfd_denial::pidfd_denial_helper";
        const PIDFD_DENIAL_ERRNO: &str = "P11SCOPE_TEST_PIDFD_DENIAL_ERRNO";
        const PIDFD_DENIAL_TARGET: &str = "P11SCOPE_TEST_PIDFD_DENIAL_TARGET";
        const PIDFD_DENIAL_START: &str = "P11SCOPE_TEST_PIDFD_DENIAL_START";
        const PIDFD_DENIAL_TOKEN: &str = "P11SCOPE_TEST_PIDFD_DENIAL_TOKEN";
        const PIDFD_DENIAL_ACK: &str = "pidfd-denial-ack";
        const PIDFD_DENIAL_DEADLINE: Duration = Duration::from_secs(30);

        /// Kills and reaps an owned child on every path that has not already
        /// consumed its wait status, so a failed assertion leaks no process.
        struct ReapOnDrop(Option<std::process::Child>);

        impl ReapOnDrop {
            fn child(&mut self) -> &mut std::process::Child {
                self.0.as_mut().expect("the child is still owned")
            }

            fn reap(&mut self) -> std::process::ExitStatus {
                let status = self.child().wait().expect("reap the owned child");
                self.0 = None;
                status
            }
        }

        impl Drop for ReapOnDrop {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        /// Makes `pidfd_open` fail with `errno` for the calling thread and the
        /// threads it creates. Every other native syscall is allowed. A non-x86-64
        /// audit arch such as i386 kills the process; x32 shares the x86-64 audit
        /// arch and is not distinguished, which this helper never uses.
        fn deny_pidfd_open(errno: i32) -> io::Result<()> {
            const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
            // `struct seccomp_data` field offsets.
            const NR: u32 = 0;
            const ARCH: u32 = 4;
            let errno = u32::try_from(errno)
                .ok()
                .filter(|errno| *errno <= libc::SECCOMP_RET_DATA)
                .ok_or_else(|| io::Error::other(format!("errno {errno} does not fit seccomp")))?;
            let stmt = |code: u32, k: u32| libc::sock_filter {
                code: code as u16,
                jt: 0,
                jf: 0,
                k,
            };
            let jump = |k: u32, jt: u8, jf: u8| libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt,
                jf,
                k,
            };
            // Jump offsets are relative to the next instruction.
            let mut filter = [
                stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, ARCH),
                jump(AUDIT_ARCH_X86_64, 1, 0),
                stmt(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_KILL_PROCESS),
                stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, NR),
                jump(libc::SYS_pidfd_open as u32, 0, 1),
                stmt(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ERRNO | errno),
                stmt(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW),
            ];
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            // SAFETY: constant prctl option; it restricts only this thread and
            // its future children.
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `program` points at `filter`, which outlives the call; the
            // kernel copies the program before returning.
            let installed = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0,
                    &raw const program,
                )
            };
            if installed != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// One field of this thread's status, `None` when the kernel lacks it
        /// (`Seccomp_filters` appeared in Linux 5.9).
        fn thread_status_field(field: &str) -> Option<String> {
            std::fs::read_to_string("/proc/thread-self/status")
                .expect("read this thread's status")
                .lines()
                .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
                .map(|value| value.trim().to_string())
        }

        fn assert_fallback_has_no_signal_authority(pin: &PidPin) {
            let refused = "process pin has no original pidfd signal authority";
            assert_eq!(pin.probe_signal_authority().unwrap_err(), refused);
            assert_eq!(pin.send_signal(0).unwrap_err(), refused);
            assert_eq!(pin.pidfd().unwrap_err().kind(), io::ErrorKind::Other);
            assert_eq!(
                pin.wait_ready(Some(Duration::ZERO)).unwrap_err().kind(),
                io::ErrorKind::Other
            );
        }

        /// The confined half of the pidfd-denial regression. It runs in a fresh
        /// exec of this test binary so the seccomp filter never reaches the
        /// parent, and reports each verified phase back with the parent's token.
        #[test]
        #[ignore = "private seccomp helper; invoked by real_pidfd_denial_preserves_proc_identity_without_signal_authority"]
        fn pidfd_denial_helper() {
            let env = |name: &str| {
                std::env::var(name).unwrap_or_else(|_| panic!("the parent test supplies {name}"))
            };
            let errno: i32 = env(PIDFD_DENIAL_ERRNO).parse().unwrap();
            let target: u32 = env(PIDFD_DENIAL_TARGET).parse().unwrap();
            let start: u64 = env(PIDFD_DENIAL_START).parse().unwrap();
            let token = env(PIDFD_DENIAL_TOKEN);
            assert!(
                [libc::EPERM, libc::ENOSYS].contains(&errno),
                "unexpected denial errno {errno}"
            );
            let ack = |phase: &str| {
                use std::io::Write as _;
                let mut stdout = std::io::stdout().lock();
                writeln!(stdout, "{PIDFD_DENIAL_ACK} {token} {errno} {phase}").unwrap();
                stdout.flush().unwrap();
            };
            let await_phase = |phase: &str| {
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .expect("read the parent's next phase");
                assert_eq!(
                    line.trim_end(),
                    format!("{token} {phase}"),
                    "the parent must request the {phase} phase"
                );
            };

            // The runner may already be confined (a container's default
            // profile); require this filter on top rather than none before it.
            let filters = || {
                thread_status_field("Seccomp_filters")
                    .map(|count| count.parse::<u64>().expect("a filter count"))
            };
            let before = filters();
            deny_pidfd_open(errno).expect("install the pidfd_open seccomp filter");
            assert_eq!(
                thread_status_field("Seccomp").as_deref(),
                Some("2"),
                "the filter confines this thread"
            );
            assert_eq!(
                filters(),
                before.map(|count| count + 1),
                "exactly this filter was added"
            );
            // SAFETY: scalar pid/flags; a descriptor returned despite the filter
            // is never used and dies with this helper.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, target, 0) };
            assert_eq!(
                (raw, io::Error::last_os_error().raw_os_error()),
                (-1, Some(errno)),
                "the raw pidfd_open canary must receive the selected errno"
            );
            assert_eq!(
                process_start_time(target).expect("/proc/PID/stat stays readable"),
                start,
                "the helper reads the target's real start time"
            );

            // Production code, not a substituted pin or reader.
            let view = ProcessView::open(ProcessViewId(1), target)
                .expect("the /proc fallback admits a live target without a pidfd");
            assert!(
                view.pin.pidfd.is_none(),
                "denied pidfd_open retains no pidfd"
            );
            assert_eq!(view.pin.start_time, Some(start));
            assert!(view.still_the_same());
            assert_eq!(view.generation_sameness(), GenerationProof::Current);
            assert_eq!(view.original_exited(), Ok(false));
            assert_eq!(
                view.original_generation_state(),
                Ok(OriginalGenerationState::Current)
            );
            assert_fallback_has_no_signal_authority(&view.pin);
            let pin = PidPin::open(target).expect("PidPin falls back to /proc identity");
            assert!(pin.pidfd.is_none());
            assert_eq!(pin.start_time, Some(start));
            assert_fallback_has_no_signal_authority(&pin);
            ack("live");

            // The parent proved exit without reaping. The /proc fallback cannot
            // tell this zombie from its live generation, so it must keep
            // answering "same generation": a cleanup oracle built on it then
            // rejects the unreaped child instead of reporting it cleaned up.
            await_phase("zombie");
            assert!(process_is_zombie(target), "the parent killed the target");
            assert_eq!(process_start_time(target).ok(), Some(start));
            assert!(view.still_the_same());
            assert_eq!(
                view.generation_sameness(),
                GenerationProof::Current,
                "the fallback cannot tell a zombie from its live generation"
            );
            assert_eq!(view.original_exited(), Ok(false));
            assert_eq!(
                view.original_generation_state(),
                Ok(OriginalGenerationState::Current)
            );
            assert_fallback_has_no_signal_authority(&view.pin);
            ack("zombie");

            await_phase("reaped");
            assert!(
                !view.still_the_same(),
                "a reaped generation is not retained"
            );
            assert_eq!(view.original_exited(), Ok(true));
            assert_eq!(stale_view_ids(std::slice::from_ref(&view)), [view.id()]);
            match process_start_time(target) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    assert_eq!(
                        view.original_generation_state(),
                        Ok(OriginalGenerationState::Exited)
                    );
                    assert_eq!(
                        view.generation_sameness(),
                        GenerationProof::Unknown,
                        "an unreadable /proc entry proves no generation"
                    );
                    assert!(
                        PidPin::open(target).is_err(),
                        "no pidfd and no /proc entry leaves nothing to pin"
                    );
                }
                // A new process took the PID between reap and this check.
                Ok(current) if current != start => {
                    assert_eq!(
                        view.original_generation_state(),
                        Ok(OriginalGenerationState::Reused)
                    );
                    assert_eq!(
                        view.generation_sameness(),
                        GenerationProof::Changed,
                        "a reused pid is a proven generation change"
                    );
                }
                other => panic!("the reaped target's /proc identity persisted: {other:?}"),
            }
            assert_fallback_has_no_signal_authority(&view.pin);
            ack("reaped");
        }

        /// The parent half: owns the target and the confined helper, drives the
        /// target through live, exited-unreaped and reaped, and requires every
        /// phase acknowledgement before the helper may exit successfully.
        struct PidfdDenialHelper {
            child: ReapOnDrop,
            lines: std::sync::mpsc::Receiver<String>,
            transcript: Vec<String>,
            stderr: std::fs::File,
            token: String,
            errno: i32,
        }

        impl PidfdDenialHelper {
            fn spawn(errno: i32, target: u32, start: u64) -> Self {
                use std::process::Stdio;

                let token = format!(
                    "{}-{target}-{errno}-{}",
                    std::process::id(),
                    crate::attach::monotonic_ns().expect("a monotonic token suffix")
                );
                let stderr = tempfile::tempfile().expect("a helper stderr capture");
                let mut child = ReapOnDrop(Some(
                    Command::new(std::env::current_exe().expect("this test binary"))
                        .args([
                            "--exact",
                            PIDFD_DENIAL_HELPER,
                            "--ignored",
                            "--nocapture",
                            "--test-threads=1",
                        ])
                        .env_clear()
                        .env(PIDFD_DENIAL_ERRNO, errno.to_string())
                        .env(PIDFD_DENIAL_TARGET, target.to_string())
                        .env(PIDFD_DENIAL_START, start.to_string())
                        .env(PIDFD_DENIAL_TOKEN, &token)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(stderr.try_clone().expect("share the stderr capture"))
                        .die_with_parent()
                        .spawn()
                        .expect("re-exec the pidfd-denial helper"),
                ));
                let stdout = child.child().stdout.take().expect("piped helper stdout");
                let (sender, lines) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    use std::io::BufRead as _;
                    for line in std::io::BufReader::new(stdout).lines() {
                        let Ok(line) = line else { return };
                        if sender.send(line).is_err() {
                            return;
                        }
                    }
                });
                Self {
                    child,
                    lines,
                    transcript: Vec::new(),
                    stderr,
                    token,
                    errno,
                }
            }

            fn failure(&mut self, why: &str) -> String {
                use std::io::{Read as _, Seek as _};

                let mut stderr = String::new();
                let _ = self.stderr.rewind();
                let _ = self.stderr.read_to_string(&mut stderr);
                format!(
                    "pidfd-denial helper (errno {}): {why}\nstdout:\n{}\nstderr:\n{stderr}",
                    self.errno,
                    self.transcript.join("\n")
                )
            }

            fn next_line(&mut self, deadline: Instant) -> Option<String> {
                let wait = deadline.saturating_duration_since(Instant::now());
                match self.lines.recv_timeout(wait) {
                    Ok(line) => {
                        self.transcript.push(line.clone());
                        Some(line)
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => None,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let why = "timed out waiting for helper output";
                        panic!("{}", self.failure(why))
                    }
                }
            }

            fn expect_ack(&mut self, phase: &str) {
                let expected = format!("{PIDFD_DENIAL_ACK} {} {} {phase}", self.token, self.errno);
                let deadline = Instant::now() + PIDFD_DENIAL_DEADLINE;
                loop {
                    let Some(line) = self.next_line(deadline) else {
                        let why = format!("helper output ended before the {phase} acknowledgement");
                        panic!("{}", self.failure(&why));
                    };
                    // `--nocapture` prints the first acknowledgement after
                    // libtest's unterminated `test NAME ... ` prefix.
                    if let Some(at) = line.find(PIDFD_DENIAL_ACK) {
                        if line[at..] != expected {
                            let why = format!("expected `{expected}`, got `{line}`");
                            panic!("{}", self.failure(&why));
                        }
                        return;
                    }
                }
            }

            fn request(&mut self, phase: &str) {
                use std::io::Write as _;

                let line = format!("{} {phase}\n", self.token);
                let stdin = self
                    .child
                    .child()
                    .stdin
                    .as_mut()
                    .expect("piped helper stdin");
                if let Err(error) = stdin
                    .write_all(line.as_bytes())
                    .and_then(|()| stdin.flush())
                {
                    let why = format!("cannot request the {phase} phase: {error}");
                    panic!("{}", self.failure(&why));
                }
            }

            /// Requires the helper's own test harness to report exactly one
            /// passing test, then a successful exit, within the deadline.
            fn finish(mut self) {
                let deadline = Instant::now() + PIDFD_DENIAL_DEADLINE;
                while self.next_line(deadline).is_some() {}
                let summary = "test result: ok. 1 passed; 0 failed";
                if !self.transcript.iter().any(|line| line.starts_with(summary)) {
                    panic!(
                        "{}",
                        self.failure("the helper did not run exactly one test")
                    );
                }
                loop {
                    match self.child.child().try_wait() {
                        Ok(Some(_)) => break,
                        Ok(None) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Ok(None) => panic!("{}", self.failure("the helper did not exit")),
                        Err(error) => panic!("{}", self.failure(&format!("try_wait: {error}"))),
                    }
                }
                let status = self.child.reap();
                if !status.success() {
                    panic!("{}", self.failure(&format!("helper exited with {status}")));
                }
            }
        }

        /// Without exiting or reaping: `Some(si_code)` once the owned child has
        /// exited, `None` while it still runs.
        fn exited_unreaped(pid: u32) -> io::Result<Option<i32>> {
            loop {
                let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
                // SAFETY: valid output for an owned child. WNOHANG cannot block
                // and WNOWAIT leaves the wait status for Child::wait.
                let result = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid,
                        info.as_mut_ptr(),
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    )
                };
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                // SAFETY: zero-initialized storage, filled by successful waitid.
                let info = unsafe { info.assume_init() };
                return Ok((unsafe { info.si_pid() } == pid as i32).then_some(info.si_code));
            }
        }

        fn run_pidfd_denial_case(errno: i32) {
            use std::process::Stdio;

            // `cat` blocks on its owned stdin: spawn returns after exec, so the
            // target is ready without any sleep.
            let mut target = ReapOnDrop(Some(
                Command::new("cat")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .die_with_parent()
                    .spawn()
                    .expect("spawn the ready target"),
            ));
            let pid = target.child().id();
            let start = process_start_time(pid).expect("the parent reads the real start time");
            let exit_witness =
                pidfd_open(pid).expect("the parent stays unconfined and can open a pidfd");

            let mut helper = PidfdDenialHelper::spawn(errno, pid, start);
            helper.expect_ack("live");
            assert_eq!(
                exited_unreaped(pid).unwrap(),
                None,
                "the confined helper must not have signalled the target"
            );

            target.child().kill().expect("SIGKILL the owned target");
            let deadline_ms = PIDFD_DENIAL_DEADLINE.as_millis() as i32;
            assert!(
                pidfd_ready_with_timeout(&exit_witness, deadline_ms).unwrap(),
                "the target must exit within the deadline"
            );
            assert_eq!(exited_unreaped(pid).unwrap(), Some(libc::CLD_KILLED));
            helper.request("zombie");
            helper.expect_ack("zombie");

            let status = target.reap();
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            assert_eq!(
                exited_unreaped(pid).unwrap_err().raw_os_error(),
                Some(libc::ECHILD),
                "the target is reaped"
            );
            helper.request("reaped");
            helper.expect_ack("reaped");
            helper.finish();
        }

        /// Real `pidfd_open` denial, not an injected pin: a confined helper
        /// receives EPERM, then ENOSYS, from a kernel seccomp filter and must
        /// still pin the target through production `/proc` identity, follow it
        /// through exit and reaping, and never gain signal authority. ENOSYS
        /// models a missing syscall; it does not claim coverage of old kernels.
        #[test]
        fn real_pidfd_denial_preserves_proc_identity_without_signal_authority() {
            for errno in [libc::EPERM, libc::ENOSYS] {
                run_pidfd_denial_case(errno);
            }
        }
    }

    // ---- Resumable mount-table reads (INV-2): a table larger than the
    // per-object leg parks per view and resumes next pass; a changed
    // generation discards the partial bytes and restarts, never splices.

    fn leg_budget(leg: u64) -> CaptureWorkBudget {
        CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: leg,
            total_bytes: u64::MAX,
        })
    }

    /// One pass of the cached production read: a fresh per-scan cache, the
    /// view's parked slot, and `detector` as the generation witness.
    /// A self view whose owner keeps it across passes: parking granted on
    /// a default pool.
    fn parking_view() -> ProcessView {
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        view.grant_mount_table_parking(PARKING_POOL.with(|pool| pool.reserver()));
        view
    }

    thread_local! {
        static PARKING_POOL: crate::semantics_edge::resources::SemanticResourcePool =
            crate::semantics_edge::resources::SemanticResourcePool::default();
    }

    fn mount_pass(
        view: &ProcessView,
        leg: u64,
        detector: fn(&std::fs::File) -> bool,
    ) -> Result<String, String> {
        let mut mounts = MountTableCache::with_change_detector_for_test(detector);
        let mut budget = leg_budget(leg);
        let text = view
            .open_then_cached_mountinfo(|_| Ok(()), &mut mounts, &mut budget)
            .map(|((), text)| text.to_string())?;
        assert!(
            budget.attempted_io_bytes() <= leg + 1,
            "one pass reads at most its leg plus the EOF probe"
        );
        Ok(text)
    }

    const MOUNT_LEG: u64 = 1024;

    #[test]
    fn mount_table_larger_than_the_leg_parks_and_resumes_to_the_whole_table() {
        let view = parking_view();
        // Opened before `expected` is read: a change at any point from
        // here on (during the reads included) excuses the comparison.
        let witness = MountChangeWitness::new();
        let expected = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(
            expected.len() as u64 > 2 * (MOUNT_LEG + 1),
            "non-vacuous: the host table spans several legs"
        );
        let mut parked = Vec::new();
        let mut text = None;
        for _ in 0..(expected.len() as u64 / MOUNT_LEG + 2) {
            match mount_pass(&view, MOUNT_LEG, |_| false) {
                Ok(done) => {
                    text = Some(done);
                    break;
                }
                Err(error) => {
                    assert!(
                        error.contains(crate::discovery::scan::MOUNTINFO_RESUME_REASON),
                        "{error}"
                    );
                    let bytes = view.parked_mount_table_bytes_for_test().unwrap();
                    assert!(
                        error.ends_with(&format!("({bytes} bytes read so far)")),
                        "the gap counts the parked bytes: {error}"
                    );
                    parked.push(bytes);
                }
            }
        }
        let text = text.expect("the parked read completes");
        assert_eq!(view.parked_mount_table_bytes_for_test(), None);
        // Each pass parks exactly one leg plus its probe byte further on.
        let want: Vec<u64> = (1..=parked.len() as u64)
            .map(|pass| pass * (MOUNT_LEG + 1))
            .collect();
        assert_eq!(parked, want);
        if !witness.changed() {
            assert_eq!(text, expected, "the resumed table is the whole table");
        }
    }

    /// A fixed, compact mount table on disk for tests that must not
    /// depend on the host table's size.
    fn compact_mount_table() -> tempfile::NamedTempFile {
        use std::io::Write as _;
        let mut table = tempfile::NamedTempFile::new().unwrap();
        for row in 0..6 {
            writeln!(
                table,
                "{} 1 8:1 / /m{row} rw,relatime - ext4 /dev/sda1 rw",
                100 + row
            )
            .unwrap();
        }
        table.flush().unwrap();
        table
    }

    /// Parking needs the owner's grant (controller ruling N3): a view
    /// nobody keeps across passes reads its table one-shot within the leg
    /// and refuses past it with the one-shot reason, never the resume
    /// promise, and parks nothing. The same view inside the leg reads the
    /// whole table.
    #[test]
    fn an_ungranted_view_reads_one_shot_and_refuses_past_the_leg() {
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let table = compact_mount_table();
        let _pinned = view_filesystem::pin_mountinfo_for_test(table.path());
        let content = std::fs::read_to_string(table.path()).unwrap();
        let size = content.len() as u64;
        let error = mount_pass(&view, size - 1, |_| false).unwrap_err();
        assert_eq!(
            error,
            crate::discovery::scan::mount_table_read_reason(
                std::process::id(),
                crate::discovery::scan::MOUNTINFO_CEILING_REASON
            ),
            "the one-shot refusal keeps its own reason"
        );
        assert_eq!(
            view.parked_mount_table_bytes_for_test(),
            None,
            "nothing parks"
        );
        assert_eq!(mount_pass(&view, size, |_| false).unwrap(), content);
    }

    /// Parked slots are charged to the granting owner's pool (controller
    /// ruling N2): parking reserves the slot's exact charge and the resume
    /// releases it; a refused reservation discards the read with the named
    /// counted gap and holds nothing.
    #[test]
    fn parked_mount_tables_charge_the_owners_pool_and_refuse_when_it_is_full() {
        let table = compact_mount_table();
        let _pinned = view_filesystem::pin_mountinfo_for_test(table.path());
        let content = std::fs::read_to_string(table.path()).unwrap();
        let leg = content.len() as u64 - 2;

        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        view.grant_mount_table_parking(pool.reserver());
        let before = pool.snapshot();
        let error = mount_pass(&view, leg, |_| false).unwrap_err();
        assert!(
            error.contains(crate::discovery::scan::MOUNTINFO_RESUME_REASON),
            "{error}"
        );
        let held = view
            .parked_mount_table
            .lock()
            .unwrap()
            .as_ref()
            .map(|parked| parked_mount_table_charge(&parked.progress))
            .expect("the read parked");
        let parked = pool.snapshot();
        assert_eq!(
            (parked.charged_bytes - before.charged_bytes, parked.refused),
            (held, before.refused),
            "the parked slot holds exactly its charge"
        );
        assert_eq!(mount_pass(&view, leg, |_| false).unwrap(), content);
        assert_eq!(
            pool.snapshot().charged_bytes,
            before.charged_bytes,
            "the resume releases the charge"
        );

        // A full pool refuses the park: the read discards with the named
        // gap, nothing is held, and the refusal is counted by the pool.
        let full = crate::semantics_edge::resources::SemanticResourcePool::reference_limit(
            crate::semantics_edge::resources::SEMANTIC_TRANSITION_SCRATCH,
        );
        let view = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
        view.grant_mount_table_parking(full.reserver());
        let before = full.snapshot();
        let discards = mountinfo_discards_for_test();
        let error = mount_pass(&view, leg, |_| false).unwrap_err();
        assert_eq!(
            error,
            crate::discovery::scan::mount_table_read_reason(
                std::process::id(),
                &format!(
                    "{} ({} bytes read so far)",
                    crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
                    leg + 1
                )
            )
        );
        assert_eq!(
            view.parked_mount_table_bytes_for_test(),
            None,
            "nothing is held"
        );
        let after = full.snapshot();
        assert_eq!(
            (after.charged_bytes, after.refused),
            (before.charged_bytes, before.refused + 1),
            "the refusal charges nothing and is counted"
        );
        assert_eq!(
            mountinfo_discards_for_test() - discards,
            1,
            "the read is discarded"
        );
    }

    /// Healable-stop class at the parked slot (controller ruling N4): a
    /// pass cut short by its I/O ceiling, its work ceiling or its deadline
    /// re-parks the read under the same fd, so the next pass resumes from
    /// the kept bytes without reopening the table; a refusal (invalid
    /// table) and a changed generation discard it. Typed record per site:
    /// (error, parked bytes, opens) after pass 1, then the resumed text.
    #[test]
    fn healable_stops_re_park_the_mount_table_and_refusals_discard_it() {
        use std::io::Write as _;
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let grant = pool.reserver();
        let parking = Some(&grant);
        let table = compact_mount_table();
        let content = std::fs::read_to_string(table.path()).unwrap();
        let pid = 4242;
        let reason = |detail: &str| crate::discovery::scan::mount_table_read_reason(pid, detail);
        let roomy = || {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: u64::MAX,
                total_bytes: u64::MAX,
            })
        };
        let io = || {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: u64::MAX,
                total_bytes: 20,
            })
        };
        let work = || {
            let mut budget = roomy();
            budget.set_work_ceiling_for_test(0);
            budget
        };
        let deadline = || {
            let mut budget = roomy();
            budget.set_deadline(Some(1));
            budget
        };
        let sites: [(&str, CaptureWorkBudget, &str, u64); 3] = [
            (
                "io ceiling",
                io(),
                crate::discovery::scan::IO_CEILING_REASON,
                20,
            ),
            (
                "work ceiling",
                work(),
                crate::discovery::scan::WORK_CEILING_REASON,
                0,
            ),
            (
                "deadline",
                deadline(),
                crate::discovery::scan::SCAN_DEADLINE_REASON,
                0,
            ),
        ];
        for (site, mut budget, stop, parked) in sites {
            let slot = std::sync::Mutex::new(None);
            let opens = Cell::new(0u32);
            let open = || {
                opens.set(opens.get() + 1);
                std::fs::File::open(table.path())
            };
            let error =
                read_view_mountinfo_resumable(pid, &slot, parking, |_| false, &mut budget, open)
                    .expect_err("pass 1 stops short");
            let parked_now = slot
                .lock()
                .unwrap()
                .as_ref()
                .map(|parked: &ParkedMountTable| parked.progress.bytes_read());
            assert_eq!(
                (error, parked_now, opens.get()),
                (reason(stop), Some(parked), 1),
                "{site}: the stop re-parks its progress under the one open fd"
            );
            let discards = mountinfo_discards_for_test();
            let (_, text) = read_view_mountinfo_resumable(
                pid,
                &slot,
                parking,
                |_| false,
                &mut roomy(),
                || {
                    opens.set(opens.get() + 1);
                    std::fs::File::open(table.path())
                },
            )
            .unwrap_or_else(|error| panic!("{site}: the resumed read completes: {error}"));
            assert_eq!(
                text, content,
                "{site}: the resumed table is the whole table"
            );
            assert_eq!(opens.get(), 1, "{site}: the resume never reopens");
            assert_eq!(
                mountinfo_discards_for_test(),
                discards,
                "{site}: nothing discards"
            );
            assert!(
                slot.lock().unwrap().is_none(),
                "{site}: the completed read unparks"
            );
        }

        // Refusal twin: an invalid table refuses and discards its slot.
        let mut invalid = tempfile::NamedTempFile::new().unwrap();
        invalid.write_all(b"1 1 8:1 / /m rw\n\xff\n").unwrap();
        invalid.flush().unwrap();
        let slot = std::sync::Mutex::new(None);
        let error = read_view_mountinfo_resumable(
            pid,
            &slot,
            parking,
            |_| false,
            &mut roomy(),
            || std::fs::File::open(invalid.path()),
        )
        .expect_err("an invalid table refuses");
        assert!(
            error.starts_with(&reason("mount table is not valid UTF-8")),
            "{error}"
        );
        assert!(slot.lock().unwrap().is_none(), "a refusal never parks");

        // Generation twin: a stop re-parks, then a changed witness at the
        // resume discards the kept bytes and restarts from byte zero.
        let slot = std::sync::Mutex::new(None);
        let _ = read_view_mountinfo_resumable(
            pid,
            &slot,
            parking,
            |_| false,
            &mut io(),
            || std::fs::File::open(table.path()),
        )
        .expect_err("pass 1 stops short");
        let discards = mountinfo_discards_for_test();
        let (_, text) = read_view_mountinfo_resumable(
            pid,
            &slot,
            parking,
            |_| true,
            &mut roomy(),
            || std::fs::File::open(table.path()),
        )
        .unwrap();
        assert_eq!(text, content);
        assert_eq!(
            mountinfo_discards_for_test() - discards,
            1,
            "a changed generation discards the re-parked bytes"
        );
    }

    /// Terminal-stop twin at the parked slot (finding 5): a collection
    /// stop discards with its reason — it never parks the fd and bytes
    /// across a stop the capture will not heal.
    #[test]
    fn collection_stops_discard_the_mount_table_without_parking() {
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let grant = pool.reserver();
        let parking = Some(&grant);
        let table = compact_mount_table();
        let pid = 4242;
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        });
        budget
            .pass_owner()
            .set_scan_stop(crate::discovery::scan::COLLECTION_STOP_REASON);
        let slot = std::sync::Mutex::new(None);
        let before = pool.snapshot();
        let error = read_view_mountinfo_resumable(
            pid,
            &slot,
            parking,
            |_| false,
            &mut budget,
            || std::fs::File::open(table.path()),
        )
        .expect_err("a collection stop refuses");
        assert_eq!(
            error,
            crate::discovery::scan::mount_table_read_reason(
                pid,
                crate::discovery::scan::COLLECTION_STOP_REASON
            ),
            "the refusal names the stop"
        );
        assert!(
            slot.lock().unwrap().is_none(),
            "a terminal stop never parks its fd"
        );
        let after = pool.snapshot();
        assert_eq!(
            (after.charged_bytes, after.refused),
            (before.charged_bytes, before.refused),
            "a terminal stop leases no bytes and counts no refusal"
        );
    }

    /// Accessor twin (finding 3): the grant and slot predicates track the
    /// view exactly — granted-but-empty, parked, and resumed states.
    #[test]
    fn parked_mount_table_predicates_track_grant_and_slot() {
        let view = parking_view();
        assert!(
            view.mount_table_parking_granted(),
            "a granted view reports its grant"
        );
        assert!(
            !view.has_parked_mount_table(),
            "nothing parked before the first read"
        );
        let witness = MountChangeWitness::new();
        let expected = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(
            expected.len() as u64 > 2 * (MOUNT_LEG + 1),
            "non-vacuous: the host table spans several legs"
        );
        mount_pass(&view, MOUNT_LEG, |_| false).expect_err("pass 1 parks at the leg");
        assert!(
            view.has_parked_mount_table(),
            "the parked read reports its slot"
        );
        let mut text = None;
        for _ in 0..(expected.len() as u64 / MOUNT_LEG + 2) {
            if let Ok(done) = mount_pass(&view, MOUNT_LEG, |_| false) {
                text = Some(done);
                break;
            }
        }
        let text = text.expect("the parked read completes");
        assert!(!view.has_parked_mount_table(), "the completed read unparks");
        if !witness.changed() {
            assert_eq!(text, expected, "the resumed table is the whole table");
        }
        let plain = ProcessView::open(ProcessViewId(3), std::process::id()).unwrap();
        assert!(
            !plain.mount_table_parking_granted(),
            "an ungranted view reports no grant"
        );
        assert!(
            !plain.has_parked_mount_table(),
            "an ungranted view never parks"
        );
    }

    #[test]
    fn changed_generation_discards_the_parked_table_and_never_splices() {
        let view = parking_view();
        let reads = mountinfo_reads_for_test();
        let discards = mountinfo_discards_for_test();
        for _ in 0..3 {
            let error = mount_pass(&view, MOUNT_LEG, |_| true).unwrap_err();
            assert!(
                error.contains(crate::discovery::scan::MOUNTINFO_RESUME_REASON),
                "{error}"
            );
            assert_eq!(
                view.parked_mount_table_bytes_for_test(),
                Some(MOUNT_LEG + 1),
                "a discarded read restarts from byte zero"
            );
        }
        assert_eq!(
            mountinfo_discards_for_test() - discards,
            2,
            "passes 2 and 3 discard"
        );
        assert_eq!(
            mountinfo_reads_for_test() - reads,
            3,
            "each restart opens a fresh table"
        );
    }

    thread_local! {
        static DETECTOR_CALLS: Cell<u32> = const { Cell::new(0) };
    }

    /// Unchanged at the resume check, changed at the post-EOF check.
    fn changed_on_second_call(_: &std::fs::File) -> bool {
        DETECTOR_CALLS.with(|calls| {
            calls.set(calls.get() + 1);
            calls.get() == 2
        })
    }

    #[test]
    fn a_change_during_the_final_pass_discards_the_resumed_table() {
        let view = parking_view();
        // A compact pinned table: its size cannot change between the
        // reads below, so the leg sits exactly two bytes under it on any
        // host, busy or not.
        let table = compact_mount_table();
        let _pinned = view_filesystem::pin_mountinfo_for_test(table.path());
        let size = std::fs::read(table.path()).unwrap().len() as u64;
        // Pass one parks at a leg just under the table; pass two finishes.
        let leg = size - 2;
        assert!(mount_pass(&view, leg, |_| false).is_err());
        assert!(view.parked_mount_table_bytes_for_test().is_some());
        DETECTOR_CALLS.with(|calls| calls.set(0));
        let discards = mountinfo_discards_for_test();
        let error = mount_pass(&view, leg, changed_on_second_call).unwrap_err();
        assert!(
            error.contains(crate::discovery::scan::MOUNTINFO_GENERATION_CHANGED_REASON),
            "{error}"
        );
        assert_eq!(DETECTOR_CALLS.with(Cell::get), 2);
        assert_eq!(mountinfo_discards_for_test() - discards, 1);
        assert_eq!(view.parked_mount_table_bytes_for_test(), None);
    }
}
