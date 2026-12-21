//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, retained-root cgroup candidate discovery and fresh leaf sampling.
//! Candidates never authorize admission. Samples are endpoints, not continuous
//! residency, process/image identity, scope absence, or call-time authority.
//! Cancellation is cooperative: an in-flight filesystem syscall must return.

pub(crate) use scopekit_cgroup::walk::{CandidateQuota, CgroupWork};
pub(crate) use scopekit_cgroup::walk::{CollectionControl, CollectionStop};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) use walk::*;

const CHUNK: usize = 4096;
const DIRECTORY_FLAGS: u64 = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;

/// Units of collection work completed, published by the worker for stall
/// detection: past the run deadline the collection wait continues while
/// this advances and abandons only after a no-progress window. Bump after
/// each completed bounded step (a returned read, a scanned member, a
/// charged work unit) — never before the step, so a wedged step publishes
/// nothing and a slow-but-progressing worker keeps its evidence.
#[derive(Clone, Debug, Default)]
pub(crate) struct CollectionProgress {
    completed: Arc<AtomicU64>,
}

impl CollectionProgress {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Records one more completed bounded step.
    pub(crate) fn bump(&self) {
        self.completed.fetch_add(1, Ordering::Release);
    }

    /// Units completed so far (monotonic per collection).
    pub(crate) fn get(&self) -> u64 {
        self.completed.load(Ordering::Acquire)
    }
}

/// Private safety ceilings, not a qualified release workload envelope.
#[derive(Clone, Debug)]
pub(crate) struct CgroupWalkLimits {
    pub(crate) directories: usize,
    pub(crate) depth: usize,
    pub(crate) members: usize,
    pub(crate) file_bytes: usize,
    pub(crate) total_bytes: usize,
    pub(crate) path_bytes: usize,
    pub(crate) work_units: usize,
    pub(crate) open_fds: usize,
}
impl Default for CgroupWalkLimits {
    fn default() -> Self {
        Self {
            directories: 4096,
            depth: 64,
            members: 65536,
            file_bytes: 1 << 20,
            total_bytes: 8 << 20,
            path_bytes: 1 << 20,
            // The per-pass work allowance: a pass that does not fit
            // resumes next pass from its walk continuation and decode
            // cursors instead of restarting, so the allowance bounds
            // one pass, never whether a provider is ever found. The
            // cgroup pass window carries the same ceiling; the two
            // counters charge 1:1, so they must stay equal.
            work_units: 1 << 20,
            open_fds: 70,
        }
    }
}
/// One transaction allowance for discovery, grouped begin/end samples, and
/// caller-charged sweep/scan/confirmation work. Sample answers reuse candidate
/// slots, but all grouping/output allocation and nonmatching parse work counts.
/// Begin each collection with next_candidates to account its live continuation.
pub(crate) struct CgroupWalkBudget {
    limits: CgroupWalkLimits,
    pub(crate) used: CgroupWork,
    file_reads: BTreeMap<(u64, u64), usize>,
    candidate_pids: BTreeSet<u32>,
    retained_fds: usize,
    slice_end: Option<usize>,
    /// Stall-detection sink, installed by the cgroup collector only:
    /// each successful charge then bumps it once, so a past-deadline wait
    /// can tell a progressing walk from a wedged one.
    progress: Option<CollectionProgress>,
}
impl CgroupWalkBudget {
    pub(crate) fn new(limits: CgroupWalkLimits) -> Self {
        Self {
            limits,
            used: CgroupWork::default(),
            file_reads: BTreeMap::new(),
            candidate_pids: BTreeSet::new(),
            retained_fds: 0,
            slice_end: None,
            progress: None,
        }
    }
    /// Installs the stall-detection sink (cgroup collector only).
    pub(crate) fn set_progress(&mut self, progress: CollectionProgress) {
        self.progress = Some(progress);
    }
    pub(crate) fn charge_work(
        &mut self,
        control: &CollectionControl,
        units: usize,
    ) -> Result<(), CollectionOutcome> {
        checkpoint(control)?;
        if units > self.limits.work_units.saturating_sub(self.used.units) {
            return Err(incomplete(CgroupIncomplete::WorkLimit));
        }
        if self
            .slice_end
            .is_some_and(|end| units > end.saturating_sub(self.used.units))
        {
            return Err(incomplete(CgroupIncomplete::DiscoverySlice));
        }
        self.used.units += units;
        // A successful charge is a completed bounded step for stall
        // detection (no-op unless the cgroup collector installed the
        // sink): one heartbeat per charge call, not per unit. Only
        // successful charges bump: refused work never ran.
        if let Some(progress) = &self.progress {
            progress.bump();
        }
        Ok(())
    }
    /// Units still chargeable under the work allowance and the
    /// discovery slice, mirroring [`Self::charge_work`]'s two bounds.
    #[cfg(test)]
    pub(crate) fn remaining_work_for_test(&self) -> usize {
        let end = self.slice_end.map_or(self.limits.work_units, |end| {
            end.min(self.limits.work_units)
        });
        end.saturating_sub(self.used.units)
    }
    fn directory(&mut self) -> Result<(), CollectionOutcome> {
        charge(
            &mut self.used.directories,
            1,
            self.limits.directories,
            CgroupIncomplete::DirectoryLimit,
        )
    }
    fn path(&mut self, bytes: usize) -> Result<(), CollectionOutcome> {
        charge(
            &mut self.used.path_bytes,
            bytes,
            self.limits.path_bytes,
            CgroupIncomplete::PathBytesLimit,
        )
    }
    fn candidate(
        &mut self,
        pid: u32,
        control: &CollectionControl,
    ) -> Result<(), CollectionOutcome> {
        if !self.candidate_pids.contains(&pid) {
            self.charge_work(control, 1)?;
            charge(
                &mut self.used.members,
                1,
                self.limits.members,
                CgroupIncomplete::MemberLimit,
            )?;
            self.candidate_pids.insert(pid);
        }
        Ok(())
    }
    fn fds(&mut self, count: usize) -> Result<(), CollectionOutcome> {
        if count > self.limits.open_fds {
            return Err(incomplete(CgroupIncomplete::FdLimit));
        }
        self.used.peak_open_fds = self.used.peak_open_fds.max(count);
        Ok(())
    }
    fn read_len(&self, key: (u64, u64)) -> Result<usize, CollectionOutcome> {
        let file_left = self
            .limits
            .file_bytes
            .saturating_sub(self.file_reads.get(&key).copied().unwrap_or(0));
        if file_left == 0 {
            return Err(incomplete(CgroupIncomplete::FileBytesLimit));
        }
        let total_left = self
            .limits
            .total_bytes
            .saturating_sub(self.used.membership_bytes);
        if total_left == 0 {
            return Err(incomplete(CgroupIncomplete::TotalBytesLimit));
        }
        Ok(CHUNK.min(file_left).min(total_left))
    }
    fn read_bytes(&mut self, key: (u64, u64), bytes: usize) {
        self.used.membership_bytes += bytes;
        *self.file_reads.entry(key).or_default() += bytes;
    }
}
fn charge(
    used: &mut usize,
    amount: usize,
    limit: usize,
    reason: CgroupIncomplete,
) -> Result<(), CollectionOutcome> {
    if amount > limit.saturating_sub(*used) {
        return Err(incomplete(reason));
    }
    *used += amount;
    Ok(())
}
/// Finite reasons never carry descendant names, paths, or malformed PID text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CgroupIncomplete {
    DirectoryLimit,
    DepthLimit,
    MemberLimit,
    FileBytesLimit,
    TotalBytesLimit,
    PathBytesLimit,
    WorkLimit,
    FdLimit,
    MalformedMembership,
    UnreadableMembership,
    UnreadableDirectory,
    ReplacedDirectory,
    UnsupportedMembership,
    ChangedMembership,
    Continuation,
    DiscoverySlice,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CollectionOutcome {
    Complete,
    Incomplete(CgroupIncomplete),
    Cancelled(CollectionStop),
}
fn incomplete(reason: CgroupIncomplete) -> CollectionOutcome {
    CollectionOutcome::Incomplete(reason)
}
fn checkpoint(control: &CollectionControl) -> Result<(), CollectionOutcome> {
    control.check().map_err(CollectionOutcome::Cancelled)
}
/// Bounded root-relative scheduling hint; not current membership evidence.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct MemberLocator {
    relative: PathBuf,
    device: u64,
    inode: u64,
}
impl MemberLocator {
    fn key(&self) -> (u64, u64) {
        (self.device, self.inode)
    }
    fn bytes(&self) -> usize {
        self.relative.as_os_str().as_bytes().len()
    }
}
pub(crate) struct CandidateBatch {
    pub(crate) candidates: BTreeMap<u32, MemberLocator>,
    /// A complete traversal still supplies only candidates, never scope absence.
    pub(crate) outcome: CollectionOutcome,
    pub(crate) work: CgroupWork,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MembershipOutcome {
    Present,
    AbsentAtLeaf,
    Unknown(CgroupIncomplete),
    Cancelled(CollectionStop),
}
pub(crate) struct MembershipSamples {
    observations: BTreeMap<u32, MembershipOutcome>,
    request_groups: BTreeMap<u32, usize>,
    groups: Vec<SampleGroup>,
    /// Completion of these requests only, not a census or residency receipt.
    pub(crate) outcome: CollectionOutcome,
    pub(crate) work: CgroupWork,
}
impl MembershipSamples {
    /// Resolve one requested PID without materializing a bulk fallback after
    /// exhaustion. Missing/unstarted requests remain unknown; group replacement
    /// invalidates that group's observations without rewriting every entry.
    pub(crate) fn answer(&self, pid: u32) -> MembershipOutcome {
        if let Some(index) = self.request_groups.get(&pid) {
            let group = &self.groups[*index];
            if !group.invalidated
                && let Some(answer) = self.observations.get(&pid)
            {
                return *answer;
            }
            if let Some(fallback) = group.fallback {
                return fallback;
            }
        }
        match self.outcome {
            CollectionOutcome::Incomplete(reason) => MembershipOutcome::Unknown(reason),
            CollectionOutcome::Cancelled(reason) => MembershipOutcome::Cancelled(reason),
            CollectionOutcome::Complete => {
                MembershipOutcome::Unknown(CgroupIncomplete::Continuation)
            }
        }
    }
}
#[derive(Default)]
struct SampleGroup {
    fallback: Option<MembershipOutcome>,
    invalidated: bool,
}
#[derive(Clone, Copy)]
enum Record {
    Pid(u32),
    Malformed,
    Eof,
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct ContentStamp {
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl ContentStamp {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}
struct MemberStream {
    file: File,
    stamp: ContentStamp,
    buffer: [u8; CHUNK],
    available: usize,
    cursor: usize,
    number: u32,
    digits: usize,
    bad: bool,
    eof: bool,
    pending: Option<Record>,
}
struct ReadContext<'a> {
    root: &'a File,
    locator: &'a MemberLocator,
    budget: &'a mut CgroupWalkBudget,
    control: &'a CollectionControl,
    live_fds: usize,
}
impl MemberStream {
    fn new(file: File, stamp: ContentStamp) -> Self {
        Self {
            file,
            stamp,
            buffer: [0; CHUNK],
            available: 0,
            cursor: 0,
            number: 0,
            digits: 0,
            bad: false,
            eof: false,
            pending: None,
        }
    }
    fn finish_line(&mut self) -> Record {
        let result = if self.digits != 0 && !self.bad && self.number != 0 {
            Record::Pid(self.number)
        } else {
            Record::Malformed
        };
        self.number = 0;
        self.digits = 0;
        self.bad = false;
        result
    }
    fn peek(&mut self, context: &mut ReadContext<'_>) -> Result<Record, CollectionOutcome> {
        checkpoint(context.control)?;
        if let Some(record) = self.pending {
            return Ok(record);
        }
        loop {
            if self.cursor == self.available {
                if self.eof {
                    let record = if self.digits != 0 || self.bad {
                        self.finish_line()
                    } else {
                        Record::Eof
                    };
                    self.pending = Some(record);
                    return Ok(record);
                }
                context.budget.charge_work(context.control, 1)?;
                let metadata = self
                    .file
                    .metadata()
                    .map_err(|_| incomplete(CgroupIncomplete::UnreadableMembership))?;
                checkpoint(context.control)?;
                // Not a freshness proof. Detectable rewrites invalidate the
                // stream before new bytes can be stitched onto old parser state.
                if ContentStamp::from_metadata(&metadata) != self.stamp {
                    return Err(incomplete(CgroupIncomplete::ChangedMembership));
                }
                let len = context.budget.read_len(context.locator.key())?;
                // Sequential read retains the kernel's seq_file iterator. No
                // lseek/pread or reopened nonzero offset can replay its prefix.
                // SAFETY: file and fixed writable buffer are valid, len bounded.
                let amount = unsafe {
                    libc::read(self.file.as_raw_fd(), self.buffer.as_mut_ptr().cast(), len)
                };
                if amount < 0 {
                    checkpoint(context.control)?;
                    return Err(incomplete(CgroupIncomplete::UnreadableMembership));
                }
                self.available = amount as usize;
                self.cursor = 0;
                self.eof = amount == 0;
                context
                    .budget
                    .read_bytes(context.locator.key(), self.available);
                checkpoint(context.control)?;
                validate(
                    context.root,
                    context.locator,
                    context.budget,
                    context.control,
                    context.live_fds,
                )?;
                continue;
            }
            context.budget.charge_work(context.control, 1)?;
            let byte = self.buffer[self.cursor];
            self.cursor += 1;
            if byte == b'\n' {
                let record = self.finish_line();
                self.pending = Some(record);
                return Ok(record);
            }
            if byte.is_ascii_digit() {
                self.digits = self.digits.saturating_add(1);
                if let Some(next) = self
                    .number
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(u32::from(byte - b'0')))
                {
                    self.number = next;
                } else {
                    self.bad = true;
                }
                if self.digits > 10 {
                    self.bad = true;
                }
            } else {
                self.bad = true;
            }
        }
    }
    fn accept(&mut self) {
        self.pending = None;
    }
}
struct WalkFrame {
    directory: File,
    locator: MemberLocator,
    stream: Option<MemberStream>,
    members_done: bool,
    entries: [u8; CHUNK],
    available: usize,
    cursor: usize,
}
impl WalkFrame {
    fn new(directory: File, locator: MemberLocator) -> Self {
        Self {
            directory,
            locator,
            stream: None,
            members_done: false,
            entries: [0; CHUNK],
            available: 0,
            cursor: 0,
        }
    }
}
/// Per-run DFS scheduling state: depth-bounded directory descriptors and exactly
/// one active membership stream with fixed unread/parser storage. Cached records
/// remain candidates; a resumed batch can never establish complete absence.
#[derive(Default)]
pub(crate) struct CgroupWalkState {
    root: Option<(u64, u64)>,
    frames: Vec<WalkFrame>,
    path_bytes: usize,
}
impl CgroupWalkState {
    fn pop(&mut self) {
        if let Some(frame) = self.frames.pop() {
            self.path_bytes -= frame.locator.bytes();
        }
    }
    fn fd_count(&self) -> usize {
        self.frames.len()
            + self
                .frames
                .iter()
                .filter(|frame| frame.stream.is_some())
                .count()
    }
}

/// Opens only paths relative to the retained root. NO_XDEV also refuses a bind
/// mount that would make an outside cgroup appear beneath this path. If the
/// kernel/security policy refuses constrained lookup, discovery fails closed.
fn open_relative(
    root: &File,
    relative: &Path,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    live_fds: usize,
) -> Result<File, CollectionOutcome> {
    budget.charge_work(control, 1)?;
    budget.fds(live_fds + 1)?;
    let bytes = if relative.as_os_str().is_empty() {
        b".".as_slice()
    } else {
        relative.as_os_str().as_bytes()
    };
    let path =
        CString::new(bytes).map_err(|_| incomplete(CgroupIncomplete::UnreadableDirectory))?;
    // SAFETY: zero initializes every current/future field of this plain kernel
    // input structure; libc marks it non-exhaustive.
    let mut how = unsafe { std::mem::zeroed::<libc::open_how>() };
    how.flags = DIRECTORY_FLAGS;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: root is retained, path is NUL-terminated, and how is a complete
    // kernel input structure with the specified length.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        checkpoint(control)?;
        return Err(incomplete(CgroupIncomplete::UnreadableDirectory));
    }
    // SAFETY: a successful openat2 returned a new, owned descriptor.
    let directory = unsafe { File::from_raw_fd(fd as _) };
    checkpoint(control)?;
    Ok(directory)
}
fn locator(
    directory: &File,
    relative: PathBuf,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
) -> Result<MemberLocator, CollectionOutcome> {
    budget.charge_work(control, 1)?;
    let metadata = directory
        .metadata()
        .map_err(|_| incomplete(CgroupIncomplete::UnreadableDirectory))?;
    checkpoint(control)?;
    if !metadata.is_dir() {
        return Err(incomplete(CgroupIncomplete::UnreadableDirectory));
    }
    Ok(MemberLocator {
        relative,
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}
fn validate(
    root: &File,
    member: &MemberLocator,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    live_fds: usize,
) -> Result<(), CollectionOutcome> {
    let directory =
        open_relative(root, &member.relative, budget, control, live_fds).map_err(|outcome| {
            if outcome == incomplete(CgroupIncomplete::UnreadableDirectory) {
                incomplete(CgroupIncomplete::ReplacedDirectory)
            } else {
                outcome
            }
        })?;
    budget.charge_work(control, 1)?;
    let metadata = directory
        .metadata()
        .map_err(|_| incomplete(CgroupIncomplete::ReplacedDirectory))?;
    checkpoint(control)?;
    if (metadata.dev(), metadata.ino()) != member.key() {
        return Err(incomplete(CgroupIncomplete::ReplacedDirectory));
    }
    Ok(())
}
fn open_members(
    directory: &File,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    live_fds: usize,
) -> Result<(File, ContentStamp), CollectionOutcome> {
    budget.charge_work(control, 1)?;
    budget.fds(live_fds + 1)?;
    let path = c"cgroup.procs";
    // SAFETY: open_how is a plain kernel input; initialize future fields too.
    let mut how = unsafe { std::mem::zeroed::<libc::open_how>() };
    how.flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the retained directory and terminated constant path are valid.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            directory.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        checkpoint(control)?;
        return Err(incomplete(CgroupIncomplete::UnreadableMembership));
    }
    // SAFETY: successful openat2 returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd as _) };
    budget.charge_work(control, 1)?;
    let metadata = file
        .metadata()
        .map_err(|_| incomplete(CgroupIncomplete::UnreadableMembership))?;
    checkpoint(control)?;
    if !metadata.is_file() {
        return Err(incomplete(CgroupIncomplete::UnsupportedMembership));
    }
    let stamp = ContentStamp::from_metadata(&metadata);
    Ok((file, stamp))
}

#[cfg(test)]
mod tests;

mod walk;
