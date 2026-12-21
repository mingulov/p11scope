//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Transient filesystem access for a retained group whose leader exited.

use super::*;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_MEMBERS: usize = 128;
const STAT_LIMIT: usize = 4096;
const STATUS_LIMIT: usize = 8192;
const PROOF_GRACE: Duration = Duration::from_secs(1);
const PF_EXITING: u32 = 4;

#[cfg(test)]
thread_local! {
    static PINNED_MOUNTINFO: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct PinnedMountinfoGuard {
    previous: Option<PathBuf>,
}

#[cfg(test)]
impl Drop for PinnedMountinfoGuard {
    fn drop(&mut self) {
        PINNED_MOUNTINFO.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

/// Pins `ViewFilesystem::open_mountinfo` on the current thread to a static file
/// snapshot of a live mountinfo table so budget-boundary tests stay immune to
/// concurrent host mount-namespace edits.
#[cfg(test)]
pub(crate) fn pin_mountinfo_for_test(path: &Path) -> PinnedMountinfoGuard {
    let previous = PINNED_MOUNTINFO.with(|slot| slot.borrow_mut().replace(path.to_path_buf()));
    PinnedMountinfoGuard { previous }
}

/// One allowance for an entire serial cold-snapshot stage, never per PID.
pub(crate) fn cold_filesystem_deadline(work: &CaptureWorkBudget) -> Instant {
    let now = Instant::now();
    let grace = now + PROOF_GRACE;
    match work.effective_deadline_ns() {
        Some(limit) => crate::attach::monotonic_ns()
            .and_then(|clock| limit.checked_sub(clock))
            .and_then(|left| now.checked_add(Duration::from_nanos(left)))
            .map_or(now, |deadline| deadline.min(grace)),
        None => grace,
    }
}

/// Classify only an advisory snapshot's empty/unavailable leader row. This
/// does not grant process authority; any cold read still acquires its own
/// original pin and complete live-member proof under the same allowance.
pub(crate) fn snapshot_leader_is_zombie(
    pid: u32,
    work: &mut CaptureWorkBudget,
    deadline: Instant,
) -> Result<bool, String> {
    let deadline = deadline.min(cold_filesystem_deadline(work));
    spend(work, deadline, 1)?;
    let file = std::fs::File::open(format!("/proc/{pid}/stat"))
        .map_err(|error| format!("maps snapshot leader metadata unavailable: {error}"))?;
    let stat = read_bounded(file, STAT_LIMIT, work, deadline)?;
    let end = stat
        .rfind(')')
        .ok_or("maps snapshot leader stat is malformed")?;
    let state = stat[end + 1..]
        .split_whitespace()
        .next()
        .ok_or("maps snapshot leader state is unavailable")?;
    Ok(state == "Z")
}

/// Advisory snapshots may hold fresh process custody, but return no view,
/// admission or member capability that could renew an older owner.
pub(crate) fn with_cold_snapshot_filesystem<T>(
    pid: u32,
    work: &mut CaptureWorkBudget,
    deadline: Instant,
    read: impl FnOnce(&ViewFilesystem<'_>, &mut CaptureWorkBudget) -> Result<T, String>,
) -> Result<T, String> {
    spend(work, deadline, 1)?;
    let pin = PidPin::open(pid)?;
    let filesystem = ViewFilesystem::open_before(&pin, true, work, deadline, || {})?;
    filesystem.validate(work)?;
    let result = read(&filesystem, work);
    filesystem.validate(work)?;
    result
}

#[derive(Clone, Copy)]
struct Task {
    birth: u64,
    state: u8,
    flags: u32,
}

impl Task {
    fn live(self) -> bool {
        matches!(
            self.state,
            b'R' | b'S' | b'D' | b'T' | b't' | b'I' | b'P' | b'W'
        ) && self.flags & PF_EXITING == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RootIdentity {
    device: u64,
    inode: u64,
    mount: u64,
}

struct Filesystem {
    // Holding this fd prevents namespace-inode reuse during the proof.
    _namespace: std::fs::File,
    root: std::fs::File,
    namespace_id: MountNamespaceId,
    root_id: RootIdentity,
}

struct Member {
    directory: OwnedFd,
    tid: u32,
    birth: u64,
}

struct ColdFilesystem<'a> {
    original: ProcPin<'a>,
    members: Vec<Member>,
    filesystem: Filesystem,
    deadline: Instant,
}

/// This owns no semantic or LIVE_MINTS authority. All cold descriptors are
/// transient and close at the end of one bounded filesystem operation.
pub(crate) struct ViewFilesystem<'a> {
    pin: &'a PidPin,
    namespace: MountNamespaceId,
    cold: Option<ColdFilesystem<'a>>,
}

fn spend(work: &mut CaptureWorkBudget, deadline: Instant, units: u64) -> Result<(), String> {
    if let Some(reason) = work.stopped_now() {
        return Err(reason.into());
    }
    if Instant::now() >= deadline {
        return Err("cold process filesystem proof deadline exhausted".into());
    }
    work.spend(units).map_err(str::to_owned)
}

fn fd_path(directory: BorrowedFd<'_>, suffix: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{suffix}", directory.as_raw_fd()))
}

fn read_bounded(
    file: std::fs::File,
    limit: usize,
    work: &mut CaptureWorkBudget,
    deadline: Instant,
) -> Result<String, String> {
    spend(work, deadline, 1)?;
    let allowed = work.allowed_io(0, limit + 1);
    if allowed == 0 {
        work.note_io_refusal();
        return Err("cold process filesystem metadata I/O is unavailable".into());
    }
    let mut bytes = Vec::new();
    let read = file.take(allowed as u64).read_to_end(&mut bytes);
    work.record_io(bytes.len());
    read.map_err(|error| format!("cold process filesystem metadata unreadable: {error}"))?;
    spend(work, deadline, 1)?;
    if bytes.len() > limit || bytes.len() == allowed {
        if allowed <= limit && bytes.len() == allowed {
            work.note_io_refusal();
        }
        return Err("cold process filesystem metadata is truncated or over budget".into());
    }
    String::from_utf8(bytes).map_err(|error| error.to_string())
}

fn text_at(
    directory: BorrowedFd<'_>,
    name: &std::ffi::CStr,
    limit: usize,
    work: &mut CaptureWorkBudget,
    deadline: Instant,
) -> Result<String, String> {
    spend(work, deadline, 1)?;
    let file = std::fs::File::from(relative_proc_open(directory, name)?);
    read_bounded(file, limit, work, deadline)
}

fn task_at(
    directory: BorrowedFd<'_>,
    name: &std::ffi::CStr,
    work: &mut CaptureWorkBudget,
    deadline: Instant,
) -> Result<Task, String> {
    task_from_stat(&text_at(directory, name, STAT_LIMIT, work, deadline)?)
}

/// One task's birth, state and flags from its whole stat record.
fn task_from_stat(stat: &str) -> Result<Task, String> {
    let end = stat
        .rfind(')')
        .ok_or("cold process task stat is malformed")?;
    Ok(Task {
        birth: start_time_from_stat(stat).map_err(|error| error.to_string())?,
        state: stat[end + 1..]
            .split_whitespace()
            .next()
            .and_then(|word| word.as_bytes().first())
            .copied()
            .ok_or("cold process task state is unavailable")?,
        flags: stat_flags_from_stat_text(stat).ok_or("cold process task flags are unavailable")?,
    })
}

/// One task's stat record read whole through the metered primitives.
/// `None` is a refused admission.
fn metered_task(path: &str, admit: &mut dyn FnMut() -> bool) -> Option<Result<Task, String>> {
    Some(match metered_io::read_record(path, STAT_LIMIT, admit)? {
        Ok(bytes) => task_from_stat(&String::from_utf8_lossy(&bytes)),
        Err(error) => Err(format!("cold process task stat unreadable: {error}")),
    })
}

/// The sorted non-leader task ids of `pid`, from one metered directory
/// open and one admitted `getdents64` per batch. `None` is a refused
/// admission; more than [`MAX_MEMBERS`] members fails closed.
fn metered_task_ids(pid: u32, admit: &mut dyn FnMut() -> bool) -> Option<Result<Vec<u32>, String>> {
    let mut directory =
        match metered_io::MeteredFile::directory(&format!("/proc/{pid}/task"), admit)? {
            Ok(directory) => directory,
            Err(error) => {
                return Some(Err(format!(
                    "cold process task census unavailable: {error}"
                )));
            }
        };
    let mut tids = Vec::new();
    let mut buffer = vec![0u8; 4096];
    // Every batch holds at least one record, so the census of at most
    // MAX_MEMBERS + 3 entries ends within that many batches.
    for _ in 0..MAX_MEMBERS + 4 {
        let read = match directory.getdents(&mut buffer, admit)? {
            Ok(0) => {
                tids.sort_unstable();
                return Some(if tids.is_empty() {
                    Err("cold process filesystem has no proven live nonleader".into())
                } else {
                    Ok(tids)
                });
            }
            Ok(read) => read,
            Err(error) => {
                return Some(Err(format!(
                    "cold process task census unavailable: {error}"
                )));
            }
        };
        for name in metered_io::dirent_names(&buffer[..read.min(buffer.len())]) {
            if name == b"." || name == b".." {
                continue;
            }
            let Some(tid) = std::str::from_utf8(&name)
                .ok()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                return Some(Err("cold process task census is malformed".into()));
            };
            if tid == pid {
                continue;
            }
            if tids.len() == MAX_MEMBERS {
                return Some(Err(
                    "cold process filesystem member capacity 128 exhausted; namespace remains unproven".into(),
                ));
            }
            tids.push(tid);
        }
    }
    Some(Err("cold process task census did not end".into()))
}

/// The original leader's stat under the retained pin: its birth and the
/// Z boundary.
fn metered_leader_at_z(
    pin: &PidPin,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Result<(), String>> {
    let leader = match metered_task(&format!("/proc/{}/stat", pin.pid()), admit)? {
        Ok(leader) => leader,
        Err(error) => return Some(Err(error)),
    };
    Some(
        if Some(leader.birth) != pin.start_time() || leader.state != b'Z' {
            Err("cold process filesystem requires the original leader at Z".into())
        } else {
            Ok(())
        },
    )
}

/// The original thread group is still running (its pin proves current).
fn metered_group_current(
    pin: &PidPin,
    admit: &mut dyn FnMut() -> bool,
) -> Option<Result<(), String>> {
    Some(match pin.metered_generation(admit)? {
        GenerationProof::Current => Ok(()),
        GenerationProof::Changed => {
            Err("original process exited during cold filesystem proof".into())
        }
        GenerationProof::Unknown => {
            Err("cannot prove the original process generation during cold filesystem proof".into())
        }
    })
}

/// One census member's root as `statx(2)` names it: compared only with
/// the other members' roots of the same census.
#[derive(Clone, Copy, PartialEq, Eq)]
struct CensusRoot {
    device: (u32, u32),
    inode: u64,
    mount: u64,
}

/// The cold retained-member closing proof through the metered
/// primitives, one admitted unit per native call and none retried:
/// the original group runs (pin), its leader is the original at Z, then
/// for every member of a task census: a live stat, its mount namespace
/// (equal to `retained`) and root (device, inode and mount id, shared by
/// all members), and a second live stat of the same birth; then the same
/// census, the leader still at Z and the group still running. Every path
/// is read under the pin bracket, so the pid cannot be reused, and each
/// member under its own birth bracket. `observed_z` runs once the leader
/// is proved at Z. `None` is a refused admission (the proof resumes on a
/// later pass).
pub(crate) fn metered_cold_closing_proof(
    pin: &PidPin,
    retained: MountNamespaceId,
    admit: &mut dyn FnMut() -> bool,
    observed_z: impl FnOnce(),
) -> Option<Result<(), String>> {
    macro_rules! proven {
        ($step:expr) => {
            match $step? {
                Ok(value) => value,
                Err(reason) => return Some(Err(reason)),
            }
        };
    }
    let pid = pin.pid();
    proven!(metered_group_current(pin, admit));
    proven!(metered_leader_at_z(pin, admit));
    observed_z();
    let tids = proven!(metered_task_ids(pid, admit));
    let mut shared: Option<CensusRoot> = None;
    for tid in &tids {
        let base = format!("/proc/{pid}/task/{tid}");
        let before = proven!(metered_task(&format!("{base}/stat"), admit));
        if !before.live() {
            return Some(Err(
                "cold process task census contains an unproven or exiting member".into(),
            ));
        }
        // Keep the retained `st_dev`/`st_ino` device domain (`stat`, not `statx`).
        let namespace_path = format!("{base}/ns/mnt");
        let namespace = match scopekit_procfs::metered::stat_path(&namespace_path, admit)? {
            Ok(stat) => MountNamespaceId {
                device: stat.st_dev,
                inode: stat.st_ino,
            },
            Err(error) => {
                return Some(Err(format!(
                    "cold member mount namespace unavailable: {error}"
                )));
            }
        };
        if let Err(reason) = ensure_same_mount_namespace(retained, namespace) {
            return Some(Err(reason));
        }
        let root = match metered_io::statx_path(&format!("{base}/root"), admit)? {
            // Members compare among themselves only, so the root keeps
            // statx's own (major, minor) device pair: no `st_dev` bridge.
            Ok(stat) => CensusRoot {
                device: (stat.stx_dev_major, stat.stx_dev_minor),
                inode: stat.stx_ino,
                mount: stat.stx_mnt_id,
            },
            Err(error) => return Some(Err(format!("cold member root unavailable: {error}"))),
        };
        if *shared.get_or_insert(root) != root {
            return Some(Err("cold process filesystem is ambiguous: live members do not share one mount namespace and root".into()));
        }
        let after = proven!(metered_task(&format!("{base}/stat"), admit));
        if after.birth != before.birth || !after.live() {
            return Some(Err(
                "cold process member changed while its filesystem was checked".into(),
            ));
        }
    }
    if proven!(metered_task_ids(pid, admit)) != tids {
        return Some(Err(
            "cold process task census changed; filesystem remains unproven".into(),
        ));
    }
    proven!(metered_leader_at_z(pin, admit));
    proven!(metered_group_current(pin, admit));
    Some(Ok(()))
}

fn task_ids(
    original: &ProcPin<'_>,
    work: &mut CaptureWorkBudget,
    deadline: Instant,
) -> Result<Vec<u32>, String> {
    spend(work, deadline, 1)?;
    let entries = std::fs::read_dir(fd_path(original.directory.as_fd(), "task"))
        .map_err(|error| format!("cold process task census unavailable: {error}"))?;
    let mut tids = Vec::new();
    for entry in entries {
        spend(work, deadline, 1)?;
        let tid = entry
            .map_err(|error| error.to_string())?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .ok_or("cold process task census is malformed")?;
        if tid == original.pin.pid() {
            continue;
        }
        if tids.len() == MAX_MEMBERS {
            return Err(
                "cold process filesystem member capacity 128 exhausted; namespace remains unproven"
                    .into(),
            );
        }
        tids.push(tid);
    }
    tids.sort_unstable();
    if tids.is_empty() {
        return Err("cold process filesystem has no proven live nonleader".into());
    }
    Ok(tids)
}

fn filesystem_at(
    member: &Member,
    work: &mut CaptureWorkBudget,
    deadline: Instant,
) -> Result<Filesystem, String> {
    spend(work, deadline, 2)?;
    let namespace = std::fs::File::open(fd_path(member.directory.as_fd(), "ns/mnt"))
        .map_err(|error| format!("cold member mount namespace unavailable: {error}"))?;
    let metadata = namespace.metadata().map_err(|error| error.to_string())?;
    let namespace_id = MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(fd_path(member.directory.as_fd(), "root"))
        .map_err(|error| format!("cold member root unavailable: {error}"))?;
    spend(work, deadline, 1)?;
    let metadata = root.metadata().map_err(|error| error.to_string())?;
    let info = std::fs::File::open(format!("/proc/self/fdinfo/{}", root.as_raw_fd()))
        .map_err(|error| error.to_string())?;
    let text = read_bounded(info, STAT_LIMIT, work, deadline)?;
    // The cold member must prove the mount id in the first field.
    // A malformed first field must not borrow a later value as identity
    // evidence; unlike fanotify, this read is an acquisition proof.
    let mount = scopekit_procfs::fdinfo::fdinfo_mnt_id_first_trimmed(&text)
        .ok_or("cold member root mount identity unavailable")?;
    Ok(Filesystem {
        _namespace: namespace,
        root,
        namespace_id,
        root_id: RootIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
            mount,
        },
    })
}

fn same_filesystem(left: &Filesystem, right: &Filesystem) -> bool {
    left.namespace_id == right.namespace_id && left.root_id == right.root_id
}

/// A mapping-driven open failure: the user-facing reason, plus the target
/// root's display when that root is foreign (differs from the observer's).
/// Same-root failures keep today's per-object reasons byte-identical.
/// `errno` carries the open(2)-family errno when the failure came from
/// opening (the root handle or the `openat2` resolution); precondition,
/// size, type and reopen refusals carry `None` and never authorize a
/// fallback. The scan reads it to detect an unreachable target root
/// (`ESRCH` under a live generation pin: a sandbox jail, not an exit).
#[derive(Debug, Clone)]
pub(crate) struct MappedOpenError {
    pub reason: String,
    pub foreign_target_root: Option<String>,
    pub errno: Option<i32>,
}

impl MappedOpenError {
    /// The stored gap reason for this open failure: only a retained-root
    /// open failure gains the target-root suffix that names the foreign
    /// root; a size-cap or precondition refusal keeps its exact wording
    /// and its own record. The single owner of the suffix rule — the
    /// scan's `foreign_root_skips` and the pin path both format through
    /// here, and the renderers parse it back.
    pub(crate) fn gap_reason(&self) -> String {
        match &self.foreign_target_root {
            Some(root)
                if self
                    .reason
                    .starts_with("opening object within retained target root:") =>
            {
                format!(
                    "{} (target root {} differs from the observer root)",
                    self.reason, root
                )
            }
            _ => self.reason.clone(),
        }
    }
}

/// Whether the observer may retry a mapping open in its own root: only a
/// chroot-like view qualifies — the target root differs from the observer's,
/// but both share one mount namespace, so the target's mount table resolves
/// a host fd and maps renders host identities. A foreign mount namespace
/// (containers) never falls back: the host path may name another filesystem
/// entirely.
fn host_fallback_allowed(
    target_root: (u64, u64),
    observer_root: (u64, u64),
    target_mount_ns: MountNamespaceId,
    observer_mount_ns: MountNamespaceId,
) -> bool {
    target_root != observer_root && target_mount_ns == observer_mount_ns
}

/// Whether a target-root open failure may retry on the host: only a
/// resolution failure (a path missing under a chroot) in a chroot-like
/// view (foreign root, shared mount namespace). A precondition, size,
/// type or reopen refusal never retries, whatever the view; a foreign
/// mount namespace (containers) never retries, whatever the failure;
/// an unstated identity fails closed.
fn fallback_allowed(
    failure: &RootedOpenFailure,
    target_root: Option<(u64, u64)>,
    observer_root: Option<(u64, u64)>,
    target_mount_ns: MountNamespaceId,
    observer_mount_ns: Option<MountNamespaceId>,
) -> bool {
    failure.resolution_errno.is_some_and(is_resolution_errno)
        && match (target_root, observer_root, observer_mount_ns) {
            (Some(target), Some(observer), Some(namespace)) => {
                host_fallback_allowed(target, observer, target_mount_ns, namespace)
            }
            _ => false,
        }
}

/// A target-root open failure with its resolution errno when the
/// failure came from the `openat2` resolution itself. Only a
/// resolution errno can authorize the host fallback; a precondition,
/// size, type or reopen refusal carries `None` and never retries.
/// `errno` carries the open(2)-family errno from either the root-handle
/// open or the `openat2` resolution, so the scan can detect an
/// unreachable target root (`ESRCH`); every other refusal carries `None`.
#[derive(Debug, Clone)]
pub(crate) struct RootedOpenFailure {
    pub reason: String,
    pub resolution_errno: Option<i32>,
    pub errno: Option<i32>,
}

/// Whether an `openat2` errno from the target-root open may retry on
/// the host: only resolution failures (a path missing under a chroot,
/// including symlink and magic-link loops) qualify. Any other errno —
/// permission, memory, busy — fails where it happened.
fn is_resolution_errno(errno: i32) -> bool {
    matches!(
        errno,
        x if x == libc::ENOENT || x == libc::ENOTDIR || x == libc::EXDEV || x == libc::ELOOP
    )
}

/// True when `path` cannot be opened under either root: relative or
/// carrying parent traversal. Both roots enforce the same shape.
fn path_needs_absolute_no_traversal(path: &Path) -> bool {
    !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::Prefix(_)))
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn observer_root_identity() -> Option<(u64, u64)> {
    std::fs::metadata("/")
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

pub(crate) fn observer_mount_namespace() -> io::Result<MountNamespaceId> {
    let metadata = std::fs::metadata("/proc/self/ns/mnt")?;
    Ok(MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

impl ColdFilesystem<'_> {
    fn validate(&self, work: &mut CaptureWorkBudget) -> Result<(), String> {
        self.validate_with(work, &mut filesystem_at)
    }

    fn validate_with(
        &self,
        work: &mut CaptureWorkBudget,
        read_filesystem: &mut impl FnMut(
            &Member,
            &mut CaptureWorkBudget,
            Instant,
        ) -> Result<Filesystem, String>,
    ) -> Result<(), String> {
        let deadline = self.deadline;
        spend(work, deadline, 1)?;
        if self.original.pin.original_exited()? {
            return Err("original process exited during cold filesystem proof".into());
        }
        let leader = task_at(self.original.directory.as_fd(), c"stat", work, deadline)?;
        if Some(leader.birth) != self.original.pin.start_time() || leader.state != b'Z' {
            return Err("cold process leader generation or Z boundary changed".into());
        }
        let tids = task_ids(&self.original, work, deadline)?;
        if tids
            != self
                .members
                .iter()
                .map(|member| member.tid)
                .collect::<Vec<_>>()
        {
            return Err("cold process task census changed; filesystem remains unproven".into());
        }
        for member in &self.members {
            let stat = task_at(member.directory.as_fd(), c"stat", work, deadline)?;
            if stat.birth != member.birth || !stat.live() {
                return Err("cold process member generation or liveness changed".into());
            }
            let status = text_at(
                member.directory.as_fd(),
                c"status",
                STATUS_LIMIT,
                work,
                deadline,
            )?;
            let tgid = status
                .lines()
                .find_map(|line| line.strip_prefix("Tgid:"))
                .and_then(|value| value.trim().parse::<u32>().ok());
            if tgid != Some(self.original.pin.pid()) {
                return Err(
                    "cold process member no longer proves original group membership".into(),
                );
            }
            let fresh = read_filesystem(member, work, deadline)?;
            if !same_filesystem(&self.filesystem, &fresh) {
                return Err("cold process filesystem is ambiguous: live members do not share one mount namespace and root".into());
            }
            let after = task_at(member.directory.as_fd(), c"stat", work, deadline)?;
            if after.birth != member.birth || !after.live() {
                return Err("cold process member changed while its filesystem was checked".into());
            }
        }
        if task_ids(&self.original, work, deadline)? != tids {
            return Err("cold process task census changed; filesystem remains unproven".into());
        }
        let leader = task_at(self.original.directory.as_fd(), c"stat", work, deadline)?;
        if Some(leader.birth) != self.original.pin.start_time() || leader.state != b'Z' {
            return Err("cold process leader generation or Z boundary changed".into());
        }
        spend(work, deadline, 1)?;
        if self.original.pin.original_exited()? {
            return Err("original process exited during cold filesystem proof".into());
        }
        Ok(())
    }
}

/// Runs one fail-fast open across transient kernel refusals. A refused
/// `EAGAIN` is the kernel's scoped-lookup escape-race check (a concurrent
/// mount or rename moved a `..` step mid-walk, notably through the
/// `/lib64` symlink chain), `EINTR`/`ENOMEM` a signal or transient
/// pressure — never a verdict about the path. The identical confined open
/// repeats; never replace a refusal with an unconfined fallback. The bound
/// keeps a persistently refusing kernel fail-fast and the final error
/// reports exactly as a single attempt would.
fn retry_transient_open<R>(
    mut open: impl FnMut() -> Result<R, std::io::Error>,
) -> Result<R, std::io::Error> {
    let mut retries = 0;
    loop {
        match open() {
            Ok(value) => return Ok(value),
            Err(error)
                if super::is_transient_probe_error(&error)
                    && retries < super::TRANSIENT_PROBE_RETRIES =>
            {
                retries += 1;
                std::thread::yield_now();
            }
            Err(error) => return Err(error),
        }
    }
}

impl<'a> ViewFilesystem<'a> {
    pub(crate) fn open(pin: &'a PidPin, work: &mut CaptureWorkBudget) -> Result<Self, String> {
        Self::open_required(pin, false, work)
    }

    pub(crate) fn open_required(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
    ) -> Result<Self, String> {
        let deadline = cold_filesystem_deadline(work);
        Self::open_before(pin, require_cold, work, deadline, || {})
    }

    pub(crate) fn open_for_view(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
        observed_z: impl FnOnce(),
    ) -> Result<Self, String> {
        let deadline = cold_filesystem_deadline(work);
        Self::open_before(pin, require_cold, work, deadline, observed_z)
    }

    fn open_before(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
        deadline: Instant,
        observed_z: impl FnOnce(),
    ) -> Result<Self, String> {
        Self::open_before_with_namespace(
            pin,
            require_cold,
            work,
            deadline,
            observed_z,
            mount_namespace_id_io,
        )
    }

    fn open_before_with_namespace(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
        deadline: Instant,
        observed_z: impl FnOnce(),
        namespace: impl FnOnce(u32) -> io::Result<MountNamespaceId>,
    ) -> Result<Self, String> {
        let deadline = deadline.min(cold_filesystem_deadline(work));
        spend(work, deadline, 1)?;
        if !require_cold {
            match namespace(pin.pid()) {
                Ok(namespace) => {
                    if pin.original_exited()? {
                        return Err(
                            "original process exited while its filesystem was identified".into(),
                        );
                    }
                    return Ok(Self {
                        pin,
                        namespace,
                        cold: None,
                    });
                }
                // A departed leader loses its namespace link while real
                // survivors may retain the filesystem. A denied lookup is
                // unknown, never evidence that this cold path applies.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
                        crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
                    }
                    return Err(format!("cannot identify process mount namespace: {error}"));
                }
            }
        }
        spend(work, deadline, 3)?;
        let original = pin.open_proc_dir()?;
        let leader = task_at(original.directory.as_fd(), c"stat", work, deadline)?;
        if Some(leader.birth) != pin.start_time() || leader.state != b'Z' {
            return Err("cold process filesystem requires the original leader at Z".into());
        }
        // A later refusal stays unknown, but cannot erase this one-way
        // boundary and let an EXEC successor renew the old view.
        observed_z();
        let mut members = Vec::new();
        for tid in task_ids(&original, work, deadline)? {
            let relative = std::ffi::CString::new(format!("task/{tid}")).unwrap();
            let before = task_at(
                original.directory.as_fd(),
                &std::ffi::CString::new(format!("task/{tid}/stat")).unwrap(),
                work,
                deadline,
            )?;
            if !before.live() {
                return Err(
                    "cold process task census contains an unproven or exiting member".into(),
                );
            }
            spend(work, deadline, 1)?;
            let directory = relative_proc_open(original.directory.as_fd(), &relative)?;
            let after = task_at(directory.as_fd(), c"stat", work, deadline)?;
            if before.birth != after.birth || !after.live() {
                return Err("cold process member changed during directory acquisition".into());
            }
            members.push(Member {
                directory,
                tid,
                birth: after.birth,
            });
        }
        let filesystem = filesystem_at(&members[0], work, deadline)?;
        let cold = ColdFilesystem {
            original,
            members,
            filesystem,
            deadline,
        };
        cold.validate(work)?;
        Ok(Self {
            pin,
            namespace: cold.filesystem.namespace_id,
            cold: Some(cold),
        })
    }

    pub(crate) fn namespace(&self) -> MountNamespaceId {
        self.namespace
    }

    pub(crate) fn is_cold(&self) -> bool {
        self.cold.is_some()
    }

    pub(crate) fn validate(&self, work: &mut CaptureWorkBudget) -> Result<(), String> {
        match &self.cold {
            Some(cold) => cold.validate(work),
            None => {
                spend(work, cold_filesystem_deadline(work), 1)?;
                if self.pin.original_exited()? {
                    return Err("original process exited during filesystem access".into());
                }
                ensure_same_mount_namespace(self.namespace, mount_namespace_id(self.pin.pid())?)
            }
        }
    }

    fn owned_path(&self, name: &str) -> PathBuf {
        match &self.cold {
            Some(cold) => fd_path(cold.members[0].directory.as_fd(), name),
            None => PathBuf::from(format!("/proc/{}/{name}", self.pin.pid())),
        }
    }

    pub(crate) fn open_maps(&self) -> std::io::Result<std::fs::File> {
        std::fs::File::open(self.owned_path("maps"))
    }

    pub(crate) fn open_memory(&self) -> std::io::Result<std::fs::File> {
        std::fs::File::open(self.owned_path("mem"))
    }

    pub(crate) fn open_executable(&self) -> std::io::Result<std::fs::File> {
        std::fs::File::open(self.owned_path("exe"))
    }

    pub(crate) fn open_mountinfo(&self) -> std::io::Result<std::fs::File> {
        #[cfg(test)]
        if let Some(path) = PINNED_MOUNTINFO.with(|slot| slot.borrow().clone()) {
            return std::fs::File::open(path);
        }
        std::fs::File::open(self.owned_path("mountinfo"))
    }

    pub(crate) fn mapped_file_metadata(
        &self,
        start: u64,
        end: u64,
        work: &mut CaptureWorkBudget,
    ) -> std::io::Result<std::fs::Metadata> {
        if start >= end || start & 4095 != 0 || end & 4095 != 0 {
            return Err(io::Error::other("invalid retained mapped range"));
        }
        let Some(cold) = &self.cold else {
            return std::fs::metadata(self.owned_path(&format!("map_files/{start:x}-{end:x}")));
        };
        let member = &cold.members[0];
        let prove =
            |directory: BorrowedFd<'_>, work: &mut CaptureWorkBudget| -> Result<(), String> {
                let stat = task_at(directory, c"stat", work, cold.deadline)?;
                let status = text_at(directory, c"status", STATUS_LIMIT, work, cold.deadline)?;
                let tgid = tgid_from_status(&status);
                if stat.birth != member.birth || !stat.live() || tgid != Some(self.pin.pid()) {
                    return Err(
                        "TID proc directory does not prove the retained live group member".into(),
                    );
                }
                Ok(())
            };
        spend(work, cold.deadline, 1).map_err(io::Error::other)?;
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/{}", member.tid))?;
        prove(directory.as_fd(), work).map_err(io::Error::other)?;
        let metadata = std::fs::metadata(fd_path(
            directory.as_fd(),
            &format!("map_files/{start:x}-{end:x}"),
        ));
        prove(directory.as_fd(), work).map_err(io::Error::other)?;
        metadata
    }

    pub(crate) fn open_rooted_detailed(
        &self,
        path: &Path,
    ) -> Result<std::fs::File, RootedOpenFailure> {
        let pinned = self.pin_rooted_regular_detailed(path)?;
        Self::open_pinned_regular(&pinned).map_err(|reason| RootedOpenFailure {
            reason,
            resolution_errno: None,
            errno: None,
        })
    }

    /// v0.8.0: objects open at any size; the old shared object size cap
    /// is retired (callers stream or map, bounded by time/progress
    /// budgets instead). Kept as a named entry so mapped-object opens
    /// stay distinguishable from plain rooted opens at call sites.
    pub(crate) fn open_rooted_object_detailed(
        &self,
        path: &Path,
    ) -> Result<std::fs::File, RootedOpenFailure> {
        self.open_rooted_detailed(path)
    }

    /// Open a mapping-rendered path for a scan, pin or loader read: the
    /// target root first, then — only when the target root is foreign but
    /// shares the observer's mount namespace (a chroot: maps paths render
    /// host-absolute to this observer, so they miss under
    /// `/proc/<pid>/root`) — the observer root. The retry proves nothing by
    /// itself: every caller still runs its like-for-like identity guard
    /// (mountinfo resolution, the self-mapping probe, `mapped_file_guard`)
    /// over the opened file, which refuses a same-path different file. A
    /// foreign mount namespace (containers) never retries: the host path may
    /// name another filesystem entirely, and only the target root can open
    /// it. On total failure the original target-root reason is preserved.
    pub(crate) fn open_mapped(&self, path: &Path) -> Result<std::fs::File, MappedOpenError> {
        match self.open_rooted_detailed(path) {
            Ok(file) => Ok(file),
            Err(failure) => self.open_mapped_fallback(path, failure, false),
        }
    }

    /// [`open_mapped`](Self::open_mapped) for mapped objects (v0.8.0: at
    /// any size; the retired size cap's entry names stay put).
    pub(crate) fn open_mapped_object(&self, path: &Path) -> Result<std::fs::File, MappedOpenError> {
        match self.open_rooted_object_detailed(path) {
            Ok(file) => Ok(file),
            Err(failure) => self.open_mapped_fallback(path, failure, true),
        }
    }

    fn open_mapped_fallback(
        &self,
        path: &Path,
        failure: RootedOpenFailure,
        for_object: bool,
    ) -> Result<std::fs::File, MappedOpenError> {
        let target = self.target_root_identity();
        let observer = observer_root_identity();
        let observer_ns = observer_mount_namespace().ok();
        let foreign = match (target, observer) {
            (Some(target), Some(observer)) if target != observer => {
                Some(self.target_root_display())
            }
            _ => None,
        };
        let allowed = fallback_allowed(&failure, target, observer, self.namespace, observer_ns);
        if !allowed {
            return Err(MappedOpenError {
                reason: failure.reason,
                foreign_target_root: foreign,
                errno: failure.errno,
            });
        }
        let fallback = if for_object {
            Self::open_host_object(path)
        } else {
            Self::open_host_regular(path)
        };
        match fallback {
            Ok(file) => Ok(file),
            Err(fallback_reason) => Err(MappedOpenError {
                reason: format!("{} (host-root fallback: {fallback_reason})", failure.reason),
                foreign_target_root: foreign,
                errno: failure.errno,
            }),
        }
    }

    /// The host side of the mapping fallback: the same absolute/no-`..`
    /// precondition as the target open, then an `openat2` pin from the
    /// observer's own root with `RESOLVE_NO_MAGICLINKS`, so a
    /// `/proc/self/fd`-style magic link is refused instead of followed.
    /// The pinned inode is verified regular before the readable reopen.
    fn open_host_regular(path: &Path) -> Result<std::fs::File, String> {
        if path_needs_absolute_no_traversal(path) {
            return Err(
                "host-root object requires an absolute path without parent traversal".into(),
            );
        }
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|error| error.to_string())?;
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
            mode: 0,
            // No root scope here (the observer's own `/` is the frame),
            // but magic links still cannot redirect this open elsewhere.
            resolve: 0x02, // RESOLVE_NO_MAGICLINKS
        };
        // SAFETY: `AT_FDCWD` with a bounded NUL-terminated absolute name
        // and the kernel's fixed open_how layout.
        let result = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                name.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if result < 0 {
            return Err(format!("open failed: {}", io::Error::last_os_error()));
        }
        // SAFETY: successful openat2 returned a newly owned descriptor.
        let pinned = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(result as i32) });
        if !pinned
            .metadata()
            .map_err(|error| error.to_string())?
            .is_file()
        {
            return Err("not a regular file".into());
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
            .map_err(|error| format!("opening pinned regular file failed: {error}"))
    }

    /// [`open_host_regular`](Self::open_host_regular) for mapped
    /// objects; v0.8.0 retired the shared object size cap, so this is
    /// the same open under the mapped-object name.
    fn open_host_object(path: &Path) -> Result<std::fs::File, String> {
        Self::open_host_regular(path)
    }

    /// The target root's `(device, inode)` identity: the retained root for a
    /// cold view, a fresh stat of `/proc/<pid>/root` for a warm one. `None`
    /// when it cannot be stated (fail closed: no fallback).
    fn target_root_identity(&self) -> Option<(u64, u64)> {
        match &self.cold {
            Some(cold) => Some((
                cold.filesystem.root_id.device,
                cold.filesystem.root_id.inode,
            )),
            None => std::fs::metadata(self.owned_path("root"))
                .ok()
                .map(|metadata| (metadata.dev(), metadata.ino())),
        }
    }

    /// Best-effort display of the target root for gap reasons. Read at most
    /// once per failed open, only when the root is already known foreign.
    /// An unreadable link reads `unreadable: …`; the suffix wrapper
    /// supplies the rest, so the shape never doubles.
    fn target_root_display(&self) -> String {
        std::fs::read_link(self.owned_path("root")).map_or_else(
            |error| format!("unreadable: {error}"),
            |link| link.display().to_string(),
        )
    }

    fn pin_rooted_regular_detailed(&self, path: &Path) -> Result<std::fs::File, RootedOpenFailure> {
        if path_needs_absolute_no_traversal(path) {
            return Err(RootedOpenFailure {
                reason: "target-root object requires an absolute path without parent traversal"
                    .into(),
                resolution_errno: None,
                errno: None,
            });
        }
        let relative = path.strip_prefix("/").map_err(|error| RootedOpenFailure {
            reason: error.to_string(),
            resolution_errno: None,
            errno: None,
        })?;
        let ordinary_root;
        let root = match &self.cold {
            Some(cold) => &cold.filesystem.root,
            None => {
                ordinary_root = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
                    .open(self.owned_path("root"))
                    .map_err(|error| RootedOpenFailure {
                        reason: error.to_string(),
                        resolution_errno: None,
                        errno: error.raw_os_error(),
                    })?;
                &ordinary_root
            }
        };
        let name =
            std::ffi::CString::new(relative.as_os_str().as_encoded_bytes()).map_err(|error| {
                RootedOpenFailure {
                    reason: error.to_string(),
                    resolution_errno: None,
                    errno: None,
                }
            })?;
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
            mode: 0,
            // Resolve symlinks within the held target root; magic links
            // cannot redirect an internally scoped target open elsewhere.
            resolve: 0x10 | 0x02, // RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS
        };
        // SAFETY: live root fd, bounded NUL-terminated relative name, and
        // the kernel's fixed open_how layout. Only a gated resolution
        // failure retries on the host.
        // Each attempt re-resolves the same confined path, so a transient
        // refusal retries identically and only the final error reports.
        let result = retry_transient_open(|| {
            let raw = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    root.as_raw_fd(),
                    name.as_ptr(),
                    &how,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if raw < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(raw)
            }
        })
        .map_err(|error| RootedOpenFailure {
            reason: format!("opening object within retained target root: {error}"),
            resolution_errno: error.raw_os_error(),
            errno: error.raw_os_error(),
        })?;
        // SAFETY: successful openat2 returned a newly owned descriptor.
        let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(result as i32) });
        if !file
            .metadata()
            .map_err(|error| RootedOpenFailure {
                reason: error.to_string(),
                resolution_errno: None,
                errno: None,
            })?
            .is_file()
        {
            return Err(RootedOpenFailure {
                reason: "target-root object is not a regular file".into(),
                resolution_errno: None,
                errno: None,
            });
        }
        Ok(file)
    }

    fn open_pinned_regular(pinned: &std::fs::File) -> Result<std::fs::File, String> {
        // pin_rooted_regular_detailed proved the inode before any readable
        // open. Reopen that held inode, so pathname replacement cannot invoke
        // special-file open semantics and ordinary provider symlinks remain
        // supported.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
            .map_err(|error| format!("opening pinned target-root regular file: {error}"))
    }
}

#[cfg(test)]
mod tests;

/// First-`Tgid` parse for retained-member proofs, shared with
/// `scopekit_procfs`; acquisition stays with the callers. It sits after the
/// test module so no cited line number in the caller inventories moves.
#[allow(clippy::items_after_test_module)]
fn tgid_from_status(status: &str) -> Option<u32> {
    scopekit_procfs::status::status_tgid(status).ok()
}
