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
mod tests {
    use super::*;
    use crate::process::cold_view_tests::ColdLeaderSubject;

    #[test]
    fn host_fallback_gate_needs_a_foreign_root_in_a_shared_namespace() {
        let home = (1u64, 2u64);
        let away = (3u64, 4u64);
        let ns_a = MountNamespaceId {
            device: 5,
            inode: 6,
        };
        let ns_b = MountNamespaceId {
            device: 7,
            inode: 8,
        };
        assert!(host_fallback_allowed(away, home, ns_a, ns_a));
        assert!(!host_fallback_allowed(home, home, ns_a, ns_a));
        assert!(!host_fallback_allowed(away, home, ns_a, ns_b));
        assert!(!host_fallback_allowed(home, home, ns_a, ns_b));
        // Live negative control: this test's own root and namespace never
        // qualify, however the host numbers them.
        let root = observer_root_identity().unwrap();
        let namespace = observer_mount_namespace().unwrap();
        assert!(!host_fallback_allowed(root, root, namespace, namespace));
    }

    /// The extracted fallback decision: a resolution failure in a gated
    /// view retries; a non-resolution failure in the same gated view never
    /// does (the errno half of the gate), nor does any failure in an
    /// ungated view or with an unstated identity.
    #[test]
    fn fallback_allowed_needs_a_resolution_failure_in_a_gated_view() {
        let home = (1u64, 2u64);
        let away = (3u64, 4u64);
        let ns_a = MountNamespaceId {
            device: 5,
            inode: 6,
        };
        let ns_b = MountNamespaceId {
            device: 7,
            inode: 8,
        };
        let resolution = RootedOpenFailure {
            reason:
                "opening object within retained target root: No such file or directory (os error 2)"
                    .into(),
            resolution_errno: Some(libc::ENOENT),
            errno: Some(libc::ENOENT),
        };
        let refused = RootedOpenFailure {
            reason: "target-root object is not a regular file".into(),
            resolution_errno: None,
            errno: None,
        };
        let denied = RootedOpenFailure {
            reason: "opening object within retained target root: Permission denied (os error 13)"
                .into(),
            resolution_errno: Some(libc::EACCES),
            errno: Some(libc::EACCES),
        };
        // Healthy: a resolution failure in a gated view retries.
        assert!(fallback_allowed(
            &resolution,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        // The errno half: neither a refusal without errno nor a
        // non-resolution errno retries in the same gated view.
        assert!(!fallback_allowed(
            &refused,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &denied,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        // The view half: a resolution failure never retries under the
        // observer's own root, in a foreign mount namespace, or with an
        // unstated identity.
        assert!(!fallback_allowed(
            &resolution,
            Some(home),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &resolution,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_b)
        ));
        assert!(!fallback_allowed(
            &resolution,
            None,
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &resolution,
            Some(away),
            None,
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &resolution,
            Some(away),
            Some(home),
            ns_a,
            None
        ));
    }

    /// The stored gap reason: only a retained-root open failure gains
    /// the target-root suffix; precondition and same-root failures keep
    /// their exact wording.
    #[test]
    fn gap_reason_suffixes_only_retained_root_failures_under_a_foreign_root() {
        let retained = "opening object within retained target root: No such process (os error 3)";
        let foreign = MappedOpenError {
            reason: retained.into(),
            foreign_target_root: Some("/proc/99999/fdinfo".into()),
            errno: Some(libc::ESRCH),
        };
        assert_eq!(
            foreign.gap_reason(),
            "opening object within retained target root: No such process (os error 3) \
             (target root /proc/99999/fdinfo differs from the observer root)"
        );
        for (reason, root) in [
            (
                "target-root object is not a regular file",
                Some("/proc/99999/fdinfo"),
            ),
            (
                "target-root object requires an absolute path without parent traversal",
                Some("/proc/99999/fdinfo"),
            ),
            (retained, None),
        ] {
            let failure = MappedOpenError {
                reason: reason.into(),
                foreign_target_root: root.map(str::to_string),
                errno: None,
            };
            assert_eq!(failure.gap_reason(), reason);
        }
    }

    #[test]
    fn capture_stop_precedes_the_local_filesystem_cutoff() {
        use crate::discovery::scan::{CollectionWork, SCAN_DEADLINE_REASON};

        let mut expired = CaptureWorkBudget::default();
        expired.set_deadline(Some(0));
        assert_eq!(
            spend(&mut expired, Instant::now(), 1).unwrap_err(),
            SCAN_DEADLINE_REASON
        );
        assert_eq!(expired.stopped_reason(), Some(SCAN_DEADLINE_REASON));
        assert_eq!(expired.attempted_io_bytes(), 0);
        assert_eq!(expired.work_units_count(), 0);

        let mut cancelled = CaptureWorkBudget::default();
        cancelled.set_collection_work(CollectionWork::new(|_| false));
        let error = spend(&mut cancelled, Instant::now(), 1).unwrap_err();
        assert_eq!(Some(error.as_str()), cancelled.stopped_reason());
        assert_eq!(cancelled.attempted_io_bytes(), 0);
        assert_eq!(cancelled.work_units_count(), 0);
    }

    #[test]
    fn a_local_filesystem_cutoff_does_not_stop_a_healthy_capture() {
        let mut work = CaptureWorkBudget::default();
        work.set_deadline(Some(u64::MAX));
        assert_eq!(
            spend(&mut work, Instant::now(), 1).unwrap_err(),
            "cold process filesystem proof deadline exhausted"
        );
        assert_eq!(work.stopped_reason(), None);
        assert_eq!(work.work_units_count(), 0);
        spend(&mut work, Instant::now() + PROOF_GRACE, 1).unwrap();
        assert_eq!(work.work_units_count(), 1);
        assert_eq!(work.attempted_io_bytes(), 0);
    }

    #[test]
    fn an_absent_leader_namespace_still_proves_the_survivor_filesystem() {
        let mut group = ColdLeaderSubject::spawn(1);
        let pin = PidPin::open(group.pid()).unwrap();
        let expected = mount_namespace_id_io(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        assert!(!ViewFilesystem::open(&pin, &mut work).unwrap().is_cold());
        group.leave_leader();
        assert_eq!(
            mount_namespace_id_io(group.pid()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let filesystem = ViewFilesystem::open(&pin, &mut work).unwrap();
        assert!(filesystem.is_cold());
        assert_eq!(filesystem.namespace(), expected);
        filesystem.validate(&mut work).unwrap();
        group.call_three();
    }

    #[test]
    fn a_denied_warm_namespace_is_not_cold_absence() {
        // Keep real original pidfd custody and run the actual acquisition
        // body, replacing only this one typed namespace syscall result.
        // Unlike a PID-1 fixture, this denial is also meaningful as root.
        let group = ColdLeaderSubject::spawn(1);
        let pin = PidPin::open(group.pid()).unwrap();
        assert!(pin.pidfd().is_ok());
        let mut work = CaptureWorkBudget::default();
        let healthy = ViewFilesystem::open(&pin, &mut work).unwrap();
        assert!(!healthy.is_cold());
        assert_eq!(
            healthy.namespace(),
            mount_namespace_id_io(group.pid()).unwrap()
        );
        drop(healthy);
        for errno in [libc::EACCES, libc::EPERM, libc::EIO] {
            let mut work = CaptureWorkBudget::default();
            let observed_z = std::cell::Cell::new(false);
            let error = ViewFilesystem::open_before_with_namespace(
                &pin,
                false,
                &mut work,
                Instant::now() + PROOF_GRACE,
                || observed_z.set(true),
                |pid| {
                    assert_eq!(pid, group.pid());
                    Err(io::Error::from_raw_os_error(errno))
                },
            )
            .err()
            .expect("a denied namespace never mints a filesystem proof");
            assert_eq!(
                error,
                format!(
                    "cannot identify process mount namespace: {}",
                    io::Error::from_raw_os_error(errno)
                )
            );
            assert!(!observed_z.get(), "denial cannot mint the cold boundary");
            assert_eq!(work.attempted_io_bytes(), 0, "no cold metadata was read");
            assert_eq!(
                work.work_units_count(),
                1,
                "only the warm lookup was charged"
            );
            assert_eq!(pin.original_exited(), Ok(false));
        }
        assert!(
            !ViewFilesystem::open(&pin, &mut CaptureWorkBudget::default())
                .unwrap()
                .is_cold()
        );
    }

    fn assert_real_census_boundary(workers: u32) {
        let mut group = ColdLeaderSubject::spawn(workers);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let original = pin.open_proc_dir().unwrap();
        let mut expected = group.tids.clone();
        expected.sort_unstable();
        assert_eq!(expected.len(), workers as usize);
        let mut work = CaptureWorkBudget::default();
        let deadline = cold_filesystem_deadline(&work);
        let started = Instant::now();
        let census = task_ids(&original, &mut work, deadline);
        match workers {
            128 => assert_eq!(census.unwrap(), expected, "every real member is retained"),
            129 => {
                let error = census.unwrap_err();
                assert!(error.contains("member capacity 128 exhausted"), "{error}");
                assert!(error.contains("namespace remains unproven"), "{error}");
            }
            _ => panic!("this fixture checks exactly the 128/129 boundary"),
        }
        assert!(
            Instant::now() < deadline,
            "census must finish in its real cutoff"
        );
        assert!(
            work.stopped_reason().is_none(),
            "capacity is a local refusal"
        );
        assert_eq!(pin.original_exited(), Ok(false));
        eprintln!(
            "R56 census: actual_nonleaders={workers}, elapsed={:?}",
            started.elapsed()
        );
        group.call_three();
        drop(group);
        assert_eq!(
            pin.original_exited(),
            Ok(true),
            "the owned subject is reaped"
        );
    }

    #[test]
    fn cold_census_accepts_all_128_live_nonleaders() {
        assert_real_census_boundary(128);
    }

    #[test]
    fn cold_census_refuses_129_live_nonleaders_without_truncation() {
        assert_real_census_boundary(129);
    }

    #[test]
    fn cold_fd_pressure_refuses_recovers_and_releases_owned_descriptors() {
        use std::collections::BTreeSet;
        const TEST: &str = "process::view_filesystem::tests::cold_fd_pressure_refuses_recovers_and_releases_owned_descriptors";
        let Some(parent) = crate::test_support::isolation::child_key(TEST) else {
            let key = std::process::id().to_string();
            crate::test_support::isolation::run_child(TEST, &key);
            return;
        };
        let parent: u32 = parent.parse().expect("the parent pid key");
        // SAFETY: getppid reads the current process's parent; no ownership changes.
        assert_eq!(unsafe { libc::getppid() } as u32, parent);

        fn identity(fd: i32) -> (u64, u64, u32) {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: fstat writes one valid stat on success and never takes FD ownership.
            assert_eq!(unsafe { libc::fstat(fd, stat.as_mut_ptr()) }, 0);
            // SAFETY: the successful fstat above initialized every stat field.
            let stat = unsafe { stat.assume_init() };
            (stat.st_dev, stat.st_ino, stat.st_mode)
        }
        fn assert_closed(fd: i32) {
            // SAFETY: query only; no descriptor is opened or closed by fcntl.
            let result = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            let error = io::Error::last_os_error();
            assert_eq!(result, -1, "owned FD {fd} must have closed");
            assert_eq!(error.raw_os_error(), Some(libc::EBADF));
        }
        fn exhausted(anchor: &std::fs::File) {
            assert_eq!(
                anchor.try_clone().unwrap_err().raw_os_error(),
                Some(libc::EMFILE)
            );
        }

        let mut group = ColdLeaderSubject::spawn(1);
        let mut warm = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let original_pidfd = pin.pidfd.as_ref().unwrap().as_raw_fd();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        proof.validate(&mut work).unwrap();
        let maps = proof.open_maps().unwrap();
        let namespace = proof.namespace();
        let held_fds = {
            let cold = proof.cold.as_ref().unwrap();
            assert_eq!(cold.members.len(), 1);
            vec![
                cold.original.directory.as_raw_fd(),
                cold.members[0].directory.as_raw_fd(),
                cold.filesystem._namespace.as_raw_fd(),
                cold.filesystem.root.as_raw_fd(),
                maps.as_raw_fd(),
            ]
        };
        let held_set: BTreeSet<_> = held_fds.iter().copied().collect();
        assert_eq!(held_set.len(), 5);
        let held_references: Vec<_> = held_fds
            .iter()
            .map(|fd| {
                (
                    *fd,
                    identity(*fd),
                    std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap(),
                )
            })
            .collect();
        let anchor = tempfile::tempfile().unwrap();
        let anchor_identity = identity(anchor.as_raw_fd());
        let highest_owned_fd = held_fds
            .iter()
            .copied()
            .chain([anchor.as_raw_fd()])
            .max()
            .unwrap();
        let mut limit = crate::test_support::isolation::FdLimitGuard::lower_soft_at_most(256);
        assert!(
            crate::test_support::isolation::FdLimitGuard::current().rlim_cur
                > highest_owned_fd as libc::rlim_t + 16
        );
        let mut fillers = Vec::new();
        loop {
            match anchor.try_clone() {
                Ok(file) => {
                    assert!(fillers.len() < 256);
                    fillers.push(file);
                }
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
        }
        let filler_fds: BTreeSet<_> = fillers.iter().map(AsRawFd::as_raw_fd).collect();
        assert!(filler_fds.len() >= 2);
        assert!(
            Instant::now() < proof.cold.as_ref().unwrap().deadline,
            "FD acquisition is tested inside the unchanged proof cutoff"
        );
        assert_eq!(
            proof.open_maps().unwrap_err().raw_os_error(),
            Some(libc::EMFILE)
        );
        for (fd, expected, _) in &held_references {
            assert_eq!(identity(*fd), *expected);
        }

        // Exactly two owned slots permit a partial cold acquisition, then
        // force its next descriptor open to refuse. No /proc FD census runs.
        let released: BTreeSet<_> = fillers
            .iter()
            .rev()
            .take(2)
            .map(AsRawFd::as_raw_fd)
            .collect();
        drop(fillers.pop().unwrap());
        drop(fillers.pop().unwrap());
        let mut retry_work = CaptureWorkBudget::default();
        let refusal = ViewFilesystem::open(&pin, &mut retry_work)
            .err()
            .expect("FD pressure must refuse acquisition");
        assert!(
            refusal.contains(&io::Error::from_raw_os_error(libc::EMFILE).to_string()),
            "{refusal}"
        );
        assert!(
            retry_work.stopped_reason().is_none(),
            "FD refusal must not fake a budget stop"
        );
        assert!(
            retry_work.attempted_io_bytes() > 0,
            "the failed constructor must reach partial metadata acquisition"
        );
        assert_eq!(
            pin.original_exited(),
            Ok(false),
            "resource pressure does not end the group"
        );
        for fd in &released {
            assert_closed(*fd);
        }
        let returned: Vec<_> = (0..2).map(|_| anchor.try_clone().unwrap()).collect();
        assert_eq!(
            returned
                .iter()
                .map(AsRawFd::as_raw_fd)
                .collect::<BTreeSet<_>>(),
            released
        );
        exhausted(&anchor);
        for (fd, expected, _) in &held_references {
            assert_eq!(identity(*fd), *expected, "refusal preserves the held proof");
        }

        drop(maps);
        drop(proof);
        for fd in &held_fds {
            assert_closed(*fd);
        }
        let reclaimed: Vec<_> = (0..5).map(|_| anchor.try_clone().unwrap()).collect();
        assert_eq!(
            reclaimed
                .iter()
                .map(AsRawFd::as_raw_fd)
                .collect::<BTreeSet<_>>(),
            held_set
        );
        exhausted(&anchor);
        for file in fillers.iter().chain(&returned).chain(&reclaimed) {
            assert_eq!(
                identity(file.as_raw_fd()),
                anchor_identity,
                "reused slots still hold only the owned anchor"
            );
        }
        eprintln!(
            "R56 FD pressure: retained={held_references:?}, owned_fillers={}, partial_slots_returned=2, retained_slots_returned=5",
            filler_fds.len()
        );
        drop(reclaimed);
        drop(returned);
        drop(fillers);
        limit.restore();
        for fd in filler_fds.union(&held_set) {
            assert_closed(*fd);
        }

        // Reuse the actual allowance after the resource refusal; no reset
        // refunds the partial acquisition's reads or work.
        {
            let fresh = ViewFilesystem::open(&pin, &mut retry_work).unwrap();
            assert_eq!(fresh.namespace(), namespace);
            fresh.validate(&mut retry_work).unwrap();
            let maps = crate::discovery::scan::read_maps_or_refuse(
                fresh.open_maps().unwrap(),
                &mut retry_work,
                crate::attach::monotonic_ns,
            )
            .unwrap();
            assert!(!maps.is_empty());
            fresh.validate(&mut retry_work).unwrap();
        }
        let warm_view =
            ProcessView::open_with_budget(ProcessViewId(310), warm.pid(), &mut retry_work).unwrap();
        warm_view
            .with_filesystem(&mut retry_work, |filesystem, budget| {
                assert!(!filesystem.is_cold());
                let maps = crate::discovery::scan::read_maps_or_refuse(
                    filesystem.open_maps().unwrap(),
                    budget,
                    crate::attach::monotonic_ns,
                )?;
                assert!(!maps.is_empty());
                Ok(())
            })
            .unwrap();
        let warm_pidfd = warm_view.pin.pidfd.as_ref().unwrap().as_raw_fd();
        group.call_three();
        warm.leave_leader();
        warm.call_three();
        drop(group);
        drop(warm);
        assert_eq!(pin.original_exited(), Ok(true));
        assert_eq!(warm_view.original_exited(), Ok(true));
        drop(warm_view);
        drop(pin);
        assert_closed(warm_pidfd);
        assert_closed(original_pidfd);
        let anchor_fd = anchor.as_raw_fd();
        drop(anchor);
        assert_closed(anchor_fd);
    }

    #[test]
    fn exiting_or_dead_task_metadata_never_proves_a_live_member() {
        let mut task = Task {
            birth: 7,
            state: b'S',
            flags: 0,
        };
        assert!(task.live(), "a sleeping nonexiting member remains useful");
        task.flags = 4; // Linux PF_EXITING, independently fixed by the task ABI.
        assert!(!task.live(), "a live-looking state cannot waive PF_EXITING");
        task.flags = 0;
        task.state = b'Z';
        assert!(!task.live(), "a zombie cannot serve the live filesystem");
    }

    #[test]
    fn a_live_foreign_tgid_cannot_replace_a_retained_member_directory() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let mut proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        let cold = proof.cold.as_mut().unwrap();
        // Keep the original census and supply an actual live proc directory.
        // Matching its birth reaches the independent Tgid check, rather than
        // succeeding only because the generation check refused first.
        let foreign = std::fs::File::open("/proc/self").unwrap().into();
        let member = &mut cold.members[1];
        let original_directory = std::mem::replace(&mut member.directory, foreign);
        let original_birth = std::mem::replace(
            &mut member.birth,
            process_start_time(std::process::id()).unwrap(),
        );
        let error = cold.validate(&mut work).unwrap_err();
        assert!(error.contains("group membership"), "{error}");

        let member = &mut cold.members[1];
        member.directory = original_directory;
        member.birth = original_birth;
        cold.validate(&mut work)
            .expect("the original healthy member still proves the same group");
        group.call_three();
    }

    #[test]
    fn rooted_fifo_is_rejected_without_readable_open_side_effects() {
        for cold in [false, true] {
            let mut group = ColdLeaderSubject::spawn(1);
            if cold {
                group.leave_leader();
            }
            let pin = PidPin::open(group.pid()).unwrap();
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            let fifo = group.program.with_file_name("replacement-fifo");
            let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: internally owned path and ordinary user-only FIFO mode.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            // SAFETY: inotify returns a new owned fd, no target opens occur.
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            assert!(fd >= 0);
            let mut watcher = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
            // SAFETY: live inotify fd, owned path, finite event mask.
            assert!(
                unsafe {
                    libc::inotify_add_watch(watcher.as_raw_fd(), path.as_ptr(), libc::IN_OPEN)
                } >= 0
            );
            assert!(
                proof
                    .open_rooted_detailed(&fifo)
                    .unwrap_err()
                    .reason
                    .contains("not a regular file")
            );
            let mut events = [0u8; 512];
            let read = watcher.read(&mut events);
            assert!(
                matches!(read, Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
                "O_PATH rejection must not invoke a readable FIFO open: {read:?}, cold={cold}"
            );
            proof.validate(&mut work).unwrap();
            if !cold {
                group.leave_leader();
            }
            group.call_three();
        }
    }

    #[test]
    fn rooted_regular_symlink_and_replacement_keep_the_pinned_inode() {
        for cold in [false, true] {
            let mut group = ColdLeaderSubject::spawn(1);
            if cold {
                group.leave_leader();
            }
            let pin = PidPin::open(group.pid()).unwrap();
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            let regular = group.program.with_file_name("ordinary-object");
            let alias = group.program.with_file_name("provider-alias");
            std::fs::write(&regular, b"original regular inode").unwrap();
            std::os::unix::fs::symlink(&regular, &alias).unwrap();
            for path in [&regular, &alias] {
                let mut file = proof.open_rooted_detailed(path).unwrap();
                let mut body = String::new();
                file.read_to_string(&mut body).unwrap();
                assert_eq!(body, "original regular inode");
            }

            let pinned = proof.pin_rooted_regular_detailed(&alias).unwrap();
            let held = pinned.metadata().unwrap();
            std::fs::rename(&regular, regular.with_extension("held")).unwrap();
            let replacement =
                std::ffi::CString::new(regular.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: owned pathname; replacement occurs after the regular pin.
            assert_eq!(unsafe { libc::mkfifo(replacement.as_ptr(), 0o600) }, 0);
            let mut file = ViewFilesystem::open_pinned_regular(&pinned).unwrap();
            let actual = file.metadata().unwrap();
            assert_eq!((actual.dev(), actual.ino()), (held.dev(), held.ino()));
            let mut body = String::new();
            file.read_to_string(&mut body).unwrap();
            assert_eq!(body, "original regular inode");
            assert!(
                proof
                    .open_rooted_detailed(&alias)
                    .unwrap_err()
                    .reason
                    .contains("not a regular file")
            );
            proof.validate(&mut work).unwrap();
            if !cold {
                group.leave_leader();
            }
            group.call_three();
        }
    }

    /// v0.8.0: mapped objects open at any size. A sparse file past the
    /// old 512 MiB object cap opens through both the plain and the
    /// object entry, exactly like a small one.
    #[test]
    fn rooted_object_opens_past_the_old_size_cap() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        let large = group.program.with_file_name("large-sparse-object");
        let file = std::fs::File::create(&large).unwrap();
        let len = 600 * 1024 * 1024u64;
        file.set_len(len).unwrap();
        for opened in [
            proof.open_rooted_detailed(&large).unwrap(),
            proof.open_rooted_object_detailed(&large).unwrap(),
        ] {
            assert_eq!(opened.metadata().unwrap().len(), len);
        }
        proof.validate(&mut work).unwrap();
        group.call_three();
    }

    #[test]
    fn an_expired_shared_snapshot_cutoff_is_not_renewed_for_a_pid() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let mut work = CaptureWorkBudget::default();
        let called = std::cell::Cell::new(false);
        let expired = Instant::now() - Duration::from_millis(1);
        assert!(
            with_cold_snapshot_filesystem(group.pid(), &mut work, expired, |_, _| {
                called.set(true);
                Ok(())
            })
            .is_err()
        );
        assert!(
            !called.get(),
            "a spent stage cannot perform another PID read"
        );
        let deadline = cold_filesystem_deadline(&work);
        with_cold_snapshot_filesystem(group.pid(), &mut work, deadline, |filesystem, _| {
            filesystem.open_maps().map_err(|error| error.to_string())?;
            called.set(true);
            Ok(())
        })
        .unwrap();
        assert!(called.get(), "a fresh explicit stage still works");
        group.call_three();
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn cold_filesystem_reads_actual_sparse_table_and_target_root_object() {
        use std::os::unix::fs::FileExt;
        for workers in [1, 2] {
            let mut group = ColdLeaderSubject::spawn(workers);
            group.leave_leader();
            let pin = PidPin::open(group.pid()).unwrap();
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            proof.validate(&mut work).unwrap();
            let memory = proof
                .open_memory()
                .expect("the proven member serves the shared address space");
            let mut body = [0; 8 + 68 * 8];
            memory
                .read_exact_at(&mut body, group.table_address)
                .unwrap();
            assert_eq!(body[..2], [3, 2]);
            assert_ne!(u64::from_le_bytes(body[8..16].try_into().unwrap()), 0);
            assert!(body[16..].iter().all(|byte| *byte == 0));
            let object = proof
                .open_rooted_detailed(&group.program)
                .expect("the held target root opens its actual provider");
            let actual = object.metadata().unwrap();
            let expected = group.program.metadata().unwrap();
            assert_eq!(
                (actual.dev(), actual.ino()),
                (expected.dev(), expected.ino())
            );
            // The retained mapped-file proof re-checks the member's Tgid
            // through the shared parser: identify the program, or fail only
            // at the privileged map_files follow (EPERM unprivileged).
            let member_tid = proof.cold.as_ref().unwrap().members[0].tid;
            let maps = std::fs::read_to_string(format!("/proc/{member_tid}/maps")).unwrap();
            let program = group.program.to_string_lossy();
            let (start, end) = maps
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    let range = fields.next()?;
                    if fields.last()? != program {
                        return None;
                    }
                    let (start, end) = range.split_once('-')?;
                    let hex = |h: &str| u64::from_str_radix(h, 16).ok();
                    Some((hex(start)?, hex(end)?))
                })
                .expect("the member maps its program");
            let mut probe_work = CaptureWorkBudget::default();
            match proof.mapped_file_metadata(start, end, &mut probe_work) {
                Ok(mapped) => assert_eq!(
                    (mapped.dev(), mapped.ino()),
                    (expected.dev(), expected.ino())
                ),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(error) => panic!("unexpected mapped-file failure: {error}"),
            }
            proof.validate(&mut work).unwrap();
            group.call_three();
        }
    }

    #[test]
    fn second_worker_namespace_root_and_unreadable_facts_cannot_be_skipped() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        for change in 0..4 {
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            let cold = proof.cold.as_ref().unwrap();
            let second = cold.members[1].tid;
            let error = cold
                .validate_with(&mut work, &mut |member, work, deadline| {
                    let mut facts = filesystem_at(member, work, deadline)?;
                    if member.tid == second {
                        match change {
                            0 => facts.namespace_id.inode ^= 1,
                            1 => facts.root_id.inode ^= 1,
                            2 => facts.root_id.mount ^= 1,
                            _ => return Err("scripted second-worker metadata refusal".into()),
                        }
                    }
                    Ok(facts)
                })
                .unwrap_err();
            assert!(
                error.contains(if change == 3 {
                    "metadata refusal"
                } else {
                    "ambiguous"
                }),
                "{error}"
            );
            cold.validate(&mut work)
                .expect("a refusal leaves real healthy custody usable");
        }
        group.call_three();
    }

    #[test]
    fn changed_member_birth_cannot_reuse_original_group_authority() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let mut proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        proof.cold.as_mut().unwrap().members[1].birth ^= 1;
        assert!(
            proof
                .validate(&mut work)
                .unwrap_err()
                .contains("generation")
        );
        assert_eq!(
            pin.original_exited(),
            Ok(false),
            "a live group pin does not waive a changed member"
        );
        drop(proof);
        ViewFilesystem::open(&pin, &mut work)
            .unwrap()
            .validate(&mut work)
            .unwrap();
        group.call_three();
    }

    #[test]
    fn actual_member_exit_refuses_old_proof_while_another_worker_keeps_group_alive() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        group.exit_one_worker();
        assert_eq!(pin.original_exited(), Ok(false));
        assert!(
            proof.validate(&mut work).is_err(),
            "pidfd unreadiness cannot waive a disappeared member"
        );
        drop(proof);
        ViewFilesystem::open(&pin, &mut work)
            .unwrap()
            .validate(&mut work)
            .unwrap();
        group.call_three();
    }

    #[test]
    fn scoped_target_paths_reject_parent_traversal_before_open() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        for path in ["relative", "/../outside", "/owned/../../outside"] {
            let error = proof
                .open_rooted_detailed(Path::new(path))
                .unwrap_err()
                .reason;
            assert!(error.contains("without parent traversal"), "{error}");
        }
        proof.validate(&mut work).unwrap();
        group.call_three();
    }

    /// A transiently refused open repeats identically until one attempt
    /// succeeds: pressure, then a signal, then the file.
    #[test]
    fn transient_open_retries_pressure_and_signals_then_succeeds() {
        use std::io::{Error, ErrorKind};
        let mut scripted = [
            Err::<(), _>(Error::new(ErrorKind::WouldBlock, "EAGAIN")),
            Err(Error::from_raw_os_error(libc::EINTR)),
            Err(Error::from_raw_os_error(libc::ENOMEM)),
        ]
        .into_iter();
        let mut calls = 0;
        let result = retry_transient_open(|| {
            calls += 1;
            match scripted.next() {
                Some(Err(error)) => Err(error),
                _ => Ok(7),
            }
        });
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls, 4);
    }

    /// A persistently pressured kernel stays fail-fast: the bound caps the
    /// attempts and the last pressure error reports unchanged.
    #[test]
    fn transient_open_gives_up_after_the_bound() {
        use std::io::{Error, ErrorKind};
        let mut calls = 0u32;
        let error = retry_transient_open(|| {
            calls += 1;
            Err::<(), _>(Error::from_raw_os_error(libc::EAGAIN))
        })
        .expect_err("exhausted retries must propagate");
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert_eq!(calls, crate::process::TRANSIENT_PROBE_RETRIES + 1);
    }

    /// Only pressure and signals retry: a missing path, a refusal, or a
    /// directory where a file belongs reports on the first attempt.
    #[test]
    fn transient_open_fails_fast_on_permanent_errors() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::PermissionDenied,
            ErrorKind::IsADirectory,
        ] {
            let mut calls = 0;
            let error = retry_transient_open(|| {
                calls += 1;
                Err::<(), _>(Error::new(kind, "permanent"))
            })
            .expect_err("a permanent failure must propagate");
            assert_eq!(error.kind(), kind);
            assert_eq!(calls, 1, "{kind:?} must not retry");
        }
    }
    /// The host fallback retries only resolution failures from the
    /// target-root open (a missing path under a chroot); any other
    /// errno never reaches the host.
    #[test]
    fn host_fallback_opens_only_on_resolution_errnos() {
        for errno in [libc::ENOENT, libc::ENOTDIR, libc::EXDEV, libc::ELOOP] {
            assert!(
                is_resolution_errno(errno),
                "errno {errno} must allow the fallback"
            );
        }
        for errno in [
            libc::EACCES,
            libc::EPERM,
            libc::EINVAL,
            libc::ENOMEM,
            libc::EBUSY,
        ] {
            assert!(
                !is_resolution_errno(errno),
                "errno {errno} must never reach the host"
            );
        }
    }

    /// The host fallback opens with `RESOLVE_NO_MAGICLINKS`, so a
    /// `/proc/self/fd`-style magic link is refused instead of followed;
    /// ordinary host files still open, and the absolute/no-`..`
    /// precondition applies again.
    #[test]
    fn host_fallback_open_refuses_magic_links() {
        use std::os::unix::io::AsRawFd as _;
        let held = std::fs::File::open("/dev/null").unwrap();
        let magic = format!("/proc/self/fd/{}", held.as_raw_fd());
        let error = ViewFilesystem::open_host_regular(Path::new(&magic)).unwrap_err();
        assert!(
            error.contains("Too many levels of symbolic links") || error.contains("os error 40"),
            "a magic link must be refused, not followed: {error}"
        );
        for path in ["relative", "/../outside", "/owned/../../outside"] {
            let error = ViewFilesystem::open_host_regular(Path::new(path)).unwrap_err();
            assert!(error.contains("without parent traversal"), "{error}");
        }
        let exe = std::env::current_exe().unwrap();
        ViewFilesystem::open_host_regular(&exe).expect("an ordinary host file opens");
        // v0.8.0: no object cap remains, so the over-cap test binary
        // itself is the positive control now.
        ViewFilesystem::open_host_object(&exe).expect("a host object opens at any size");
        ViewFilesystem::open_host_object(Path::new("/bin/sh"))
            .expect("a small host object still opens");
    }

    /// A precondition refusal carries no resolution errno, so the host
    /// fallback never runs after it; a large object is no refusal at
    /// all in v0.8.0 and opens directly.
    #[test]
    fn target_precondition_failure_carries_no_resolution_errno() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        let precondition = proof
            .open_rooted_detailed(Path::new("/../outside"))
            .unwrap_err();
        assert!(
            precondition.reason.contains("without parent traversal"),
            "{precondition:?}"
        );
        assert_eq!(precondition.resolution_errno, None);
        let large = group.program.with_file_name("large-sparse-no-fallback");
        let file = std::fs::File::create(&large).unwrap();
        let len = 600 * 1024 * 1024u64;
        file.set_len(len).unwrap();
        assert_eq!(
            proof
                .open_rooted_object_detailed(&large)
                .unwrap()
                .metadata()
                .unwrap()
                .len(),
            len
        );
        proof.validate(&mut work).unwrap();
        group.call_three();
    }

    /// A live local view with only its retained root id flipped foreign: a
    /// chroot-like gate (foreign root, shared mount namespace) without
    /// needing root. The namespace half stays real; the flipped id is
    /// display-only here, so the held root fd still serves real opens.
    fn foreign_root_shared_namespace_view<'a>(
        pin: &'a PidPin,
        work: &mut CaptureWorkBudget,
    ) -> ViewFilesystem<'a> {
        let mut proof = ViewFilesystem::open(pin, work).unwrap();
        proof
            .cold
            .as_mut()
            .expect("leave_leader proves a cold view")
            .filesystem
            .root_id
            .inode ^= 1;
        proof
    }

    /// The gate lives at the call site: a real non-resolution failure in a
    /// gated view never retries on the host — the original reason is
    /// preserved byte-identical. `/bin/sh` would open on the host if the
    /// gate leaked, so a preserved error proves no retry was attempted.
    #[test]
    fn gated_view_skips_the_host_fallback_for_non_resolution_failures() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = foreign_root_shared_namespace_view(&pin, &mut work);
        let failure = proof
            .open_rooted_detailed(Path::new("/../outside"))
            .unwrap_err();
        assert_eq!(failure.resolution_errno, None);
        let error = proof
            .open_mapped_fallback(Path::new("/bin/sh"), failure.clone(), false)
            .unwrap_err();
        assert_eq!(error.reason, failure.reason);
        assert!(
            !error.reason.contains("(host-root fallback:"),
            "a non-resolution failure must never retry: {}",
            error.reason
        );
        group.call_three();
    }

    /// Twin: a real resolution failure in the same gated view retries, and
    /// the call site retries through `open_host_regular` — an ordinary host
    /// file opens, while a magic link is refused with ELOOP, never followed
    /// to "not a regular file".
    #[test]
    fn gated_view_retries_resolution_failures_through_the_host_opener() {
        use std::os::unix::io::AsRawFd as _;
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = foreign_root_shared_namespace_view(&pin, &mut work);
        let missing = proof
            .open_rooted_detailed(Path::new("/definitely/not/under/any/root"))
            .unwrap_err();
        assert_eq!(missing.resolution_errno, Some(libc::ENOENT));
        proof
            .open_mapped_fallback(Path::new("/bin/sh"), missing, false)
            .expect("a resolution failure in a gated view retries on the host");
        let missing = proof
            .open_rooted_detailed(Path::new("/definitely/not/under/any/root"))
            .unwrap_err();
        let held = std::fs::File::open("/dev/null").unwrap();
        let magic = format!("/proc/self/fd/{}", held.as_raw_fd());
        let error = proof
            .open_mapped_fallback(Path::new(&magic), missing, false)
            .unwrap_err();
        assert!(
            error.reason.contains("(host-root fallback:"),
            "a resolution failure must attempt the host fallback: {}",
            error.reason
        );
        assert!(
            error.reason.contains("Too many levels of symbolic links")
                || error.reason.contains("os error 40"),
            "the call site must refuse magic links (ELOOP): {}",
            error.reason
        );
        assert!(
            !error.reason.contains("not a regular file"),
            "the call site must not follow the link: {}",
            error.reason
        );
        group.call_three();
    }
}

/// First-`Tgid` parse for retained-member proofs, shared with
/// `scopekit_procfs`; acquisition stays with the callers. It sits after the
/// test module so no cited line number in the caller inventories moves.
#[allow(clippy::items_after_test_module)]
fn tgid_from_status(status: &str) -> Option<u32> {
    scopekit_procfs::status::status_tgid(status).ok()
}
