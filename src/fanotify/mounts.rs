//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/fanotify.rs

use super::*;

/// Pseudo filesystems that never hold providers and are never marked.
/// Anything else is attempted; per-mount failures (overlayfs/9p
/// `EOPNOTSUPP`, racing unmounts) are tolerated, never fatal.
/// `autofs` is skipped as well: opening the trigger would mount (and,
/// re-opened every 30 s, keep mounted) NAS shares, and a dead server
/// would hang the pass. A share already mounted still shows through
/// its own real filesystem entry, which is marked.
pub(super) const PSEUDO_FS: &[&str] = &[
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "debugfs",
    "tracefs",
    "bpf",
    "securityfs",
    "configfs",
    "fusectl",
    "selinuxfs",
    "nsfs",
    "binfmt_misc",
    "mqueue",
    "devpts",
    "devtmpfs",
    "sockfs",
    "pipefs",
    "anon_inodefs",
    "autofs",
];

/// One mount's kernel identity: its mount id plus its filesystem
/// device (`major:minor` from mountinfo). Mark coverage keys on
/// this, never on the mount-point path: a filesystem mounted at a
/// path an earlier mount occupied is a different identity, and the
/// earlier mount's mark died with its unmounted superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MountIdentity {
    pub(super) mount_id: u64,
    pub(super) dev_major: u32,
    pub(super) dev_minor: u32,
}

/// One visible mount a mark pass must cover: the point is only the
/// locator handed to `fanotify_mark`; the identity decides coverage.
/// `None` when the mountinfo identity fields do not parse — such a
/// mount can be marked but its coverage cannot be retained, so a
/// failed mark counts it uncovered (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountToMark {
    pub(super) point: std::path::PathBuf,
    pub(super) identity: Option<MountIdentity>,
}

/// One mark attempt: the mount the held open resolved to, and the
/// mount actually marked when the syscall succeeded. A failed add
/// keeps its resolved identity so the evaluator can credit a path
/// that still reaches an already-marked filesystem (an unchanged
/// shadow after the capability shed) instead of filing a false gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MarkOutcome {
    pub(super) resolved: Option<MountIdentity>,
    pub(super) marked: Option<MountIdentity>,
}

/// Mounts to mark, parsed from `/proc/self/mountinfo` text: field 1
/// is the mount id, field 3 the filesystem device, field 5 the mount
/// point, and the field after `" - "` is the fstype. Malformed lines
/// are skipped; escapes (`\040` etc.) are decoded. Paths stay
/// byte-exact (`PathBuf`): a lossy string could miss a mark. A point
/// mounted over keeps the last (topmost) entry, which is where the
/// path resolves — and a pseudo overmount (an `autofs` trigger over a
/// real path) removes the lower same-path locator instead of leaving
/// it behind: overmount replacement wins over the pseudo skip, so the
/// hidden path never reaches the mark pass. Real entries mounted
/// later at descendant paths are still visible and are kept; entries
/// the trigger already hides are dropped with the lower mount.
pub(crate) fn mounts_for_marks(mountinfo: &str) -> Vec<MountToMark> {
    // A point-to-index map keeps the overmount lookup O(1) amortized
    // per line: a dense table holds thousands of mounts and the arming
    // pass runs under a one-second bound, so the per-line scan it
    // replaces would eat the whole budget on parsing alone. Same result
    // in the same order — overmounts still update in place — only the
    // lookup is faster. Each trigger removal that actually drops mounts
    // still rebuilds the index over the survivors, so a pathological
    // table with O(n) removing triggers stays O(n²); ordinary tables
    // (a handful of triggers) parse in linear time, and v0.7.1 was
    // quadratic on every dense table either way.
    let mut mounts: Vec<MountToMark> = Vec::new();
    let mut index: HashMap<std::path::PathBuf, usize> = HashMap::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(sep) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        if fields.len() < 5 || fields.len() <= sep + 1 {
            continue;
        }
        let point = unescape_mountinfo(fields[4]);
        if point.as_os_str().is_empty() {
            continue;
        }
        if PSEUDO_FS.contains(&fields[sep + 1]) {
            // What the trigger covers is hidden: drop the lower
            // same-path locator and any descendant locators mounted
            // before it, so neither reaches the mark pass (opening
            // such a path would open the trigger). Marking through a
            // real cover is harmless — the mark lands on the coverer
            // and is credited there — but an `autofs` trigger must
            // never be opened at all.
            let before = mounts.len();
            mounts.retain(|mount| !mount.point.starts_with(&point));
            if mounts.len() != before {
                index.clear();
                for (at, mount) in mounts.iter().enumerate() {
                    index.insert(mount.point.clone(), at);
                }
            }
            continue;
        }
        let identity = parse_mount_identity(fields[0], fields[2]);
        if let Some(&at) = index.get(&point) {
            mounts[at].identity = identity;
            continue;
        }
        index.insert(point.clone(), mounts.len());
        mounts.push(MountToMark { point, identity });
    }
    mounts
}

/// Parses one mountinfo identity pair (`mount id`, `major:minor`).
pub(super) fn parse_mount_identity(mount_id: &str, dev: &str) -> Option<MountIdentity> {
    let (major, minor) = dev.split_once(':')?;
    Some(MountIdentity {
        mount_id: mount_id.parse().ok()?,
        dev_major: major.parse().ok()?,
        dev_minor: minor.parse().ok()?,
    })
}

/// Decodes mountinfo octal escapes in a mount-point field, byte-exact.
pub(super) fn unescape_mountinfo(field: &str) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut out = Vec::with_capacity(field.len());
    let bytes = field.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1].is_ascii_digit()
            && bytes[index + 2].is_ascii_digit()
            && bytes[index + 3].is_ascii_digit()
        {
            let value = (bytes[index + 1] - b'0') * 64
                + (bytes[index + 2] - b'0') * 8
                + (bytes[index + 3] - b'0');
            out.push(value);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    std::path::PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// Bound on the retained covered-filesystem set: the mount table it
/// mirrors is itself size-capped below, and the set never retains a
/// mount point the current table no longer shows.
pub(super) const MARK_COVERAGE_CAP: usize = 8192;

/// Decides filesystem-mark coverage for one (re-)mark pass: each
/// visible mount is offered to `mark` by its point; a success covers
/// the path it resolved through, whether that is the snapshot mount
/// itself (a direct hit) or a shadowing mount the open resolved to
/// instead (a file bind's underlying filesystem, an overmount that
/// landed after the snapshot, a triggered automount: opens at the
/// path hit the marked filesystem either way). A failure still
/// covers the path when the snapshot mount carries a retained mark
/// from an earlier pass on the *same mount identity*, or when the
/// failed add resolved to an already-marked identity (an unchanged
/// shadow after the capability shed: the startup mark on the
/// resolving mount survives the shed and keeps delivering). A
/// failure that resolved to an unmarked identity, or never resolved
/// at all, counts as uncovered. The next covered set retains exactly
/// the mounts actually marked plus the retained snapshot mounts
/// still visible — never a shadowed snapshot identity, so a
/// shadowing mount that goes away leaves the reappeared snapshot
/// honestly uncovered. A remount or a replacement filesystem at an
/// already covered path carries a new mount id, so it never inherits
/// the dead mount's coverage. Coverage therefore comes from this
/// retained-identity set alone — traffic on older filesystems can
/// never stand in for a filesystem whose mark failed.
///
/// Charging (INV-2): one credit per mount offered to `mark`, admitted
/// first; retained mounts re-cover for free and consume nothing. The
/// first refusal stops offering — the loop still walks the rest, so
/// the unattempted remainder is counted uncovered (never silent) and
/// retained mounts past the stop keep their coverage — and the pass
/// reports `spent` with `resume_after` set to the last mount offered,
/// so the next pass continues the rotation after it instead of
/// re-spending its budget on the same head. A pass that visits every
/// mount without a refusal resets `resume_after` to `None`. A stale
/// cursor (its mount left the table) restarts the rotation from the
/// head. Returns the typed [`MarkPassOutcome`]; a nonzero uncovered
/// count owes the finite unavailable-learning gap.
pub(crate) fn evaluate_mark_coverage(
    previously_covered: &BTreeSet<MountIdentity>,
    visible: &[MountToMark],
    mut mark: impl FnMut(&std::path::Path) -> MarkOutcome,
    admit: &mut dyn FnMut() -> bool,
    resume_after: Option<&std::path::Path>,
) -> MarkPassOutcome {
    // Each entry is judged by its own mark outcome alone, so one
    // pass over the snapshot cannot credit the wrong mount however
    // the table is ordered. The callback reports the mount the held
    // open resolved to alongside the mount actually marked, both
    // derived from the held descriptor — never the snapshot's
    // say-so. A successful mark covers its path even when the open
    // resolved to a different mount than the snapshot; a failed add
    // covers its path only when it resolved to an already-marked
    // identity, whether retained from an earlier pass or marked
    // earlier in this same pass.
    let mut covered = BTreeSet::new();
    let mut uncovered = 0usize;
    let mut attempted = 0usize;
    let mut spent = false;
    let mut resume = resume_after.map(|point| point.to_path_buf());
    // The rotation resumes after the cursor's mount; a stale cursor
    // restarts from the head. Mounts before the head keep retained
    // coverage for free and count uncovered otherwise — this pass
    // offers them nothing, and the rotation revisits them.
    let start_at = resume_after
        .and_then(|point| visible.iter().position(|mount| mount.point == point))
        .map(|at| at + 1)
        .unwrap_or(0);
    for (index, mount) in visible.iter().enumerate() {
        if index < start_at {
            if let Some(identity) = mount.identity
                && previously_covered.contains(&identity)
                && covered.len() < MARK_COVERAGE_CAP
            {
                covered.insert(identity);
            } else {
                uncovered += 1;
            }
            continue;
        }
        if let Some(identity) = mount.identity
            && previously_covered.contains(&identity)
            && covered.len() < MARK_COVERAGE_CAP
        {
            covered.insert(identity);
            continue;
        }
        if !spent {
            spent = !admit();
        }
        if spent {
            uncovered += 1;
            continue;
        }
        attempted += 1;
        resume = Some(mount.point.clone());
        let outcome = mark(&mount.point);
        if let Some(marked) = outcome.marked
            && covered.len() < MARK_COVERAGE_CAP
        {
            covered.insert(marked);
            continue;
        }
        if outcome.marked.is_none()
            && let Some(resolved) = outcome.resolved
            && covered.len() < MARK_COVERAGE_CAP
            && (previously_covered.contains(&resolved) || covered.contains(&resolved))
        {
            covered.insert(resolved);
            continue;
        }
        uncovered += 1;
    }
    if !spent {
        resume = None;
    }
    MarkPassOutcome {
        covered,
        uncovered,
        attempted,
        spent,
        resume_after: resume,
        table_gap: false,
    }
}

/// Cap on the mount-table bytes one mark pass retains: a 50k-mount
/// table is about 7 MiB, and the pass must never hold it all. Bytes
/// past the cap are unseen mounts, never silently covered.
pub(super) const MOUNTINFO_CAP: usize = 1024 * 1024;

/// One table chunk read: a full capped table costs 16 admitted reads.
pub(super) const MOUNTINFO_CHUNK_BYTES: usize = 64 * 1024;

/// One mark pass's credit allowance (INV-2): the table read plus one
/// credit per mount attempt. A busy home PC shows hundreds of mounts;
/// the allowance covers those with wide margin and bounds a
/// pathological table to one bounded pass, resumed by later passes.
pub(super) const MARK_PASS_BUDGET: usize = 4096;

/// How one mark pass obtained its mount table. Anything but
/// [`MountTableOutcome::Complete`] owes the table gap: the pass marks
/// what it parsed and counts the unseen remainder uncovered, never
/// `/`-only full coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MountTableOutcome {
    /// The whole table parsed.
    Complete,
    /// Only a prefix parsed (the read cap hit, or an admission
    /// refused mid-read): the rest of the table is unseen.
    Truncated,
    /// Nothing usable parsed (unreadable, or zero mounts): the pass
    /// marks the `/` fallback blind.
    Unreadable,
}

/// One mount-table read: the mounts the pass covers plus how the read
/// went. Checked by exact equality: the mounts parsed and the outcome
/// decide the pass's gap honestly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountTableRead {
    pub mounts: Vec<MountToMark>,
    pub outcome: MountTableOutcome,
}

/// The typed outcome of one mark pass, checked by exact equality:
/// the next covered set, how many visible filesystems it leaves
/// uncovered (a nonzero count owes the finite unavailable-learning
/// gap), how many mounts it attempted, whether the budget refused
/// mid-pass (then `resume_after` continues the rotation on the next
/// pass and the unattempted remainder is counted, never silent), and
/// whether the mount table itself owed the gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MarkPassOutcome {
    pub covered: BTreeSet<MountIdentity>,
    pub uncovered: usize,
    pub attempted: usize,
    pub spent: bool,
    pub resume_after: Option<std::path::PathBuf>,
    pub table_gap: bool,
}

/// The mounts a mark pass must cover, from the observer's mount
/// table at `mountinfo` (production: `/proc/self/mountinfo`; tests
/// pass a fixture): a metered chunked read holding at most
/// `cap_bytes` plus one chunk. The open (with its close) and each
/// chunk read are admitted first; a refusal truncates the read
/// instead of failing it, so every refusal path means bytes unseen.
/// The in-memory parse of the retained bytes is bounded, syscall-free
/// work and takes no credit. An unreadable table, or one that parses
/// to zero mounts, falls back to `/` alone with
/// [`MountTableOutcome::Unreadable`]: the mark is blind and the
/// unseen table owes the gap.
pub(super) fn read_mount_table(
    mountinfo: &std::path::Path,
    cap_bytes: usize,
    admit: &mut dyn FnMut() -> bool,
) -> MountTableRead {
    let fallback = || MountTableRead {
        mounts: vec![MountToMark {
            point: std::path::PathBuf::from("/"),
            identity: None,
        }],
        outcome: MountTableOutcome::Unreadable,
    };
    let Some(path) = mountinfo.to_str() else {
        return fallback();
    };
    let mut file = match metered_io::MeteredFile::open(path, admit) {
        None => {
            return MountTableRead {
                mounts: fallback().mounts,
                outcome: MountTableOutcome::Truncated,
            };
        }
        Some(Err(_)) => return fallback(),
        Some(Ok(file)) => file,
    };
    let mut kept = Vec::new();
    let mut chunk = vec![0u8; MOUNTINFO_CHUNK_BYTES];
    loop {
        if kept.len() >= cap_bytes {
            // At the cap: one single-byte probe decides whether the
            // table continues. More bytes (or an unprovable end, on
            // refusal or error) truncate; a clean end completes.
            let probe = file.read(&mut chunk[..1], admit);
            match probe {
                Some(Ok(0)) => return finish_mount_table(kept, MountTableOutcome::Complete),
                _ => return finish_mount_prefix(kept),
            }
        }
        let count = match file.read(&mut chunk, admit) {
            None => return finish_mount_prefix(kept),
            Some(Err(_)) => return finish_mount_prefix(kept),
            Some(Ok(0)) => return finish_mount_table(kept, MountTableOutcome::Complete),
            Some(Ok(count)) => count,
        };
        let room = cap_bytes.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..count.min(room)]);
        if count > room {
            // The chunk itself ran past the cap: the table continues.
            return finish_mount_prefix(kept);
        }
    }
}

/// Parses kept table bytes read to a clean end: every byte parses
/// (even a final line without its newline, as at end of file), and an
/// empty parse coerces to [`MountTableOutcome::Unreadable`] — an empty
/// table proves no mounts, so the `/` fallback is blind.
pub(super) fn finish_mount_table(kept: Vec<u8>, outcome: MountTableOutcome) -> MountTableRead {
    let Ok(text) = String::from_utf8(kept) else {
        return MountTableRead {
            mounts: vec![MountToMark {
                point: std::path::PathBuf::from("/"),
                identity: None,
            }],
            outcome: MountTableOutcome::Unreadable,
        };
    };
    let mounts = mounts_for_marks(&text);
    if mounts.is_empty() {
        return MountTableRead {
            mounts: vec![MountToMark {
                point: std::path::PathBuf::from("/"),
                identity: None,
            }],
            outcome: MountTableOutcome::Unreadable,
        };
    }
    MountTableRead { mounts, outcome }
}

/// Parses a truncated table prefix: only complete lines (through the
/// last newline) parse; the partial tail belongs to the unseen
/// remainder. Zero complete lines fall back to `/`, still truncated.
pub(super) fn finish_mount_prefix(kept: Vec<u8>) -> MountTableRead {
    let end = kept
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|at| at + 1)
        .unwrap_or(0);
    let mut read = finish_mount_table(kept[..end].to_vec(), MountTableOutcome::Truncated);
    if read.outcome == MountTableOutcome::Unreadable {
        // Zero complete lines: the read stopped early, not cleanly.
        read.outcome = MountTableOutcome::Truncated;
    }
    read
}

/// The mount identity of a held descriptor: its fdinfo mount id
/// keys into the pass snapshot for the snapshot device, so a mark
/// placed through this descriptor is credited to the mount actually
/// marked. The table device wins over the fd's own because btrfs
/// reports a per-subvolume anonymous device from fstat while
/// mountinfo carries the shared superblock device — comparing fd
/// devices would leave every subvolume mount falsely uncovered. A
/// mount id absent from the snapshot (an automount the open itself
/// triggered, an overmount that landed after the snapshot) falls
/// back to the fd's own device: the mark went somewhere real, and
/// the fallback credits that mount instead of silence. `None` only
/// when the mount id cannot be read at all.
pub(super) fn mount_identity_of_fd(fd: &OwnedFd, mounts: &[MountToMark]) -> Option<MountIdentity> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    let mount_id = text.lines().find_map(|line| {
        line.strip_prefix("mnt_id:")
            .and_then(|value| value.trim().parse().ok())
    })?;
    if let Some(identity) = mounts
        .iter()
        .filter_map(|mount| mount.identity)
        .find(|identity| identity.mount_id == mount_id)
    {
        return Some(identity);
    }
    // SAFETY: fstat on our own held descriptor into a zeroed stat.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return None;
    }
    Some(MountIdentity {
        mount_id,
        dev_major: libc::major(stat.st_dev),
        dev_minor: libc::minor(stat.st_dev),
    })
}

/// Opens a mount point for a filesystem mark: a real `O_RDONLY`
/// directory handle, never `O_PATH` (the kernel rejects
/// `FAN_MARK_FILESYSTEM` through an `O_PATH` fd with `EBADF` —
/// probed, not just read from the man page — so `O_PATH` cannot
/// carry the mark even though it would avoid automount triggers).
/// Automount triggers are avoided by skipping the `autofs` fstype
/// instead: the trigger is never opened at all. `O_DIRECTORY |
/// O_NOFOLLOW` bind the handle to the directory itself, so the mark
/// and its identity credit cannot slide onto a non-directory or
/// through a trailing symlink. `None` (an unopenable mount point) is
/// a named gap, never silent coverage.
pub(super) fn open_mount_for_mark(point: &std::path::Path) -> Option<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(point.as_os_str().as_bytes()).ok()?;
    // SAFETY: libc call; the NUL-terminated path is valid.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a fresh owned descriptor from the open above.
    Some(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Opens a file bind mount for a filesystem mark. The type is probed
/// first through an `O_PATH | O_NOFOLLOW | O_CLOEXEC` fd, which never
/// opens the object itself (no device side effects, no automount
/// trigger — open(2)): only a regular file proceeds. A device bind
/// (`/dev/watchdog`, a tty), fifo, socket or symlink is never opened
/// `O_RDONLY` — opening a watchdog arms it, opening a tty without
/// `O_NOCTTY` can take a controlling terminal — and is skipped
/// instead (the uncovered count files the named gap, never silent
/// coverage). The read-only handle reopens the type-checked probe
/// through its own `/proc/self/fd/N` link and never re-resolves the
/// pathname, so an ancestor swapped for a device between the probe
/// and the open cannot redirect it: a device is never opened, not
/// merely refused afterwards. The handle carries `O_NONBLOCK` and
/// `O_NOCTTY`, never `O_PATH` (the kernel rejects
/// `FAN_MARK_FILESYSTEM` through an `O_PATH` fd with `EBADF`) and
/// never `O_DIRECTORY` (a file bind refuses it with `ENOTDIR`); it
/// carries no `O_NOFOLLOW` because the fd link resolves to the held
/// object itself (`O_NOFOLLOW` would refuse that link with `ELOOP`) —
/// symlink refusal lives at the probe, which stats a symlink as
/// `S_IFLNK`. The final fd is re-statted and identity-checked
/// against the probe, so it is provably the same regular file. The
/// mark covers the file's filesystem — the same superblock its own
/// mount entry marks — so the bind needs no separate filesystem of
/// its own.
pub(super) fn open_file_for_mark(point: &std::path::Path) -> Option<OwnedFd> {
    open_file_for_mark_impl(point, || {}, |_| {})
}

/// Test seam: `on_readable_open` observes the file type (`S_IFMT` bits)
/// of every successful read-only reopen, including opens the final
/// identity check later refuses, so the device-safety tests prove a
/// device is never opened — not merely refused afterwards. A failed
/// post-open fstat reports `0` (unknown type, fail-closed). Production
/// passes a no-op.
#[cfg(test)]
pub(super) fn open_file_for_mark_with_readable_observer(
    point: &std::path::Path,
    on_readable_open: impl FnMut(u32),
) -> Option<OwnedFd> {
    open_file_for_mark_impl(point, || {}, on_readable_open)
}

/// Test seam combining both hooks for the ancestor-swap twin.
#[cfg(test)]
pub(super) fn open_file_for_mark_with_hooks(
    point: &std::path::Path,
    pre_reopen: impl FnOnce(),
    on_readable_open: impl FnMut(u32),
) -> Option<OwnedFd> {
    open_file_for_mark_impl(point, pre_reopen, on_readable_open)
}

pub(super) fn open_file_for_mark_impl(
    point: &std::path::Path,
    pre_reopen: impl FnOnce(),
    mut on_readable_open: impl FnMut(u32),
) -> Option<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(point.as_os_str().as_bytes()).ok()?;
    // SAFETY: libc call; the NUL-terminated path is valid.
    let probe = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if probe < 0 {
        return None;
    }
    // SAFETY: `probe` is a fresh owned descriptor from the open above.
    let probe = unsafe { OwnedFd::from_raw_fd(probe) };
    // SAFETY: fstat on our own held descriptor into a zeroed stat.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(probe.as_raw_fd(), &mut stat) } != 0 {
        return None;
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return None;
    }
    let (probed_dev, probed_ino) = (stat.st_dev, stat.st_ino);
    pre_reopen();
    // The type-checked descriptor itself is the open path: the
    // read-only handle reopens the held probe through its own
    // `/proc/self/fd/N` link, following the repo's held-FD practice,
    // and never re-resolves the original pathname — an ancestor
    // replaced in between cannot redirect it onto a device. No
    // `O_NOFOLLOW` here: the fd link is traversed by the kernel to
    // the held object itself, and `O_NOFOLLOW` would refuse it with
    // `ELOOP` (probed, not just read from the man page).
    let fd_path = std::ffi::CString::new(format!("/proc/self/fd/{}", probe.as_raw_fd())).ok()?;
    // SAFETY: libc call; the NUL-terminated fd link is valid, and the
    // probe is alive for this whole call so the link cannot dangle.
    let raw = unsafe {
        libc::open(
            fd_path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a fresh owned descriptor from the open above.
    let held = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: fstat on our own held descriptor into a zeroed stat.
    let mut final_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(held.as_raw_fd(), &mut final_stat) } != 0 {
        on_readable_open(0);
        return None;
    }
    on_readable_open(final_stat.st_mode & libc::S_IFMT);
    if final_stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || (final_stat.st_dev, final_stat.st_ino) != (probed_dev, probed_ino)
    {
        return None;
    }
    Some(held)
}

/// Adds one filesystem mark through a held descriptor for the
/// mount point (the NULL-pathname fd form), returning the mount the
/// held open resolved to alongside the mount actually marked, both
/// read from that same descriptor against the pass snapshot.
/// Directories mark through the directory handle; file bind mounts
/// (a file where the snapshot shows a mount point) mark through a
/// file handle, covering the file's filesystem. The resolved
/// identity is reported even when the kernel refuses the add (for
/// example without `CAP_SYS_ADMIN` after the capability shed), so a
/// path that still reaches an already-marked filesystem stays
/// covered; an unresolvable open (for example an `O_RDONLY` open
/// refused with `EACCES`) or an unreadable identity marks nothing
/// and resolves to nothing: an uncredited mark is a named gap,
/// never silent coverage. Marking the held object — not re-resolving
/// the pathname inside the syscall — is what binds the credit to
/// the mount actually marked when an overmount races the mountinfo
/// snapshot.
pub(super) fn try_mark_filesystem(
    group: &OwnedFd,
    point: &std::path::Path,
    mounts: &[MountToMark],
) -> MarkOutcome {
    try_mark_filesystem_with(point, mounts, |held| {
        // SAFETY: libc call; the group and held descriptors are valid,
        // and a NULL pathname marks the held descriptor's object.
        0 == unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                libc::FAN_OPEN,
                held,
                std::ptr::null(),
            )
        }
    })
}

/// The periodic re-mark's mark step over the shared group: locks it
/// only around the `fanotify_mark` call, so a helper hung in a mount
/// open holds no group reference. After drain exit took the group,
/// every mark is refused (that pass result is unadopted anyway).
/// Poison is benign: the guarded value carries no invariant, so a
/// panicked helper never wedges a later pass.
pub(super) fn try_mark_filesystem_shared(
    shared: &Arc<Mutex<Option<OwnedFd>>>,
    point: &std::path::Path,
    mounts: &[MountToMark],
) -> MarkOutcome {
    try_mark_filesystem_with(point, mounts, |held| {
        let guard = shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(group) = guard.as_ref() else {
            return false;
        };
        // SAFETY: as above; the guard keeps the group alive across it.
        0 == unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                libc::FAN_OPEN,
                held,
                std::ptr::null(),
            )
        }
    })
}

/// Marks one mount point's filesystem through a held descriptor (see
/// `try_mark_filesystem`): opens and resolves first, then marks
/// through `mark`, which receives the held descriptor and reports
/// whether the kernel took the mark.
pub(super) fn try_mark_filesystem_with(
    point: &std::path::Path,
    mounts: &[MountToMark],
    mark: impl FnOnce(std::os::unix::io::RawFd) -> bool,
) -> MarkOutcome {
    let Some(held) = open_mount_for_mark(point).or_else(|| open_file_for_mark(point)) else {
        return MarkOutcome {
            resolved: None,
            marked: None,
        };
    };
    let resolved = mount_identity_of_fd(&held, mounts);
    let marked = if mark(held.as_raw_fd()) {
        resolved
    } else {
        None
    };
    MarkOutcome { resolved, marked }
}

/// One (re-)mark pass over the visible filesystems, retaining the
/// coverage earlier passes established: reads the mount table at
/// `mountinfo` (production: `/proc/self/mountinfo`) on the pass
/// budget, offers each mount to `mark` (which also sees the pass
/// snapshot for identity credit), and files the table gap when the
/// table read did not complete — the unseen remainder counts
/// uncovered, never `/`-only full coverage. Returns the typed
/// [`MarkPassOutcome`]. The arming pass cancels through its own
/// `mark` adapter (a cancelled pass places no further marks, so a
/// detached arming helper stops dirtying the group once the owner
/// gives up on it); the periodic re-mark runs to completion through
/// the shared group instead, and drain exit takes the group rather
/// than waiting for it.
pub(super) fn mark_visible_filesystems(
    mountinfo: &std::path::Path,
    previously_covered: &BTreeSet<MountIdentity>,
    resume_after: Option<&std::path::Path>,
    admit: &mut dyn FnMut() -> bool,
    mut mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
) -> MarkPassOutcome {
    let table = read_mount_table(mountinfo, MOUNTINFO_CAP, admit);
    let mut outcome = evaluate_mark_coverage(
        previously_covered,
        &table.mounts,
        |point| mark(point, &table.mounts),
        admit,
        resume_after,
    );
    if table.outcome != MountTableOutcome::Complete {
        outcome.uncovered += 1;
        outcome.table_gap = true;
    }
    outcome
}

/// One mark pass's [`MARK_PASS_BUDGET`] allowance as an admission
/// closure: production passes spend this and resume on the next pass.
pub(super) fn pass_budget() -> impl FnMut() -> bool {
    let mut remaining = MARK_PASS_BUDGET;
    move || {
        if remaining == 0 {
            false
        } else {
            remaining -= 1;
            true
        }
    }
}

/// One production mark slice with the finite [`MARK_PASS_BUDGET`]
/// allowance: the owner of the periodic re-mark's read-and-mark pass
/// (the table is re-read each period because mounts change across
/// periods). The startup arming instead reads once and rotates over
/// the snapshot through [`drive_startup_slices`]. Production and the
/// wiring twins share this; replacing its budget with unlimited fails
/// `learn_production_mark_slice_is_finite_and_exact`.
pub(super) fn production_mark_slice(
    mountinfo: &std::path::Path,
    previously_covered: &BTreeSet<MountIdentity>,
    resume_after: Option<&std::path::Path>,
    mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
) -> MarkPassOutcome {
    let mut budget = pass_budget();
    mark_visible_filesystems(
        mountinfo,
        previously_covered,
        resume_after,
        &mut budget,
        mark,
    )
}
