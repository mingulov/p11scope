//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Userspace executable resolution for unidentified caller images.
//!
//! The coordinator joins each unidentified image's domain-tagged task
//! cookie to the EXEC record's ticket (never a bare PID) and keeps
//! the EXEC's `(dev, ino)` pair per image. This resolver turns that
//! pair into a path, in order: (a) a still-live `/proc/<pid>/exe`
//! whose start time predates the EXEC, (b) an exe identity the scan
//! already learned from an admitted caller, (c) a lazy bounded
//! cached index of fixed system binary dirs, else (d) unknown with
//! its reason. The EXEC pair lives in the mapped-device domain, so
//! every candidate is verified by matching `(dev, ino)` there (a
//! private one-page mapping read back from our own maps), never by
//! stat alone. No argv, environ, key, PIN, or payload is ever read.

use crate::discovery::caller_registry::{ExeIdentity, ExeResolution, UnboundExe};
use scopekit_procfs::mountinfo;
use std::collections::HashMap;
use std::os::unix::fs::{DirEntryExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

#[path = "unbound_exe/index_build.rs"]
mod index_build;
use index_build::{Index, IndexBuild, read_mounts};

#[path = "unbound_exe/pass_tables.rs"]
mod pass_tables;
pub(crate) use pass_tables::begin_probe_pass;

/// Fixed system binary dirs for source (c): never the user's PATH
/// or environment. `/usr/libexec` is additionally indexed one level
/// below it.
pub(crate) const SYSTEM_BINARY_DIRS: [&str; 7] = [
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/bin",
    "/sbin",
    "/usr/libexec",
];

/// The one root indexed an extra level below it.
const LIBEXEC_SUBDIR_ROOT: &str = "/usr/libexec";

/// LIM-1: the system index never holds more entries than this;
/// measured 5,675 entries across the fixed roots on the build host,
/// so the cap carries an order of
/// magnitude of headroom and is never lowered.
pub(crate) const DEFAULT_MAX_SYSTEM_INDEX_ENTRIES: usize = 65_536;

/// The index rebuilds at most this often.
const INDEX_REFRESH_WINDOW_NS: u64 = 5_000_000_000;

/// A rebuild holds the caller this long at a time, then leaves it alone this
/// long. The index it replaces answers meanwhile.
const REBUILD_SLICE: Duration = Duration::from_millis(if cfg!(test) { 10_000 } else { 5 });
const REBUILD_REST: Duration = Duration::from_millis(45);

/// Live-process reads for source (a): exactly the pid's start time
/// and exe identity, nothing else.
pub(crate) struct ProcReads<'a> {
    pub start_time: Box<dyn Fn(u32) -> Option<u64> + 'a>,
    pub exe_identity: Box<dyn Fn(u32) -> Option<ExeIdentity> + 'a>,
    /// False under pidns numbering mismatch, incomparable clocks,
    /// or boottime skew: (a) is skipped, never guessed.
    pub trusted: bool,
    pub mono_now: Option<u64>,
    pub boot_now: Option<u64>,
    pub tick_ns: u64,
}

/// A maps-domain `(dev, ino)` probe for learned paths: the
/// scripted closure in tests, the mapping probe in production.
type VerifyProbe<'a> = Box<dyn Fn(&str) -> Option<(u64, u64)> + 'a>;

/// The canonical spelling of a verified path for dedupe: the
/// canonicalized path, so a merged-`/usr` `/bin/x` vs `/usr/bin/x`
/// pair names one file. A path that verified moments ago but no
/// longer canonicalizes (deleted under us) stays its own
/// candidate under its raw spelling.
fn canonical_spelling(path: &str) -> String {
    std::fs::canonicalize(path)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

/// Distinct verified spellings by canonical path (the sorted-first
/// spelling kept per file), sorted for a stable order.
fn dedupe_canonical(paths: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut distinct: Vec<String> = paths
        .into_iter()
        .filter(|path| seen.insert(canonical_spelling(path)))
        .collect();
    distinct.sort();
    distinct
}

/// Open `path` for the mapping probe: close-on-exec, never a
/// controlling terminal, never following a final-component symlink,
/// never blocking on a FIFO or device open. A symlink (however
/// benign), a FIFO, a device, or anything unopenable fails closed
/// here, before any identity read — a path swapped in under a
/// user-writable dir can neither redirect the probe nor hang the
/// root observer.
fn open_probe(path: &str) -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .ok()
}

/// Open one `/proc/<pid>/exe` link for source (a): the same safe
/// open minus `O_NOFOLLOW`, because the path itself is a
/// kernel-managed symlink the kernel always resolves to the
/// process's real executable — never to a user-controlled target.
/// Any other shape is refused: only `/proc/<digits>/exe` resolves
/// here.
fn open_proc_exe_link(path: &str) -> Option<std::fs::File> {
    let pid = path.strip_prefix("/proc/")?.strip_suffix("/exe")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .ok()
}

/// The maps-domain identity of one path: privately map its first
/// page and read the mapping's `(dev, ino)` from our own maps (no
/// capability needed for our own mappings). This is the device
/// domain the kernel's EXEC pair lives in (`i_sb->s_dev`): on btrfs
/// it differs from `stat`'s subvolume device, so stat alone can
/// never confirm an EXEC pair there. Fail-closed: any failure
/// (unopenable, symlink, non-regular, empty, unmappable,
/// unparsable) is `None`. Content is never read — the page is
/// mapped, never touched.
pub(crate) fn real_maps_identity(path: &str) -> Option<(u64, u64)> {
    let file = open_probe(path)?;
    maps_identity_of_open_file(&file, "/proc/thread-self/mountinfo", true)
}

/// Source (a): the maps-domain identity of a live process's own
/// executable, probed by opening its `/proc/<pid>/exe` link itself —
/// never by opening the readlink target, which a user-writable dir
/// could swap for a FIFO or a device between the link read and the
/// open. Only `/proc/<digits>/exe` paths resolve here.
pub(crate) fn real_maps_identity_proc_exe_link(path: &str) -> Option<(u64, u64)> {
    let file = open_proc_exe_link(path)?;
    // A process in another mount namespace: its own table names the mount.
    let mounts = path.strip_suffix("exe")?.to_string() + "mountinfo";
    maps_identity_of_open_file(&file, &mounts, false)
}

/// The shared probe tail: `fstat` regularity (a real page to map)
/// gates the private one-page mapping, whose `(dev, ino)` reads back
/// from our own maps. An overlay file that names itself answers instead
/// ([`exec_pair`]), with `mounts` as the table of its mount.
fn maps_identity_of_open_file(
    file: &std::fs::File,
    mounts: &str,
    by_path: bool,
) -> Option<(u64, u64)> {
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let page = 4096usize;
    // SAFETY: length is nonzero, the fd is open, the offset is 0;
    // the mapping is never accessed, only looked up in our own maps.
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            std::os::fd::AsRawFd::as_raw_fd(file),
            0,
        )
    };
    if addr == libc::MAP_FAILED {
        return None;
    }
    let addr = addr as u64;
    let found = scopekit_procfs::maps_read::read_maps_bytes("/proc/self/maps")
        .ok()
        .and_then(|maps| maps_identity_at(&maps, addr));
    // SAFETY: the exact pair of the mmap above.
    unsafe {
        libc::munmap(addr as *mut libc::c_void, page);
    }
    found.map(|mapped| exec_pair(mapped, overlay_file(file, &meta, mounts), by_path))
}

/// An opened overlay file: what `fstat` and `fdinfo` call it, and the device
/// of the mount it was opened through.
struct OverlayFile {
    stat_dev: (u32, u32),
    mount_dev: (u32, u32),
    stat_ino: u64,
    /// `i_ino`, the number the kernel's records hold.
    kernel_ino: Option<u64>,
    links: u64,
}

/// The inode number the kernel holds for an open file (`i_ino`).
fn fdinfo_ino(file: &std::fs::File) -> Option<u64> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(file);
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    let line = info.lines().find_map(|line| line.strip_prefix("ino:"))?;
    line.trim().parse().ok()
}

fn overlay_file(
    file: &std::fs::File,
    meta: &std::fs::Metadata,
    mounts: &str,
) -> Option<OverlayFile> {
    use scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC;
    if crate::scope::filesystem_magic(file).ok()? != OVERLAYFS_SUPER_MAGIC {
        return None;
    }
    let mounts = pass_tables::table(mounts)?;
    let key = p11scope_manifest::identity::mapping_file_key_in_mountinfo(file, &mounts).ok()?;
    Some(OverlayFile {
        stat_dev: (libc::major(meta.dev()), libc::minor(meta.dev())),
        mount_dev: (
            u32::try_from(key.device_major).ok()?,
            u32::try_from(key.device_minor).ok()?,
        ),
        stat_ino: meta.ino(),
        kernel_ino: fdinfo_ino(file),
        links: meta.nlink(),
    })
}

/// The pair the kernel's EXEC record holds for a probed file. Before Linux
/// 6.8 the maps of an overlay file name the layer's file instead; from 6.8
/// the mapped pair is the kernel's and stands. The record's inode number is
/// the one `fdinfo` gives, which `stat` need not show. The device is proven
/// only where `fstat` gives the overlay's own (layers on one file system, or
/// xino); layers in two btrfs subvolumes can still share a number there
/// (docs/known-limitations.md).
///
/// A path (`by_path`) stands for the file only while it is its one name: an
/// overlay that breaks a hard link on copy-up leaves two inodes with one
/// number, and `stat` shows another for the changed one.
fn exec_pair(mapped: (u64, u64), overlay: Option<OverlayFile>, by_path: bool) -> (u64, u64) {
    let Some(file) = overlay else {
        return mapped;
    };
    let (major, minor) = file.mount_dev;
    let device = scopekit_identity::dev::MapsDev::from(scopekit_procfs::maps::Device {
        major: u64::from(major),
        minor: u64::from(minor),
    })
    .to_kernel()
    .word();
    if mapped.0 == device || file.stat_dev != file.mount_dev {
        return mapped;
    }
    match file.kernel_ino {
        Some(ino) if !by_path || (file.links == 1 && file.stat_ino == ino) => (device, ino),
        _ => mapped,
    }
}

/// Parse our own maps for the mapping covering `addr`: `(dev, ino)`
/// with the device reconstructed from the hex major:minor pair
/// through the one shared kernel encode ([`scopekit_identity::dev::MapsDev::to_kernel`]), so the
/// pair compares like for like with the kernel's raw `s_dev` word.
/// `libc::makedev` builds the userspace `st_dev` layout instead and
/// must never meet a maps pair. Malformed lines are skipped, never fatal.
fn maps_identity_at(maps: &[u8], addr: u64) -> Option<(u64, u64)> {
    maps.split(|byte| *byte == b'\n')
        .filter_map(|line| scopekit_procfs::maps::parse_maps(line).ok()?.pop())
        .find(|entry| (entry.start..entry.end).contains(&addr))
        .map(|entry| {
            (
                scopekit_identity::dev::MapsDev::from(entry.device)
                    .to_kernel()
                    .word(),
                entry.inode,
            )
        })
}

/// Scan-learned identities for source (b): maps-domain
/// `(dev, ino)` to path, re-verified by the mapping probe at use.
/// `all_by_identity` carries every learned spelling per pair when
/// the teacher set is known (production); `None` means exactly
/// `by_identity` (scripted single-path tests).
pub(crate) struct ScanLearned<'a> {
    pub by_identity: &'a HashMap<(u64, u64), String>,
    pub verify: VerifyProbe<'a>,
    pub all_by_identity: Option<&'a HashMap<(u64, u64), Vec<String>>>,
}

/// The directory's last change, if a later change is certain to move it: a
/// second change within the file system's clock step would keep the value.
/// A missing directory reads as the epoch, so its creation is a change.
fn change_time(dir: &Path) -> Option<SystemTime> {
    let changed = match std::fs::metadata(dir) {
        Ok(meta) => meta.modified().ok()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => SystemTime::UNIX_EPOCH,
        Err(_) => return None,
    };
    (crate::clock::system_elapsed(&changed).ok()? > Duration::from_secs(2)).then_some(changed)
}

/// Whether the directory is on overlayfs; an unreadable type counts as yes.
fn is_overlay(dir: &Path) -> bool {
    use scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC;
    std::fs::File::open(dir)
        .and_then(|dir| crate::scope::filesystem_magic(&dir))
        .map_or(true, |magic| magic == OVERLAYFS_SUPER_MAGIC)
}

/// Lazy system-binary index plus resolution.
pub(crate) struct ExeResolver {
    cap: usize,
    /// The last complete walk.
    index: Index,
    built_at: Option<u64>,
    /// The walk that will replace it, and when its last slice ended.
    building: Option<(IndexBuild, Option<Instant>)>,
    slice: (Duration, Duration),
    /// Builds so far (test-observed; production keeps the count so
    /// the lazy-build policy stays measurable).
    #[allow(dead_code)]
    builds: u64,
    /// Entries shed past the cap, sticky (test-observed).
    #[allow(dead_code)]
    shed: u64,
    clock: fn() -> Option<u64>,
    #[cfg(test)]
    index_dirs: Option<Vec<PathBuf>>,
    #[cfg(test)]
    now_override: Option<u64>,
    /// Scripted maps-domain answers by path (strict when set).
    #[cfg(test)]
    maps_override: Option<HashMap<String, (u64, u64)>>,
}

impl ExeResolver {
    pub(crate) fn new() -> Self {
        Self {
            cap: DEFAULT_MAX_SYSTEM_INDEX_ENTRIES,
            index: Index::default(),
            built_at: None,
            building: None,
            slice: (REBUILD_SLICE, REBUILD_REST),
            builds: 0,
            shed: 0,
            clock: crate::attach::monotonic_ns,
            #[cfg(test)]
            index_dirs: None,
            #[cfg(test)]
            now_override: None,
            #[cfg(test)]
            maps_override: None,
        }
    }

    /// Build the index now, while nothing waits, instead of on the first
    /// miss.
    pub(crate) fn prepare(&mut self) {
        self.refresh_index_if_stale();
    }

    /// Resolve one EXEC-joined `(dev, ino)` pair to a path: a live
    /// link, a scan record, the system index, else unknown with its
    /// reason. A `(0, 0)` pair reads unavailable without any read.
    pub(crate) fn resolve(
        &mut self,
        pid: u32,
        dev: u64,
        ino: u64,
        hook_ts_ns: u64,
        proc: &ProcReads<'_>,
        scan: &ScanLearned<'_>,
    ) -> UnboundExe {
        if dev == 0 && ino == 0 {
            return UnboundExe {
                dev,
                ino,
                path: None,
                resolution: ExeResolution::ExeUnavailable,
                identity_candidates: Vec::new(),
            };
        }
        if let Some(path) = Self::via_live_process(pid, dev, ino, hook_ts_ns, proc) {
            return UnboundExe {
                dev,
                ino,
                identity_candidates: vec![path.clone()],
                path: Some(path),
                resolution: ExeResolution::ProcAlive,
            };
        }
        // Sources (b) and (c) pool their verified spellings: the
        // shown path is the sorted-first verified spelling, learned
        // preferred over index; every distinct canonical spelling
        // lists as a candidate, sorted. One candidate reads
        // unambiguous; two or more keep the shown path and read
        // ambiguous, never unknown.
        let learned = Self::scan_learned_hits(dev, ino, scan);
        let indexed = self.system_index_hits(dev, ino);
        let mut seen = std::collections::HashSet::new();
        let mut candidates = Vec::new();
        for path in learned.iter().chain(indexed.iter()) {
            if seen.insert(canonical_spelling(path)) {
                candidates.push(path.clone());
            }
        }
        candidates.sort();
        let (path, resolution) = match (learned.first(), indexed.first()) {
            (Some(path), _) => (path, ExeResolution::ScanLearned),
            (None, Some(path)) => (path, ExeResolution::SystemIndex),
            (None, None) => {
                return UnboundExe {
                    dev,
                    ino,
                    path: None,
                    resolution: ExeResolution::PathUnknown,
                    identity_candidates: Vec::new(),
                };
            }
        };
        UnboundExe {
            dev,
            ino,
            path: Some(path.clone()),
            resolution,
            identity_candidates: candidates,
        }
    }

    /// Source (a): the pid is alive, its start tick predates the
    /// EXEC (boottime domain, suspend-tolerant), and its live
    /// maps-domain exe identity equals the joined pair. A reused
    /// pid reads a start after the EXEC and is never used. Only the
    /// start time and the exe identity are read — no cwd, cmdline,
    /// or environ.
    fn via_live_process(
        pid: u32,
        dev: u64,
        ino: u64,
        hook_ts_ns: u64,
        proc: &ProcReads<'_>,
    ) -> Option<String> {
        if !proc.trusted {
            return None;
        }
        let (mono_now, boot_now) = match (proc.mono_now, proc.boot_now) {
            (Some(mono), Some(boot)) => (mono, boot),
            _ => return None,
        };
        // The kernel floors the start tick, so `start * tick` is a
        // lower bound on the birth; the EXEC instant is estimated in
        // the boottime domain with the currently observed suspend
        // slack. The slack only grows after the EXEC, so the
        // estimate only grows with it: a start provably after the
        // EXEC is a different generation and refuses exactly, while
        // admission widens over a suspended capture. Residual: a
        // reuse within one tick plus later suspend, with the same
        // binary, still alive — the `(dev, ino)` equality below is
        // the second factor.
        let start = (proc.start_time)(pid)?;
        let slack = boot_now.saturating_sub(mono_now);
        let est = hook_ts_ns.saturating_add(slack);
        if start.saturating_mul(proc.tick_ns) > est {
            return None;
        }
        let live = (proc.exe_identity)(pid)?;
        if live.dev != dev || live.ino != ino {
            return None;
        }
        live.path
    }

    /// Source (b): every spelling the scan learned for this
    /// maps-domain `(dev, ino)` — the primary plus every known
    /// teacher spelling — re-verified by the mapping probe (a
    /// replaced file refuses), distinct by canonical path, sorted.
    fn scan_learned_hits(dev: u64, ino: u64, scan: &ScanLearned<'_>) -> Vec<String> {
        let mut spellings = Vec::new();
        if let Some(path) = scan.by_identity.get(&(dev, ino)) {
            spellings.push(path.clone());
        }
        if let Some(all) = scan.all_by_identity
            && let Some(paths) = all.get(&(dev, ino))
        {
            spellings.extend(paths.iter().cloned());
        }
        // The primary usually lists among the known spellings too:
        // each distinct spelling verifies once.
        spellings.sort();
        spellings.dedup();
        let verified: Vec<String> = spellings
            .into_iter()
            .filter(|path| (scan.verify)(path).is_some_and(|pair| pair == (dev, ino)))
            .collect();
        dedupe_canonical(verified)
    }

    /// Source (c): the lazy system index. Every same-ino candidate
    /// is confirmed against the joined pair in the mapped device
    /// domain (a deleted or replaced binary refuses, as does a
    /// stat-only pair on a split-device host); hits list distinct
    /// by canonical path, sorted.
    fn system_index_hits(&mut self, dev: u64, ino: u64) -> Vec<String> {
        self.refresh_index_if_stale();
        let Some(candidates) = self.index.entries.get(&ino) else {
            return Vec::new();
        };
        let verified: Vec<String> = candidates
            .iter()
            .filter(|path| {
                self.maps_identity_of(path)
                    .is_some_and(|pair| pair == (dev, ino))
            })
            .cloned()
            .collect();
        dedupe_canonical(verified)
    }

    /// The maps-domain identity of one indexed path: the scripted
    /// answer in tests when set (strict: an unscripted path reads
    /// `None`), else the mapping probe.
    fn maps_identity_of(&self, path: &str) -> Option<(u64, u64)> {
        #[cfg(test)]
        if let Some(answers) = &self.maps_override {
            return answers.get(path).copied();
        }
        real_maps_identity(path)
    }

    /// Build the index on the first miss, then again only when a listed
    /// directory changed, checked at most every few seconds. Without a
    /// clock the cache is kept, never rebuild-looped. A rebuild takes one
    /// slice per call; only the first build, with nothing to answer from,
    /// runs to its end.
    fn refresh_index_if_stale(&mut self) {
        if self.building.is_none() {
            if let Some(built) = self.built_at {
                let Some(now) = self.now_ns() else {
                    return;
                };
                if now.saturating_sub(built) < INDEX_REFRESH_WINDOW_NS {
                    return;
                }
                if self.tree_unchanged() {
                    self.built_at = Some(now);
                    return;
                }
            }
            self.builds += 1;
            self.building = Some((IndexBuild::new(self.index_dirs(), self.cap), None));
        }
        let first = self.built_at.is_none();
        let (work, rest) = self.slice;
        let Some((build, last)) = &mut self.building else {
            return;
        };
        if !first && last.is_some_and(|last| crate::clock::elapsed(&last) < rest) {
            return;
        }
        let complete = build.advance((!first).then(|| crate::clock::now() + work));
        *last = Some(crate::clock::now());
        if complete && let Some((build, _)) = self.building.take() {
            self.index = build.finish();
            self.shed = self.shed.saturating_add(self.index.shed);
            self.built_at = Some(self.now_ns().unwrap_or(0));
        }
    }

    /// Adding, removing or replacing a file changes its directory, and
    /// mounting over one changes the mount table. What cannot be read
    /// proves nothing.
    fn tree_unchanged(&self) -> bool {
        self.index.mounts.is_some()
            && self
                .index
                .walked
                .iter()
                .all(|(dir, stamp)| stamp.is_some() && *stamp == change_time(dir))
            && self.index.mounts == read_mounts(&self.index_dirs())
    }

    fn now_ns(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(now) = self.now_override {
            return Some(now);
        }
        (self.clock)()
    }

    fn index_dirs(&self) -> Vec<PathBuf> {
        #[cfg(test)]
        if let Some(dirs) = &self.index_dirs {
            return dirs.clone();
        }
        SYSTEM_BINARY_DIRS.iter().map(PathBuf::from).collect()
    }

    /// Test-only index root override (production always indexes the
    /// fixed system list).
    #[cfg(test)]
    pub(crate) fn set_index_dirs(&mut self, dirs: Vec<PathBuf>) {
        self.index_dirs = Some(dirs);
    }

    /// Test-only: how long a rebuild works per call, and rests after.
    #[cfg(test)]
    pub(crate) fn set_rebuild_slice(&mut self, work: Duration, rest: Duration) {
        self.slice = (work, rest);
    }

    /// Test-only index entry cap.
    #[cfg(test)]
    pub(crate) fn set_index_cap(&mut self, cap: usize) {
        self.cap = cap;
    }

    /// Test-only clock override (nanoseconds, monotonic).
    #[cfg(test)]
    pub(crate) fn set_now(&mut self, now_ns: u64) {
        self.now_override = Some(now_ns);
    }

    /// Test-only scripted maps-domain answers by path: the split
    /// stat/maps devices of a btrfs-style host, or any mapped
    /// identity. Strict when set: an unscripted path reads `None`.
    #[cfg(test)]
    pub(crate) fn set_scripted_maps_identities(&mut self, answers: HashMap<String, (u64, u64)>) {
        self.maps_override = Some(answers);
    }

    /// Index builds so far.
    #[cfg(test)]
    pub(crate) fn index_builds(&self) -> u64 {
        self.builds
    }

    /// Indexed entries.
    #[cfg(test)]
    pub(crate) fn index_len(&self) -> usize {
        self.index.paths
    }

    /// Entries shed past the cap, sticky.
    #[cfg(test)]
    pub(crate) fn index_shed(&self) -> u64 {
        self.shed
    }
}

impl Default for ExeResolver {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(test)]
mod tests;
