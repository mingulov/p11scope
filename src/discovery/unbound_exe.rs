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
use scopekit_procfs::mountinfo::{self, UnboundedMountTableBudget};
use std::collections::HashMap;
use std::os::unix::fs::{DirEntryExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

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
    maps_identity_of_open_file(&file)
}

/// Source (a): the maps-domain identity of a live process's own
/// executable, probed by opening its `/proc/<pid>/exe` link itself —
/// never by opening the readlink target, which a user-writable dir
/// could swap for a FIFO or a device between the link read and the
/// open. Only `/proc/<digits>/exe` paths resolve here.
pub(crate) fn real_maps_identity_proc_exe_link(path: &str) -> Option<(u64, u64)> {
    let file = open_proc_exe_link(path)?;
    maps_identity_of_open_file(&file)
}

/// The shared probe tail: `fstat` regularity (a real page to map)
/// gates the private one-page mapping, whose `(dev, ino)` reads back
/// from our own maps.
fn maps_identity_of_open_file(file: &std::fs::File) -> Option<(u64, u64)> {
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
    found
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
    (changed.elapsed().ok()? > Duration::from_secs(2)).then_some(changed)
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
    /// Candidates by ino (walk order per bucket): the lookup
    /// confirms each candidate's mapped `(dev, ino)`, so a host
    /// whose stat and mapped devices differ still resolves.
    entries: HashMap<u64, Vec<String>>,
    /// Indexed paths (the unit the cap bounds).
    paths: usize,
    built_at: Option<u64>,
    /// Every directory the walk listed with its change time just before,
    /// so an unchanged tree is not walked again.
    walked: Vec<(PathBuf, Option<SystemTime>)>,
    /// The mounts inside the indexed roots when the walk began; `None` when
    /// the mount table could not be read.
    mounts: Option<Vec<(u64, PathBuf)>>,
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
            entries: HashMap::new(),
            paths: 0,
            built_at: None,
            walked: Vec::new(),
            mounts: None,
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
        let Some(candidates) = self.entries.get(&ino) else {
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
    /// clock the cache is kept, never rebuild-looped.
    fn refresh_index_if_stale(&mut self) {
        if self.built_at.is_some() {
            match (self.built_at, self.now_ns()) {
                (Some(built), Some(now)) if now.saturating_sub(built) < INDEX_REFRESH_WINDOW_NS => {
                    return;
                }
                (_, None) => return,
                (_, now) if self.tree_unchanged() => {
                    self.built_at = now;
                    return;
                }
                _ => {}
            }
        }
        self.rebuild();
    }

    /// Adding, removing or replacing a file changes its directory, and
    /// mounting over one changes the mount table. What cannot be read
    /// proves nothing.
    fn tree_unchanged(&self) -> bool {
        self.mounts.is_some()
            && self.mounts == self.read_mounts()
            && self
                .walked
                .iter()
                .all(|(dir, stamp)| stamp.is_some() && *stamp == change_time(dir))
    }

    /// The calling thread's mounts inside the indexed roots.
    fn read_mounts(&self) -> Option<Vec<(u64, PathBuf)>> {
        let table = std::fs::File::open("/proc/thread-self/mountinfo").ok()?;
        let table =
            mountinfo::read_mountinfo(table, &mut UnboundedMountTableBudget::default()).ok()?;
        let roots: Vec<PathBuf> = self
            .index_dirs()
            .iter()
            .filter_map(|dir| dir.canonicalize().ok())
            .collect();
        Some(
            mountinfo::rows(table.as_bytes())
                .filter_map(|row| {
                    let id = std::str::from_utf8(row.mount_id).ok()?.parse().ok()?;
                    let point = std::str::from_utf8(row.mount_point).ok()?;
                    Some((id, mountinfo::unescape_octal(point)))
                })
                .filter(|(_, point)| roots.iter().any(|root| point.starts_with(root)))
                .collect(),
        )
    }

    fn now_ns(&self) -> Option<u64> {
        #[cfg(test)]
        if let Some(now) = self.now_override {
            return Some(now);
        }
        (self.clock)()
    }

    /// Walk the fixed roots (sorted, so same-ino candidates keep
    /// walk order), skipping final-component symlinks and
    /// non-files, bounded by the cap. Unreadable roots shed
    /// silently: the index is a hint, and a miss degrades to
    /// unknown, never to an error.
    fn rebuild(&mut self) {
        self.builds += 1;
        self.entries.clear();
        self.paths = 0;
        self.walked.clear();
        self.mounts = self.read_mounts();
        for dir in self.index_dirs() {
            if self.paths >= self.cap {
                break;
            }
            self.index_dir(&dir, 0);
        }
        self.built_at = Some(self.now_ns().unwrap_or(0));
    }

    /// The names, inode numbers and types come from the directory itself. A
    /// stat per entry would read thousands of inodes on the thread that also
    /// admits callers, and hold it for as long as a slow file system needs:
    /// calls of a process that ends meanwhile stay unattributed. Only where
    /// the directory can name another inode than the one that runs is the
    /// file itself asked too: under a mount, and on overlayfs with layers on
    /// different file systems, where a copied-up file is listed with its
    /// upper inode. Kernels disagree there on which of the two a mapping
    /// shows, so both are indexed; every hit is confirmed by mapping.
    fn index_dir(&mut self, dir: &Path, depth: usize) {
        self.walked.push((dir.to_path_buf(), change_time(dir)));
        let mut entries: Vec<std::fs::DirEntry> = match std::fs::read_dir(dir) {
            Ok(read) => read.filter_map(Result::ok).collect(),
            Err(_) => return,
        };
        entries.sort_by_key(std::fs::DirEntry::file_name);
        let real_dir = dir.canonicalize().ok().filter(|dir| !is_overlay(dir));
        let listed_inode_runs = |entry: &std::fs::DirEntry| match (&real_dir, &self.mounts) {
            (Some(dir), Some(mounts)) => {
                let path = dir.join(entry.file_name());
                !mounts.iter().any(|(_, point)| *point == path)
            }
            _ => false,
        };
        for entry in &entries {
            // Symlinks are never indexed: the confirmation probe opens
            // with O_NOFOLLOW and would refuse them, so indexing them only
            // spends cap and probes on dead candidates.
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            if self.paths >= self.cap {
                self.shed = self.shed.saturating_add(1);
                continue;
            }
            self.paths += 1;
            let listed = entry.ino();
            let own = (!listed_inode_runs(entry))
                .then(|| entry.metadata().ok().map(|meta| meta.ino()))
                .flatten()
                .filter(|own| *own != listed);
            let path = entry.path().to_string_lossy().into_owned();
            for ino in own.into_iter().chain([listed]) {
                self.entries.entry(ino).or_default().push(path.clone());
            }
        }
        if depth == 0 && dir == Path::new(LIBEXEC_SUBDIR_ROOT) {
            for entry in &entries {
                if self.paths >= self.cap {
                    break;
                }
                let is_dir = entry.file_type().is_ok_and(|kind| {
                    kind.is_dir() || (kind.is_symlink() && entry.path().is_dir())
                });
                if is_dir {
                    self.index_dir(&entry.path(), 1);
                }
            }
        }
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
        self.paths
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
