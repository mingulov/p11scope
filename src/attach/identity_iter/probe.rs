//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/identity_iter.rs

use super::*;

/// §6.5 probe files: two distinct files, a hard link to the first, and a
/// byte-identical copy of the first. All paths are canonicalized (the
/// child's maps text is matched against them verbatim).
pub struct ProbeFixture {
    /// First anchored file (slot 0).
    pub a: PathBuf,
    /// Second anchored file (slot 1).
    pub b: PathBuf,
    /// Hard link to `a`: must read back slot 0.
    pub hardlink: PathBuf,
    /// Byte-identical copy of `a` (distinct inode): must read NONE.
    pub copy: PathBuf,
}

/// Write the §6.5 fixture into `dir` (one page per file, deterministic
/// contents) and self-validate the discrimination the probe asserts:
/// the link shares `a`'s inode, the copy shares its bytes but not its
/// inode, and `b` differs in both.
///
/// Exclusive by construction: `dir` must be a directory we own (a final
/// symlink is refused, never followed), every fixture file is created
/// `O_CREAT|O_EXCL|O_NOFOLLOW` under the open directory fd, and any
/// pre-existing name fails instead of truncating or following. There is
/// no rerun-over-a-surviving-dir path: each probe owns a fresh dir.
pub fn write_probe_fixture(dir: &Path) -> io::Result<ProbeFixture> {
    use std::os::unix::ffi::OsStrExt as _;
    let owned = |what: &str| io::Error::new(io::ErrorKind::PermissionDenied, what);
    let cdir = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `open` of a NUL-terminated path; `O_NOFOLLOW` refuses a
    // final symlink while resolving intermediate components as usual.
    let raw = unsafe {
        libc::open(
            cdir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful `open` returned a new owned fd.
    let dirfd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fstat` on a live fd with a writable out-param.
    if unsafe { libc::fstat(dirfd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful `fstat` initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "probe fixture dir is not a directory",
        ));
    }
    // SAFETY: `geteuid` takes no arguments and always succeeds.
    if stat.st_uid != unsafe { libc::geteuid() } {
        return Err(owned("probe fixture dir is not owned by us"));
    }
    // The canonical path is pinned to the open fd, so the child's maps
    // text (matched verbatim) cannot race a path swap.
    let dir = std::fs::read_link(format!("/proc/self/fd/{}", dirfd.as_raw_fd()))?;
    let write_new = |name: &str, bytes: &[u8]| -> io::Result<()> {
        let cname =
            std::ffi::CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `openat` under the verified directory fd; `O_EXCL`
        // fails on any pre-existing name (file or symlink) instead of
        // truncating or following it.
        let raw = unsafe {
            libc::openat(
                dirfd.as_raw_fd(),
                cname.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful `openat` returned a new owned fd.
        let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
        use io::Write as _;
        file.write_all(bytes)?;
        // The fd closes here; nothing else in the probe holds the fixture
        // open past its write.
        drop(file);
        Ok(())
    };
    let a_bytes: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let b_bytes: Vec<u8> = (0..4096u32).map(|i| ((i % 241) as u8) ^ 0x5A).collect();
    let a = dir.join("probe-a");
    let b = dir.join("probe-b");
    let hardlink = dir.join("probe-a-link");
    let copy = dir.join("probe-a-copy");
    write_new("probe-a", &a_bytes)?;
    write_new("probe-b", &b_bytes)?;
    let link_old = std::ffi::CString::new("probe-a").expect("static name has no NUL");
    let link_new = std::ffi::CString::new("probe-a-link").expect("static name has no NUL");
    // SAFETY: `linkat` under the verified directory fd; flags 0 never
    // follows a symlink, and `probe-a` above is the regular file this
    // call just created exclusively.
    if unsafe {
        libc::linkat(
            dirfd.as_raw_fd(),
            link_old.as_ptr(),
            dirfd.as_raw_fd(),
            link_new.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    write_new("probe-a-copy", &a_bytes)?;
    // The verified 0700 owned dir admits no other writer, so the
    // path reads below are exact. The directory fd stays open through
    // them and closes with this scope.
    let _dir_guard = dirfd;
    use std::os::unix::fs::MetadataExt as _;
    let ino = |path: &Path| std::fs::metadata(path).map(|meta| meta.ino());
    let (ino_a, ino_b, ino_link, ino_copy) = (ino(&a)?, ino(&b)?, ino(&hardlink)?, ino(&copy)?);
    let mismatch = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what);
    if ino_a != ino_link {
        return Err(mismatch("probe fixture: hard link left a's inode"));
    }
    if ino_a == ino_b || ino_a == ino_copy {
        return Err(mismatch("probe fixture: distinct files share an inode"));
    }
    if std::fs::read(&copy)? != a_bytes {
        return Err(mismatch("probe fixture: copy diverged from a"));
    }
    if a_bytes == b_bytes {
        return Err(mismatch("probe fixture: a and b are byte-identical"));
    }
    Ok(ProbeFixture {
        a,
        b,
        hardlink,
        copy,
    })
}

/// A forked child that maps each of its paths `PROT_READ|PROT_EXEC`
/// `MAP_PRIVATE`, reports the mapping addresses over a pipe, then pauses
/// until reaped. `Drop` kills (`SIGKILL`) and reaps, so a probe that
/// bails early never leaks a child or a zombie.
pub struct MappedChild {
    pub(super) pid: u32,
    pub(super) addrs: Vec<u64>,
    pub(super) reaped: bool,
}

impl MappedChild {
    /// The child's pid (a group leader in the observer's namespace).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The reported mapping addresses, in path order.
    pub fn addrs(&self) -> &[u64] {
        &self.addrs
    }

    /// Kill (`SIGKILL`) and reap the child. Idempotent; `Drop` calls this
    /// when a probe bails early.
    pub fn reap(&mut self) {
        if self.reaped {
            return;
        }
        self.reaped = true;
        // SAFETY: signal + `waitpid` on our own forked child; `waitpid`
        // retries `EINTR`, and every outcome (including `ECHILD`) ends here.
        unsafe {
            crate::process::child::kill(self.pid as libc::pid_t, libc::SIGKILL);
            let mut status = 0;
            loop {
                if crate::process::child::waitpid(self.pid as libc::pid_t, &mut status, 0) >= 0 {
                    break;
                }
                if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break;
                }
            }
        }
    }
}

impl Drop for MappedChild {
    fn drop(&mut self) {
        self.reap();
    }
}

/// Fork a child that maps `paths` executable and reports the addresses.
///
/// Fork-safety: the child touches only async-signal-safe calls (`open`,
/// `mmap`, `close`, `write`, `pause`, `_exit`, plus a test-only
/// parent-death arm: `prctl`, `getppid`) and read-only inherited
/// memory (the pre-fork `CString`s); it never allocates, never touches a
/// Rust lock, and never returns into the test harness. The arm is
/// `#[cfg(test)]` (every current caller is a test cell), so release
/// builds keep the exact old child. Failure modes exit
/// 11 (`open`), 12 (`mmap`), or 13 (report), which the parent reads back
/// from the exit status on EOF. The parent reads exactly one address per
/// path: the child either reports all of them or dies first, so the read
/// cannot hang.
pub fn spawn_exec_mapping_child(paths: &[PathBuf]) -> io::Result<MappedChild> {
    if paths.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let cpaths: Vec<std::ffi::CString> = paths
        .iter()
        .map(|path| {
            use std::os::unix::ffi::OsStrExt as _;
            std::ffi::CString::new(path.as_os_str().as_bytes())
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
        })
        .collect::<Result<_, _>>()?;
    let mut pipe = [0; 2];
    // SAFETY: `pipe` writes two fresh fds on success.
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fork` in a multithreaded parent is sound when the child
    // issues only async-signal-safe calls and `_exit`s (documented above).
    // Test-only parent-death owner (same body as
    // `crate::fixture_guard::DieWithParent` below): `#[cfg(test)]` keeps
    // release behavior identical.
    #[cfg(test)]
    let owner = std::process::id();
    let pid = unsafe { crate::process::child::fork() };
    if pid < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        return Err(error);
    }
    if pid == 0 {
        #[cfg(test)]
        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                crate::process::child::exit_child(127);
            }
            if libc::getppid() != owner as libc::pid_t {
                crate::process::child::exit_child(127);
            }
        }
        unsafe {
            libc::close(pipe[0]);
            for cpath in &cpaths {
                // SAFETY: child-only, AS-safe (`open`, `mmap`, `close`).
                let fd = libc::open(cpath.as_ptr(), libc::O_RDONLY);
                if fd < 0 {
                    crate::process::child::exit_child(11);
                }
                let at = libc::mmap(
                    std::ptr::null_mut(),
                    PAGE_GRANULE as usize,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE,
                    fd,
                    0,
                );
                libc::close(fd);
                if at == libc::MAP_FAILED {
                    crate::process::child::exit_child(12);
                }
                let bytes = (at.addr() as u64).to_le_bytes();
                let mut wrote = 0;
                while wrote < bytes.len() {
                    // SAFETY: `write` of the live stack bytes.
                    let got =
                        libc::write(pipe[1], bytes[wrote..].as_ptr().cast(), bytes.len() - wrote);
                    if got <= 0 {
                        crate::process::child::exit_child(13);
                    }
                    wrote += got as usize;
                }
            }
            libc::close(pipe[1]);
            loop {
                libc::pause();
            }
        }
    }
    // SAFETY: parent: the write end belongs to the child now.
    unsafe {
        libc::close(pipe[1]);
    }
    let mut addrs = Vec::with_capacity(paths.len());
    for _ in paths {
        let mut word = [0u8; 8];
        let mut have = 0;
        while have < word.len() {
            // SAFETY: `read` into the live stack buffer.
            let got =
                unsafe { libc::read(pipe[0], word[have..].as_mut_ptr().cast(), word.len() - have) };
            if got == 0 {
                // EOF: the child died before reporting; its exit code
                // names the failed step (11/12/13).
                let mut status = 0;
                unsafe {
                    libc::close(pipe[0]);
                    crate::process::child::waitpid(pid, &mut status, 0);
                }
                return Err(io::Error::other(format!(
                    "probe child {pid} died before reporting (status {status})"
                )));
            }
            if got < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                unsafe {
                    libc::close(pipe[0]);
                    crate::process::child::kill(pid, libc::SIGKILL);
                    let mut status = 0;
                    crate::process::child::waitpid(pid, &mut status, 0);
                }
                return Err(error);
            }
            have += got as usize;
        }
        addrs.push(u64::from_le_bytes(word));
    }
    unsafe {
        libc::close(pipe[0]);
    }
    Ok(MappedChild {
        pid: pid as u32,
        addrs,
        reaped: false,
    })
}

/// Fork `count` children that report nothing and pause until reaped: the
/// lightweight whole-system population for cost runs. Each shares the
/// observer's VMAs copy-on-write, so spawn is fast and RSS stays ~flat
/// (every child still emits its inherited exec VMAs, which is exactly
/// what the whole-system run must walk). Returns [`MappedChild`]s with
/// empty [`MappedChild::addrs`] (reap-on-drop; a mid-spawn fork failure
/// reaps the already-spawned prefix via the same path). In test builds
/// each child reports one readiness byte after arming its parent-death
/// signal, and this returns only after reading every byte, so a
/// returned child is always armed (see the body).
pub fn spawn_pause_children(count: u32) -> io::Result<Vec<MappedChild>> {
    if count == 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // Test-only parent-death owner (same body as
    // `crate::fixture_guard::DieWithParent` below): `#[cfg(test)]` keeps
    // release behavior identical.
    #[cfg(test)]
    let owner = std::process::id();
    // Test-only readiness pipe: the parent reads one byte per child
    // before returning, so a returned child has always armed. Without
    // this, the spawner thread can exit before a child arms, and the
    // `getppid` recheck cannot observe thread death, so the child
    // misses its death signal and parks in `pause()` forever.
    #[cfg(test)]
    let mut ready = [0; 2];
    #[cfg(test)]
    if unsafe { libc::pipe(ready.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut children = Vec::with_capacity(count as usize);
    for _ in 0..count {
        // SAFETY: like `spawn_exec_mapping_child`, but the child only
        // arms, reports readiness (test builds), and pauses: no exec
        // report, no return.
        let pid = unsafe { crate::process::child::fork() };
        if pid < 0 {
            #[cfg(test)]
            unsafe {
                libc::close(ready[0]);
                libc::close(ready[1]);
            }
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            #[cfg(test)]
            unsafe {
                libc::close(ready[0]);
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                    crate::process::child::exit_child(127);
                }
                if libc::getppid() != owner as libc::pid_t {
                    crate::process::child::exit_child(127);
                }
                let byte = [1u8; 1];
                if libc::write(ready[1], byte.as_ptr().cast(), byte.len()) != byte.len() as isize {
                    crate::process::child::exit_child(127);
                }
                libc::close(ready[1]);
            }
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        children.push(MappedChild {
            pid: pid as u32,
            addrs: Vec::new(),
            reaped: false,
        });
    }
    #[cfg(test)]
    {
        // SAFETY: parent: the write end belongs to the children now; one
        // byte per child proves every child armed before this returns. A
        // child that dies first closes its ends, so a short read ends as
        // EOF, never a hang. Any error drops the already-spawned prefix
        // through the same reap-on-drop path as a fork failure.
        unsafe {
            libc::close(ready[1]);
        }
        for _ in 0..count {
            let mut byte = [0u8; 1];
            loop {
                let got = unsafe { libc::read(ready[0], byte.as_mut_ptr().cast(), byte.len()) };
                if got == byte.len() as isize {
                    break;
                }
                if got == 0 {
                    unsafe {
                        libc::close(ready[0]);
                    }
                    return Err(io::Error::other("pause child died before arming"));
                }
                if got < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    unsafe {
                        libc::close(ready[0]);
                    }
                    return Err(error);
                }
            }
        }
        unsafe {
            libc::close(ready[0]);
        }
    }
    Ok(children)
}

/// Why the functional probe failed: the stage plus the cause. Every stage
/// fails the probe loudly; there is no fallback inside §6.5 (selection
/// falls back to userspace on `probe_failed`, D3d's job).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeError {
    /// Short stage tag (`fixture`, `child`, `arena-config`, `config-map`,
    /// `scope-map`, `link`, `iter`, `read`, `parse-anchor`, `parse-target`,
    /// `join`, ...).
    pub stage: &'static str,
    /// The underlying cause, rendered.
    pub detail: String,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "functional probe {}: {}",
            self.stage, self.detail
        )
    }
}

impl std::error::Error for ProbeError {}

pub(super) fn probe_io(stage: &'static str, error: io::Error) -> ProbeError {
    ProbeError {
        stage,
        detail: error.to_string(),
    }
}

/// The §6.5 verdicts, as data: callers assert (tests) or print (the
/// `identity_probe` example) — this function never decides pass/fail
/// itself beyond failing loudly on malformed runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionalProbeReport {
    /// The probe child's pid (the only tgid that may emit).
    pub child_pid: u32,
    /// Anchor outcomes by slot, in slot order.
    pub anchor_outcomes: Vec<(u32, AnchorOutcome)>,
    /// Verdict at the hard link's range: `Slot(0)` on success.
    pub hardlink_verdict: TargetVerdict,
    /// Verdict at the second file's range: `Slot(1)` on success.
    pub second_verdict: TargetVerdict,
    /// Verdict at the byte-identical copy's range: `Unmatched` on success.
    pub copy_verdict: TargetVerdict,
    /// Records emitted for the child (3 probe + inherited exec VMAs).
    pub child_record_count: usize,
    /// Of those, the `Unmatched` ones (inherited VMAs + the copy).
    pub child_unmatched_count: usize,
    /// Tgids that emitted, sorted (must be exactly `[child_pid]`).
    pub pids_seen: Vec<u32>,
    /// Pids with conflicting exact-range duplicates (must be empty).
    pub demoted_pids: Vec<u32>,
    /// Whether the stale-generation phase read `Unmatched` at both
    /// anchored ranges (the `gen`-check probe).
    pub stale_unmatched: bool,
}

/// Run the §6.5 functional probe: fixture files, an executable-mapping
/// child, a 2-slot arena (A→0, B→1), a per-pid anchor run on the
/// observer, a whole-system target run over the child, and a
/// stale-generation target phase. `loaded` must be freshly strict-loaded
/// (zeroed maps); `generation` must be in `1..u32::MAX` (the stale phase
/// uses `generation + 1`, and the parser compares low 32 bits). Slots
/// release after the last run is consumed (I1 ordering).
pub fn run_functional_probe(
    dir: &Path,
    loaded: &mut StrictIdentity,
    generation: u64,
) -> Result<FunctionalProbeReport, ProbeError> {
    if generation == 0 || generation >= u64::from(u32::MAX) {
        return Err(ProbeError {
            stage: "generation",
            detail: format!("generation {generation} outside 1..u32::MAX"),
        });
    }
    // Under a nested observer the emitted initial-namespace tgids are
    // unknowable (this /proc numbers only its own namespace), so the
    // target runs bind the child by pidfd instead of the scope bitmap
    // and match the sole emitter instead of a numbered pid.
    let nested = !crate::pidns::numbering().agrees();
    let fixture = write_probe_fixture(dir).map_err(|error| probe_io("fixture", error))?;
    let mut child = spawn_exec_mapping_child(&[
        fixture.hardlink.clone(),
        fixture.b.clone(),
        fixture.copy.clone(),
    ])
    .map_err(|error| probe_io("child", error))?;
    // Ground truth from the child's maps (robust to merge/split): the
    // exact exec ranges the kernel must report for each probe file.
    let maps = scopekit_procfs::maps_read::read_maps_file(format!("/proc/{}/maps", child.pid()))
        .map_err(|error| probe_io("maps", error.into()))?;
    let hardlink_range = find_exec_range(&maps, &fixture.hardlink)?;
    let second_range = find_exec_range(&maps, &fixture.b)?;
    let copy_range = find_exec_range(&maps, &fixture.copy)?;
    // The arena reserves AFTER the fork, so the child never inherits
    // anchor VMAs (they are non-exec and out of scope anyway; this keeps
    // the probe's VMA accounting exact).
    let arena = AnchorArena::reserve(2).map_err(|error| probe_io("arena", error))?;
    let file_a = std::fs::File::open(&fixture.a).map_err(|error| probe_io("anchor-open", error))?;
    let file_b = std::fs::File::open(&fixture.b).map_err(|error| probe_io("anchor-open", error))?;
    arena
        .map_slot(0, file_a.as_fd())
        .map_err(|error| probe_io("anchor-map", error))?;
    arena
        .map_slot(1, file_b.as_fd())
        .map_err(|error| probe_io("anchor-map", error))?;
    let observer = std::process::id();
    let config = arena.config(generation, 2, observer_tgid_for_config());
    validate_arena_config(&config).map_err(|error| ProbeError {
        stage: "arena-config",
        detail: format!("{error:?}"),
    })?;
    write_identity_config(&mut loaded.ebpf, &config)?;
    if nested {
        write_permissive_scope_bitmap(&mut loaded.ebpf)?;
    } else {
        write_scope_bitmap(&mut loaded.ebpf, &[child.pid()])?;
    }
    // Anchor run: ALWAYS per-pid on the observer.
    let pidfd = open_pidfd(observer).map_err(|error| probe_io("pidfd", error))?;
    let anchor_bytes = attach_and_read_run(
        loaded.anchor_fd.as_fd(),
        Some(pidfd.as_fd()),
        crate::clock::now() + Duration::from_secs(5),
        64 * 1024,
    )?;
    let anchor_run = parse(
        &anchor_bytes,
        &Expect {
            generation,
            slots: 2,
            scope: &BTreeSet::from([observer]),
            enforce_scope: true,
            mode: RunMode::PerPid,
            run: RunKind::Anchor,
        },
    )
    .map_err(|error| ProbeError {
        stage: "parse-anchor",
        detail: format!("{error:?}"),
    })?;
    let mut anchor_outcomes: Vec<(u32, AnchorOutcome)> = anchor_run.anchors.into_iter().collect();
    anchor_outcomes.sort_by_key(|(slot, _)| *slot);
    // The observer pidfd served only the anchor run above: close it
    // before the child pidfd opens, so the nested probe holds 5
    // transient fds like the pin counts, never 6.
    drop(pidfd);
    // Target run: whole-system with only the child in scope where
    // numbering agrees, else pidfd-bound on the live child (its
    // initial-namespace tgid is unknowable nested).
    let child_pidfd = if nested {
        Some(open_pidfd(child.pid()).map_err(|error| probe_io("child-pidfd", error))?)
    } else {
        None
    };
    let target_bytes = attach_and_read_run(
        loaded.target_fd.as_fd(),
        child_pidfd.as_ref().map(|fd| fd.as_fd()),
        crate::clock::now() + Duration::from_secs(5),
        64 * 1024,
    )?;
    let target_run = parse(
        &target_bytes,
        &Expect {
            generation,
            slots: 2,
            scope: &BTreeSet::from([child.pid()]),
            enforce_scope: !nested,
            mode: if nested {
                RunMode::PerPid
            } else {
                RunMode::WholeSystem
            },
            run: RunKind::Target,
        },
    )
    .map_err(|error| ProbeError {
        stage: "parse-target",
        detail: format!("{error:?}"),
    })?;
    let child_ranges = if nested {
        sole_target_records(&target_run).ok_or_else(|| ProbeError {
            stage: "join",
            detail: format!("child {} emitted no unique records", child.pid()),
        })?
    } else {
        target_run
            .by_pid
            .get(&child.pid())
            .ok_or_else(|| ProbeError {
                stage: "join",
                detail: format!("child {} emitted no records", child.pid()),
            })?
    };
    let verdict_at = |range: &(u64, u64)| {
        child_ranges.get(range).copied().ok_or_else(|| ProbeError {
            stage: "join",
            detail: format!("no record at {}-{}", range.0, range.1),
        })
    };
    let hardlink_verdict = verdict_at(&hardlink_range)?;
    let second_verdict = verdict_at(&second_range)?;
    let copy_verdict = verdict_at(&copy_range)?;
    let child_record_count = child_ranges.len();
    let child_unmatched_count = child_ranges
        .values()
        .filter(|verdict| **verdict == TargetVerdict::Unmatched)
        .count();
    let mut pids_seen: Vec<u32> = target_run.by_pid.keys().copied().collect();
    pids_seen.sort();
    let mut demoted_pids: Vec<u32> = target_run.demoted_pids.iter().copied().collect();
    demoted_pids.sort();
    // Stale phase: bump the generation without re-anchoring; every
    // verdict must flip to NONE (the `gen`-check probe).
    let stale_generation = generation + 1;
    write_identity_config(
        &mut loaded.ebpf,
        &IdentityConfig {
            generation: stale_generation,
            ..config
        },
    )?;
    let stale_bytes = attach_and_read_run(
        loaded.target_fd.as_fd(),
        child_pidfd.as_ref().map(|fd| fd.as_fd()),
        crate::clock::now() + Duration::from_secs(5),
        64 * 1024,
    )?;
    let stale_run = parse(
        &stale_bytes,
        &Expect {
            generation: stale_generation,
            slots: 2,
            scope: &BTreeSet::from([child.pid()]),
            enforce_scope: !nested,
            mode: if nested {
                RunMode::PerPid
            } else {
                RunMode::WholeSystem
            },
            run: RunKind::Target,
        },
    )
    .map_err(|error| ProbeError {
        stage: "parse-stale",
        detail: format!("{error:?}"),
    })?;
    let stale_ranges = if nested {
        sole_target_records(&stale_run).ok_or_else(|| ProbeError {
            stage: "join",
            detail: format!("child {} emitted no unique stale records", child.pid()),
        })?
    } else {
        stale_run
            .by_pid
            .get(&child.pid())
            .ok_or_else(|| ProbeError {
                stage: "join",
                detail: format!("child {} emitted no stale records", child.pid()),
            })?
    };
    let stale_unmatched = [hardlink_range, second_range]
        .iter()
        .all(|range| stale_ranges.get(range) == Some(&TargetVerdict::Unmatched));
    // Release AFTER the last run is consumed (I1 ordering rule).
    arena
        .release_slot(0)
        .map_err(|error| probe_io("anchor-release", error))?;
    arena
        .release_slot(1)
        .map_err(|error| probe_io("anchor-release", error))?;
    child.reap();
    Ok(FunctionalProbeReport {
        child_pid: child.pid(),
        anchor_outcomes,
        hardlink_verdict,
        second_verdict,
        copy_verdict,
        child_record_count,
        child_unmatched_count,
        pids_seen,
        demoted_pids,
        stale_unmatched,
    })
}
