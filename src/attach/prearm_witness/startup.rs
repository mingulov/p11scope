//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/prearm_witness.rs

use super::*;

/// Startup gates: file count, PID namespace, ftrace, LTO (addendum §8.1).
pub(crate) fn gate_startup(
    paths_len: usize,
    pidns_initial: bool,
    ftrace_enabled: Option<String>,
    lto_refusal: Option<String>,
) -> Result<(), Unavailable> {
    if !(1..=64).contains(&paths_len) {
        return Err(Unavailable::TooManyFiles);
    }
    if !pidns_initial {
        return Err(Unavailable::Pidns(
            "witness needs the initial PID namespace".into(),
        ));
    }
    match ftrace_enabled.as_deref().map(str::trim) {
        Some("1") => {}
        _ => {
            return Err(Unavailable::Ftrace(
                "witness needs /proc/sys/kernel/ftrace_enabled = 1".into(),
            ));
        }
    }
    if let Some(reason) = lto_refusal {
        return Err(Unavailable::Lto(reason));
    }
    Ok(())
}

// P2-4 startup driver seam (RED stubs).

/// Scriptable kernel backend for `start_with`: map writes/reads, attach.
/// Production uses live aya maps; tests script every return.
pub(crate) trait WitnessBackend {
    type Error: std::fmt::Debug;
    fn write_cfg(&mut self, cfg: &PwCfg) -> Result<(), Self::Error>;
    fn attach(&mut self, family: DepartFamily, need_migrate: bool) -> Result<(), Self::Error>;
    fn read_calib(&mut self, index: u32) -> Result<PwCalibSlot, Self::Error>;
    fn read_self_departs(&mut self) -> Result<u64, Self::Error>;
    fn insert_watched(&mut self, key: &PwWatchedKey, slot: u32) -> Result<(), Self::Error>;
}

/// One calibrated pre-arm file: held fd, fstat identity, kernel key.
pub(crate) struct WitnessFile {
    #[allow(dead_code)]
    pub fd: std::os::fd::OwnedFd,
    /// fstat identity for the P2-6 pin comparison (kernel key above is for BPF).
    #[allow(dead_code)]
    pub dev: u64,
    #[allow(dead_code)]
    pub ino: u64,
    /// The witness fd's open-time `(ino, size, ctime)`: condition 4
    /// requires it to equal the pre-arm pin's held baseline (a copy-up
    /// between the witness start and the pin rewrites ctime — size is
    /// preserved — while the overlay `(dev, ino)` stays stable, so the
    /// proof relies on ctime), and finalize re-checks it.
    pub pin: scopekit_identity::file::change::Pin,
    pub key: PwWatchedKey,
}

/// Started witness awaiting finalize (P2-5 owns the walk/close).
pub(crate) struct StartupWitness<B> {
    #[allow(dead_code)]
    pub backend: B,
    pub files: Vec<WitnessFile>,
    pub active_ns: u64,
    /// The scope-start stamp the witness precedes, recorded by the engine
    /// right after `set_scope_start_ns` (§6.2). `None` until recorded.
    pub scope_start_ns: Option<u64>,
}

impl<B: FinalizeBackend> StartupWitness<B> {
    /// Driver finalize (§6.1): `owned` drops the witness and yields no
    /// verdict; otherwise stamp the walk start, run the walk and close,
    /// and assemble per-slot verdicts with their fd identities.
    pub(crate) fn finalize(mut self, owned: bool) -> Option<WitnessVerdict> {
        if owned {
            return None;
        }
        let walk_started_ns = crate::attach::monotonic_ns().unwrap_or(0);
        let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled").ok();
        let verdicts = finalize_with(&mut self.backend, self.files.len(), ftrace);
        let slots = verdicts
            .into_iter()
            .zip(self.files.iter())
            .map(|(verdict, file)| {
                // The witness fd's own pin re-check: a change between
                // startup and finalize (a copy-up rewrites ctime; size is
                // preserved) voids the calibration-time key, so the slot
                // keeps its window even when the walk was clean.
                use std::os::unix::io::AsFd as _;
                let unchanged = scopekit_identity::file::change::pin_of_fd(file.fd.as_fd())
                    .is_ok_and(|current| current == file.pin);
                WitnessSlot {
                    verdict: if unchanged {
                        verdict
                    } else {
                        FileVerdict::Keep(KeepReason::Calibration)
                    },
                    fd_dev: file.dev,
                    fd_ino: file.ino,
                    pin: file.pin,
                }
            })
            .collect();
        let verdict = WitnessVerdict {
            active_ns: self.active_ns,
            scope_start_ns: self.scope_start_ns,
            walk_started_ns,
            slots,
        };
        // Diagnostics twin of the start-time "witness unavailable" line:
        // names each watched file's finalize verdict (by fd identity, as
        // the evidence JSON renders it), so an operator can tell a voided
        // witness (Keep) from a later proof-condition failure (Clear with
        // a window still emitted). Diagnostics-gated; tests stay silent.
        if crate::run::capture_diagnostics_on() {
            for slot in &verdict.slots {
                eprintln!(
                    "p11scope: pre-arm witness: watched file (dev {} ino {}): {:?}",
                    slot.fd_dev, slot.fd_ino, slot.verdict
                );
            }
        }
        Some(verdict)
    }
}

/// `stat()` of one `map_files` entry while the range is still mapped.
pub(super) fn map_file_identity(start: u64, end: u64) -> std::result::Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt as _;
    let link = std::path::PathBuf::from(format!("/proc/self/map_files/{start:x}-{end:x}"));
    let metadata = std::fs::metadata(&link)
        .map_err(|error| format!("identity of mapped range {start:x}-{end:x}: {error}"))?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Whether the upper layer file is a metadata-only copy-up: the kernel
/// marks those with the `trusted.overlay.metacopy` xattr. Presence is
/// the marker — the value is empty on current kernels (measured
/// 7.0.0-38: the xattr lists, reads 0 bytes, and the file serves the
/// lower data), or 4 bytes plus the digest with verity; the probe reads
/// presence only, so both forms report true. Any probe failure
/// (unprivileged `trusted.*` reads, no xattr) reports false — the
/// fallback then refuses a lower match, fail closed.
pub(crate) fn upper_is_metacopy(upper: &std::path::Path) -> bool {
    upper_is_metacopy_with(upper, |path, name| {
        // SAFETY: path and name are NUL-terminated; a NULL value with
        // size 0 probes presence (returns the value size, 0 for the
        // empty marker). lgetxattr never follows a trailing symlink.
        unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) }
    })
}

/// [`upper_is_metacopy`] with an injectable presence probe (unprivileged
/// unit tests cannot fabricate a `trusted.*` xattr).
pub(super) fn upper_is_metacopy_with(
    upper: &std::path::Path,
    probe: impl Fn(&std::ffi::CStr, &std::ffi::CStr) -> libc::ssize_t,
) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = match std::ffi::CString::new(upper.as_os_str().as_bytes()) {
        Ok(path) => path,
        Err(_) => return false,
    };
    let name = c"trusted.overlay.metacopy";
    probe(path.as_c_str(), name) >= 0
}

/// Backing-vs-backing acceptance for an overlay split: the BPF slot
/// carries the backing inode while the mapped-range identity carries
/// the overlay (xino) inode, so direct equality can never hold there.
/// Only the topmost existing layer entry selects the backing file —
/// the upper when it exists, else the first lower that has the path —
/// so a stale lower inode under a live upper copy refuses. A lower
/// match under an existing upper is allowed only for a metacopy
/// upper, which still backs reads from the lower file. Layer files
/// are read with `symlink_metadata` and must be regular files.
/// `table` is the observer mount table, read once per start through
/// the capture budget by the caller. Fail closed: unreadable tables,
/// unstatable candidates, escapes and non-overlay paths all refuse.
pub(super) fn calibration_backing_accepted(
    merged: &std::path::Path,
    slot_ino: u64,
    table: &str,
) -> bool {
    calibration_backing_accepted_with(merged, slot_ino, table, upper_is_metacopy)
}

/// [`calibration_backing_accepted`] with an injectable metacopy probe
/// (the live `trusted.overlay.metacopy` read needs a real metacopy
/// upper, which unprivileged unit tests cannot fabricate).
pub(super) fn calibration_backing_accepted_with(
    merged: &std::path::Path,
    slot_ino: u64,
    table: &str,
    is_metacopy: impl Fn(&std::path::Path) -> bool,
) -> bool {
    let merged = std::fs::canonicalize(merged).unwrap_or_else(|_| merged.to_path_buf());
    // One layer entry's backing inode: `Ok(None)` when the layer holds
    // no entry at all, `Ok(Some)` for a regular file, `Err` for a
    // non-regular entry (whiteout, symlink, directory) — the topmost
    // existing entry selects the backing file, so a non-regular topmost
    // entry refuses instead of falling through. Only `NotFound` reads
    // as "no entry", and only after the layer root stats as a
    // directory: any other stat failure (an unreadable or missing
    // layer, a looping or blocked entry path) refuses instead of
    // falling through to a lower layer. Read with
    // `symlink_metadata`, which only skips the last path component;
    // intermediate symlinks are still followed.
    fn layer_entry(root: &std::path::Path, path: &std::path::Path) -> Result<Option<u64>, ()> {
        use std::os::unix::fs::MetadataExt as _;
        if !std::fs::metadata(root).is_ok_and(|meta| meta.is_dir()) {
            return Err(());
        }
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(()),
        };
        if meta.file_type().is_file() {
            Ok(Some(meta.ino()))
        } else {
            Err(())
        }
    }
    let upper = scopekit_procfs::mountinfo::upper_rooted_candidate_from_mountinfo(table, &merged);
    let upper_ino = match upper
        .as_ref()
        .map(|(root, candidate)| layer_entry(root, candidate))
    {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(ino))) => Some(ino),
        Some(Err(())) => return false,
    };
    let mut lower_ino = None;
    for (root, candidate) in
        scopekit_procfs::mountinfo::lower_rooted_candidates_from_mountinfo(table, &merged)
    {
        match layer_entry(&root, &candidate) {
            Ok(None) => continue,
            Ok(Some(ino)) => {
                lower_ino = Some(ino);
                break;
            }
            Err(()) => return false,
        }
    }
    match (upper_ino, lower_ino) {
        // The topmost existing entry selects the backing file.
        (Some(upper), _) if slot_ino == upper => true,
        (None, Some(lower)) if slot_ino == lower => true,
        // A metadata-only upper still backs reads from the lower file.
        (Some(_), Some(lower))
            if upper
                .as_ref()
                .is_some_and(|(_, candidate)| is_metacopy(candidate))
                && slot_ino == lower =>
        {
            true
        }
        _ => false,
    }
}

/// Start the witness: open + calibrate each file, departure calibration,
/// insert keys, activate. Pure over the backend seam; file syscalls are
/// real (temp files in tests, provider paths in production).
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_with<B: WitnessBackend>(
    paths: &[std::path::PathBuf],
    scope_kind: u32,
    target_tgid: u32,
    cgroup_id: u64,
    need_migrate: bool,
    family: DepartFamily,
    mut backend: B,
    clock: impl Fn() -> u64,
    budget: &mut crate::discovery::scan::CaptureWorkBudget,
) -> Result<StartupWitness<B>, Unavailable> {
    if paths.is_empty() || paths.len() > 64 {
        return Err(Unavailable::TooManyFiles);
    }
    // Open each path, require a regular file, keep fd + fstat.
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut opened: Vec<(
        std::path::PathBuf,
        std::os::fd::OwnedFd,
        u64,
        u64,
        scopekit_identity::file::change::Pin,
    )> = Vec::new();
    for path in paths {
        // The pre-open pin: a copy-up landing between open() and the
        // open-time pin below would leave the calibration mmap on the
        // lower file while the recorded pin reads post-copy-up state.
        // Copy-up is one-way and sets ctime to the copy-up time, so
        // equal pins across the stat→fstat span mean the held fd has
        // the recorded state — unless the lower's ctime falls in the
        // same timestamp tick (the granularity limit the known
        // limitations name).
        let pre =
            scopekit_identity::file::change::pin_from_metadata(&std::fs::metadata(path).map_err(
                |_| Unavailable::Calibration(format!("witness cannot stat {}", path.display())),
            )?);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| {
                Unavailable::Calibration(format!("witness cannot open {}", path.display()))
            })?;
        #[cfg(test)]
        open_race_test::fired(path);
        let meta = file
            .metadata()
            .map_err(|_| Unavailable::Calibration("witness fstat failed".into()))?;
        if !meta.file_type().is_file() {
            return Err(Unavailable::Btf(format!(
                "witness needs regular files: {}",
                path.display()
            )));
        }
        // The open-time pin condition 4 joins against the pre-arm pin's
        // held baseline: recorded here, and required to equal the
        // pre-open pin, so a copy-up inside the open window refuses.
        let open_pin = scopekit_identity::file::change::pin_of(&file)
            .map_err(|_| Unavailable::Calibration("witness fstat failed".into()))?;
        if open_pin != pre {
            return Err(Unavailable::Calibration(
                "witness file changed while opening".into(),
            ));
        }
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::io::{FromRawFd as _, IntoRawFd as _};
        let (dev, ino) = (meta.dev(), meta.ino());
        let raw = file.into_raw_fd();
        // SAFETY: owned fd from an open File.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        opened.push((path.clone(), fd, dev, ino, open_pin));
    }
    // Inactive cfg, then attach.
    let mut cfg = PwCfg {
        active: 0,
        scope_kind,
        target_tgid,
        calib_tid: 0,
        cgroup_id,
        calib_index: 0,
        pad: 0,
    };
    backend
        .write_cfg(&cfg)
        .map_err(|error| Unavailable::Btf(format!("witness cfg write: {error:?}")))?;
    backend
        .attach(family, need_migrate)
        .map_err(|error| Unavailable::Btf(format!("witness attach: {error:?}")))?;
    // Per-file unmap calibration.
    // SAFETY: gettid has no preconditions.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    // The observer mount table, read once and lazily through the bounded
    // reader: only a direct calibration mismatch needs it, and one read
    // serves every file of this start. A failed read refuses (fail
    // closed) without retrying per file.
    let mut mountinfo_cache: Option<Option<String>> = None;
    let mut files: Vec<WitnessFile> = Vec::new();
    for (index, (path, fd, dev, ino, open_pin)) in opened.into_iter().enumerate() {
        cfg.calib_tid = tid;
        cfg.calib_index = index as u32;
        backend
            .write_cfg(&cfg)
            .map_err(|error| Unavailable::Calibration(format!("witness calib cfg: {error:?}")))?;
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: fresh private read-only mapping of an open regular file.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd.as_raw_fd(),
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(Unavailable::Calibration(
                "witness calibration mmap failed".into(),
            ));
        }
        let start = addr as u64;
        // Prefer the mapped-range identity (as instance calibrate does);
        // fall back to the held fd's fstat when map_files is unreadable
        // (unprivileged unit tests; same file either way).
        let identity = map_file_identity(start, start + 4096).unwrap_or((dev, ino));
        // SAFETY: exactly the mapping created above.
        unsafe { libc::munmap(addr, 4096) };
        let slot = backend
            .read_calib(index as u32)
            .map_err(|error| Unavailable::Calibration(format!("witness calib read: {error:?}")))?;
        if slot.hits != 1 || slot.i_ino == 0 {
            return Err(Unavailable::Calibration(
                "witness calibration mismatch".into(),
            ));
        }
        // Note: s_dev is not compared (Btrfs st_dev differs from the
        // mapped s_dev); the inode plus the held fd identify the file,
        // and the kernel key below carries the true s_dev for BPF.
        // On xino overlay files the slot carries the backing inode
        // while the mapped-range identity carries the overlay inode,
        // so a direct mismatch falls back to backing-vs-backing
        // through the layer candidates — never fstat against maps.
        if slot.i_ino != identity.1 {
            let cached = mountinfo_cache.get_or_insert_with(|| {
                std::fs::File::open("/proc/self/mountinfo")
                    .ok()
                    .and_then(|table| {
                        scopekit_procfs::mountinfo::read_mountinfo(table, budget).ok()
                    })
            });
            let accepted = cached
                .as_deref()
                .is_some_and(|table| calibration_backing_accepted(&path, slot.i_ino, table));
            if !accepted {
                return Err(Unavailable::Calibration(
                    "witness calibration mismatch".into(),
                ));
            }
        }
        files.push(WitnessFile {
            fd,
            dev,
            ino,
            pin: open_pin,
            key: PwWatchedKey {
                s_dev: slot.s_dev,
                i_ino: slot.i_ino,
            },
        });
    }
    // Departure calibration: one thread exit must self-depart.
    start_departing_thread(crate::threads::builder())?;
    let self_departs = backend
        .read_self_departs()
        .map_err(|error| Unavailable::Calibration(format!("witness departs read: {error:?}")))?;
    if self_departs < 1 {
        return Err(Unavailable::Calibration(
            "witness departure calibration missed".into(),
        ));
    }
    // Insert keys, then activate; stamp after the write.
    for (slot, file) in files.iter().enumerate() {
        backend
            .insert_watched(&file.key, slot as u32)
            .map_err(|error| Unavailable::Btf(format!("witness key insert: {error:?}")))?;
    }
    cfg.active = 1;
    cfg.calib_tid = 0;
    backend
        .write_cfg(&cfg)
        .map_err(|error| Unavailable::Btf(format!("witness activate: {error:?}")))?;
    let active_ns = clock();
    Ok(StartupWitness {
        backend,
        files,
        active_ns,
        scope_start_ns: None,
    })
}

/// The witness load's BTF from the process-wide share: prototype
/// checks run over the shared parse's own raw bytes, then the shared
/// parse loads the programs. One read and one parse serve the witness
/// and the attach path together.
pub(super) fn btf_for_start(
    host: &super::super::host_btf::HostBtf,
    need_migrate: bool,
) -> Result<(DepartFamily, &aya::Btf), Unavailable> {
    let raw_btf = host
        .original_bytes_for(host.btf())
        .expect("the shared parse binds its own raw bytes");
    check_target_protos(raw_btf, need_migrate)?;
    let family = resolve_depart_family(raw_btf)?;
    Ok((family, host.btf()))
}

/// Classify a shared-cache load failure exactly as the pre-share
/// raw-first order did: unreadable, then prototype, then the preserved
/// parse text. The re-read runs only on this already-failed path.
pub(super) fn unavailable_for_shared_failure(
    error: &super::super::host_btf::CachedError,
    need_migrate: bool,
    read_raw: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> Unavailable {
    let raw_btf = match read_raw() {
        Ok(raw_btf) => raw_btf,
        Err(io) => return Unavailable::Btf(format!("host BTF unreadable: {io}")),
    };
    if let Err(unavailable) = check_target_protos(&raw_btf, need_migrate) {
        return unavailable;
    }
    // The re-read passes every prototype check (which subsumes family
    // resolution), so the shared failure is the parse itself.
    Unavailable::Btf(format!("{error:?}"))
}

/// Top-level start (engine entry): gates, BTF resolve, load, calibrate,
/// activate. Returns Unavailable (never fatal) when the witness cannot
/// run on this kernel/scope; the capture proceeds with today's windows.
pub(crate) fn start(
    paths: &[std::path::PathBuf],
    scope: &crate::attach::Scope,
    pidns_initial: bool,
    budget: &mut crate::discovery::scan::CaptureWorkBudget,
) -> Result<StartupWitness<LiveBackend>, Unavailable> {
    let ftrace = std::fs::read_to_string("/proc/sys/kernel/ftrace_enabled").ok();
    let lto = super::super::instance::lto_refusal();
    gate_startup(paths.len(), pidns_initial, ftrace, lto)?;
    let (scope_kind, target_tgid, cgroup_id, need_migrate) = match scope {
        crate::attach::Scope::Pid(pid) => (1u32, *pid, 0u64, false),
        crate::attach::Scope::Cgroup { id, .. } => (2u32, 0, *id, true),
        crate::attach::Scope::System => (3u32, 0, 0, false),
    };
    // Fill parses before the prototype checks: one parse on deny kernels, reused by attach.
    let host = match super::super::host_btf::shared() {
        Ok(host) => host,
        Err(error) => {
            return Err(unavailable_for_shared_failure(&error, need_migrate, || {
                std::fs::read(crate::attach::identity_iter::VMLINUX_BTF_PATH)
            }));
        }
    };
    let (family, btf) = btf_for_start(host, need_migrate)?;
    let depart: &[&'static str] = match family {
        DepartFamily::Pair => &[PROGRAM_DEPART_EXIT, PROGRAM_DEPART_EXEC],
        DepartFamily::Single => &[PROGRAM_DEPART],
    };
    let loaded = load_witness_programs(btf, depart, need_migrate)
        .map_err(|error| Unavailable::Btf(format!("{error}")))?;
    let mut backend = LiveBackend::from_loaded(loaded.ebpf);
    // --pid walks use a pidfd link; cgroup/system walk whole-system.
    if let crate::attach::Scope::Pid(pid) = scope {
        // SAFETY: pidfd_open on a live pid; closed with the backend.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, *pid, 0) };
        if raw < 0 {
            return Err(Unavailable::Btf("witness pidfd_open failed".into()));
        }
        use std::os::unix::io::FromRawFd as _;
        // SAFETY: owned fd from a successful pidfd_open.
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };
        backend.set_pidfd(Some(pidfd));
    }
    start_with(
        paths,
        scope_kind,
        target_tgid,
        cgroup_id,
        need_migrate,
        family,
        backend,
        || crate::attach::monotonic_ns().unwrap_or(0),
        budget,
    )
}

/// Starts one thread and joins it, so that its exit is there to be seen. A
/// thread that cannot be created (a `pids.max` limit) makes the witness
/// unavailable instead of ending the run.
fn start_departing_thread(builder: std::thread::Builder) -> Result<(), Unavailable> {
    let departed = builder
        .spawn(|| {})
        .map_err(|error| {
            Unavailable::Calibration(format!(
                "witness departure thread could not be created: {error}"
            ))
        })?
        .join();
    departed.map_err(|_| Unavailable::Calibration("witness departure thread failed".into()))
}

#[cfg(test)]
mod departing_thread_tests {
    use super::*;

    /// A thread the host refuses to create is a refusal, not a panic.
    #[test]
    fn a_departure_thread_that_cannot_be_created_is_unavailable() {
        assert!(start_departing_thread(crate::threads::builder()).is_ok());
        let refused = start_departing_thread(crate::threads::builder().stack_size(1 << 60));
        assert!(
            matches!(
                &refused,
                Err(Unavailable::Calibration(reason)) if reason.contains("could not be created")
            ),
            "{refused:?}"
        );
    }
}
