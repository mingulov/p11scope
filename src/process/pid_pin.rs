//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;
use scopekit_procfs::stat::{read_stat_bytes, start_time_from_stat};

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
    pub(super) pid: u32,
    pub(super) pidfd: Option<OwnedFd>,
    pub(super) start_time: Option<u64>,
    pub(super) shared_charge: Option<Arc<CustodyCharge>>,
}

/// Accounting only. The same peer follows all strong process custody and every
/// paired weak view; it cannot establish process or semantic authority.
pub(crate) struct CustodyCharge {
    pub(super) _storage: ResourceLease,
}

impl CustodyCharge {
    pub(super) fn arc_bytes<T>() -> Option<usize> {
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
    pub(super) original: Weak<PidPin>,
    pub(super) _charge: Arc<CustodyCharge>,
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
pub(super) fn acquire_proc_dir_with<T>(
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
    pub(super) pin: &'a PidPin,
    pub(super) directory: OwnedFd,
}

pub(super) fn relative_proc_open(
    directory: BorrowedFd<'_>,
    path: &std::ffi::CStr,
) -> Result<OwnedFd, String> {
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
    pub(super) fn before_io(&self, deadline: std::time::Instant) -> Result<(), String> {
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

    pub(super) fn read_maps_with(
        &self,
        deadline: std::time::Instant,
        max_bytes: usize,
        after_read: impl FnMut(),
    ) -> Result<Vec<u8>, String> {
        self.read_retained(c"maps", deadline, max_bytes, after_read)
    }

    pub(super) fn read_retained(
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
pub(super) fn max_pid() -> Option<u32> {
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
pub(super) fn pin_failure(pid: u32) -> String {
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
pub(super) fn pidfd_generation_with(ready: impl FnOnce() -> io::Result<bool>) -> GenerationProof {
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
pub(super) fn proc_generation_with(
    retained: Option<u64>,
    current: io::Result<u64>,
) -> GenerationProof {
    match (retained, current) {
        (Some(kept), Ok(now)) if now == kept => GenerationProof::Current,
        (Some(_), Ok(_)) => GenerationProof::Changed,
        // No retained baseline (or an unreadable current value) proves
        // nothing: a readable start time alone cannot prove reuse.
        _ => GenerationProof::Unknown,
    }
}

pub(super) fn pidfd_exited_with(ready: impl FnOnce() -> io::Result<bool>) -> io::Result<bool> {
    ready()
}

pub(super) fn proc_generation_exited(retained: u64, current: io::Result<u64>) -> io::Result<bool> {
    match current {
        Ok(current) => Ok(current != retained),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

pub(super) fn original_generation_state_with(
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
