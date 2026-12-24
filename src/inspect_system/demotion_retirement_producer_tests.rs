//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::*;
use std::os::unix::ffi::OsStringExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub(crate) struct OwnedStoppedChild(Option<Child>);

impl OwnedStoppedChild {
    pub(crate) fn new() -> Self {
        Self::with_command("kill -STOP $$; exit 99")
    }

    pub(crate) fn with_command(command: &str) -> Self {
        Self::spawn_stopped(Command::new("/bin/sh").args(["-c", command]), |_| {})
    }

    /// Abort-proof an explicitly-owned fixture spawn: the child dies
    /// with its observer even while SIGSTOPped, and keeps no
    /// inherited fd past stdio.
    ///
    /// Drop reaps on every unwind path, but an aborted observer
    /// (SIGABRT/SIGKILL) runs no teardown, orphaning its stopped
    /// child with every inherited fd — including the cargo-lane
    /// lock, which flock(1) holds without CLOEXEC by design and
    /// which the orphan then wedges via the shared open file
    /// description. The hook therefore arms a parent-death SIGKILL
    /// (a parent already gone exits before exec) and scrubs every
    /// fd past stdio that would survive the exec. Async-signal-safe
    /// syscalls only; the bounded loop costs milliseconds.
    pub(crate) fn harden_spawn(command: &mut Command) {
        use std::os::unix::process::CommandExt;
        // The orphan check compares against the owner at fork: a
        // live subreaper may adopt the child before the hook runs,
        // so testing for init alone misses live adoption, and the
        // death signal never fires for a death that predates it.
        let owner = std::process::id();
        // SAFETY: the hook runs after fork before exec; its body
        // uses async-signal-safe syscalls only (prctl, getppid,
        // close_range, fcntl, close, _exit), closes child fds only,
        // allocates nothing and touches no parent memory. stdio is
        // already dup2ed onto 0..3 before hooks run, so the sweep
        // cannot break redirection; CLOEXEC-marked fds stay open
        // because that set carries Rust's spawn-error channel, whose
        // EOF the parent reads as exec success — closing it would
        // turn an exec failure into a bogus Ok child. CLOEXEC fds
        // vanish at exec anyway, so keeping them leaks nothing.
        unsafe {
            command.pre_exec(move || {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
                if libc::getppid() != owner as libc::pid_t {
                    libc::_exit(127);
                }
                // Existing fds survive RLIMIT_NOFILE lowering,
                // so an rlimit-bounded sweep misses descriptors
                // above a lowered soft limit. close_range covers
                // the whole table; CLOEXEC (not close) keeps
                // Rust's already-CLOEXEC spawn-error channel
                // intact, and every marked fd vanishes at exec.
                // The raw syscall keeps the static musl build,
                // whose libc has no close_range wrapper.
                if libc::syscall(
                    libc::SYS_close_range,
                    3,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                {
                    // Pre-5.9 kernels: sweep a fixed cap
                    // regardless of the limit, still preserving
                    // CLOEXEC fds (test fixtures never approach
                    // a million fds).
                    for fd in 3..(1 << 20) {
                        let flags = libc::fcntl(fd, libc::F_GETFD);
                        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
                            libc::close(fd);
                        }
                    }
                }
                Ok(())
            });
        }
    }

    pub(crate) fn spawn_stopped(command: &mut Command, after_spawn: impl FnOnce(u32)) -> Self {
        // The child reaches its readiness handshake after dynamic startup.
        // A confirmed SIGSTOP then holds its maps stable during the scan.
        Self::harden_spawn(command);
        let mut owned = Self(Some(command.spawn().unwrap()));
        after_spawn(owned.id());
        let pid = owned.id() as libc::pid_t;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                Instant::now() < deadline,
                "owned positive-control child did not stop after startup"
            );
            let mut status = 0;
            // SAFETY: pid names only this retained owned child; WNOHANG
            // prevents a blocking wait and WUNTRACED reports its stop.
            let waited =
                unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED | libc::WNOHANG) };
            if waited == pid {
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    // waitpid already reaped it: never kill that pid again.
                    owned.0 = None;
                }
                assert!(
                    libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGSTOP,
                    "owned positive-control child ended before readiness: {status}"
                );
                return owned;
            }
            if waited < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ECHILD) {
                    // Another wait has already consumed this child.
                    owned.0 = None;
                }
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted,
                    "cannot observe owned positive-control child readiness: {error}"
                );
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub(crate) fn id(&self) -> u32 {
        self.0.as_ref().expect("retained owned child").id()
    }

    /// Stop a resumed owned child (SIGSTOP + confirmed stop), like
    /// the tail of [`spawn_stopped`](Self::spawn_stopped): for
    /// fixtures the test resumes (SIGCONT), drives through a
    /// handshake, then freezes again before scanning.
    pub(crate) fn stop(&mut self) {
        let pid = self.id() as libc::pid_t;
        // SAFETY: pid names only this retained owned child.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                Instant::now() < deadline,
                "owned positive-control child did not stop on request"
            );
            let mut status = 0;
            // SAFETY: pid names only this retained owned child; WNOHANG
            // prevents a blocking wait and WUNTRACED reports its stop.
            let waited =
                unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED | libc::WNOHANG) };
            if waited == pid {
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    // waitpid already reaped it: never kill that pid again.
                    self.0 = None;
                }
                assert!(
                    libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGSTOP,
                    "owned positive-control child ended before the requested stop: {status}"
                );
                return;
            }
            if waited < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ECHILD) {
                    // Another wait has already consumed this child.
                    self.0 = None;
                }
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted,
                    "cannot observe owned positive-control child stop: {error}"
                );
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for OwnedStoppedChild {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// The scanner must expose each real unusable mapping before pinning.
#[test]
fn demotion_retirement_mapped_unlinked_or_unusable_owner_never_retires() {
    for name in [
        std::ffi::OsString::from("deleted.so"),
        std::ffi::OsString::from("ambiguous\n.so"),
        std::ffi::OsString::from_vec(vec![b'b', 0xff, b'.', b's', b'o']),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(&name);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len(4096).unwrap();
        use std::os::fd::AsRawFd;
        // SAFETY: a retained 4096-byte file is mapped read/execute, never called, and released below.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        // Owner rule 2026-11-09 (data-always): the unlinked
        // executable mapping is replaced-file loss (it may still
        // execute provider calls); the other two unusable spellings
        // stay benign.
        let (expected, truncates) = if name == std::ffi::OsStr::new("deleted.so") {
            std::fs::remove_file(&path).unwrap();
            (crate::discovery::scan::REPLACED_PROVIDER_REASON, true)
        } else if name.as_encoded_bytes().contains(&b'\n') {
            ("ambiguous \\012 pathname", false)
        } else {
            ("non-UTF-8 pathname", false)
        };
        let mut budget = CaptureWorkBudget::default();
        let baseline = budget.consumption_snapshot();
        let mut noise = DiscoveryNoiseAggregator::default();
        let mut table = crate::discovery::handle_table::HandleTable::new(1000);
        let member = scan_member(
            std::process::id(),
            ProcessViewId::for_test(0),
            &[],
            &HookRegistry::builtin(),
            &mut budget,
            &mut noise,
            &mut table,
            false,
            baseline,
        );
        // SAFETY: the exact owned mapping is no longer used by the scanner.
        assert_eq!(unsafe { libc::munmap(mapping, 4096) }, 0);
        assert!(
            member.gaps.iter().any(|gap| gap.reason == expected),
            "actual omission must be observed: {expected}"
        );
        assert_eq!(
            crate::discovery::scan::scan_skip_truncates(expected),
            truncates,
            "only the replaced-file loss truncates: {expected}"
        );
        assert!(
            member.complete_scan.is_none(),
            "omitted file may still contain a current owner"
        );
    }
}

#[test]
fn demotion_retirement_hint_selection_never_proves_physical_absence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replaced.so");
    let original = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    original.set_len(4096).unwrap();
    use std::os::fd::AsRawFd;
    // SAFETY: the owned executable mapping remains retained but is never invoked.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            original.as_raw_fd(),
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    std::fs::rename(&path, dir.path().join("still-mapped.so")).unwrap();
    std::fs::write(&path, b"replacement physical file").unwrap();
    let mut budget = CaptureWorkBudget::default();
    let baseline = budget.consumption_snapshot();
    let mut noise = DiscoveryNoiseAggregator::default();
    let mut table = crate::discovery::handle_table::HandleTable::new(1000);
    let member = scan_member(
        std::process::id(),
        ProcessViewId::for_test(0),
        &[path],
        &HookRegistry::builtin(),
        &mut budget,
        &mut noise,
        &mut table,
        false,
        baseline,
    );
    // SAFETY: scanning completed; this is the exact owned 4096-byte mapping.
    assert_eq!(unsafe { libc::munmap(mapping, 4096) }, 0);
    assert!(
        member
            .gaps
            .iter()
            .any(|gap| gap.reason == crate::discovery::scan::HINT_NOT_MAPPED_REASON)
    );
    assert!(
        member.complete_scan.is_none(),
        "hint absence supplies no physical absence authority"
    );
    let child = OwnedStoppedChild::new();
    let mut positive_budget = CaptureWorkBudget::default();
    let baseline = positive_budget.consumption_snapshot();
    let mut table = crate::discovery::handle_table::HandleTable::new(1000);
    let member = scan_member(
        child.id(),
        ProcessViewId::for_test(0),
        &[],
        &HookRegistry::builtin(),
        &mut positive_budget,
        &mut noise,
        &mut table,
        false,
        baseline,
    );
    drop(child);
    assert!(
        member.complete_scan.is_some(),
        "unrestricted complete scan is the positive control: status={:?}, \
         generation={:?}, mapping_scan_completed={}, gaps={:?}, \
         budget_stop={:?}, refusals={:?}",
        member.status,
        member.generation,
        member.mapping_scan_completed,
        member.gaps,
        positive_budget.stopped_reason(),
        positive_budget.refusal_counts(),
    );
}
