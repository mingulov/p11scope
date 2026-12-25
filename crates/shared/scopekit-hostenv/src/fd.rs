//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Capture-process file-descriptor budget: raise the `RLIMIT_NOFILE`
//! soft limit toward the hard limit at startup, count open descriptors,
//! and judge reserve headroom per tick.
//!
//! Ported from `src/fd_budget.rs` (whole-file mechanism) and
//! `process::raise_nofile` (`src/process.rs:2219`) at base `85a4fb307`.
//! Two deliberate shape changes against the in-tree code, both marked
//! in `CALLERS.md`: injected failures and the outcome's `error` are
//! `std::io::Error` instead of `String` (typed errors only), and the
//! reserve judgments take the reserve as a parameter (reserves stay
//! named constants in the application).

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// True when `held` distinct library handles reach the concurrent `cap`:
/// the next admissions must wait for the next tick. Production passes
/// the application's concurrent-handle cap; tests script small caps.
pub fn library_handle_budget_exhausted(held: usize, cap: usize) -> bool {
    held >= cap
}

/// True when one more genuinely-new library handle would breach the
/// concurrent `cap`: `held` handles retained at the tick plus `scan_new`
/// new handles this scan already holds, so the handle about to be taken
/// is the one that would exceed. Saturating: absurd counts defer, never
/// wrap into admission.
pub fn library_handle_budget_defers_next_new(held: usize, scan_new: usize, cap: usize) -> bool {
    held.saturating_add(scan_new) >= cap
}

/// True for the open(2)-family errnos that mean "out of handles, wait":
/// `EMFILE` (this process's fd table is full) and `ENFILE` (the
/// system-wide file table is full).
pub fn is_handle_exhaustion_errno(errno: i32) -> bool {
    errno == libc::EMFILE || errno == libc::ENFILE
}

/// True when an I/O error's own raw errno is handle exhaustion: the
/// same judgment as [`is_handle_exhaustion_errno`]. Only the outer
/// error is read (no source-chain walk; the chain-walking
/// `attach::is_fd_exhaustion` stays app-side). Serves
/// `sink::is_fd_exhaustion`, which holds an `io::Error` rather than a
/// bare errno. The uprobe-multi private classifier stays a separate
/// duplicate under its sync comment.
pub fn is_handle_exhaustion_error(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(is_handle_exhaustion_errno)
}

/// The soft-limit target for the startup raise: the hard limit, literally
/// (standard practice). The `max` only guards an insane `getrlimit` result
/// (`soft > hard` never happens); it never lowers.
pub fn nofile_soft_target(soft: u64, hard: u64) -> u64 {
    hard.max(soft)
}

/// What the startup raise did. Never fatal: a refused raise keeps the old
/// soft limit and carries the reason.
#[derive(Debug)]
pub struct RaiseNofileOutcome {
    pub raised: bool,
    pub previous_soft: u64,
    pub effective_soft: u64,
    pub hard: u64,
    pub error: Option<io::Error>,
}

/// [`raise_nofile_soft_to_hard`] with its two syscalls injected (tests).
/// The closures report `io::Error`, the typed form of the in-tree
/// `String` errors; the outcome fields and the raise/refuse/skip rules
/// are unchanged.
pub fn raise_nofile_soft_with(
    get: impl FnOnce() -> io::Result<(u64, u64)>,
    set_soft: impl FnOnce(u64) -> io::Result<()>,
) -> RaiseNofileOutcome {
    let (soft, hard) = match get() {
        Ok(limits) => limits,
        Err(error) => {
            return RaiseNofileOutcome {
                raised: false,
                previous_soft: 0,
                effective_soft: 0,
                hard: 0,
                error: Some(error),
            };
        }
    };
    let target = nofile_soft_target(soft, hard);
    if target == soft {
        return RaiseNofileOutcome {
            raised: false,
            previous_soft: soft,
            effective_soft: soft,
            hard,
            error: None,
        };
    }
    match set_soft(target) {
        Ok(()) => RaiseNofileOutcome {
            raised: true,
            previous_soft: soft,
            effective_soft: target,
            hard,
            error: None,
        },
        Err(error) => RaiseNofileOutcome {
            raised: false,
            previous_soft: soft,
            effective_soft: soft,
            hard,
            error: Some(error),
        },
    }
}

/// This process's `RLIMIT_NOFILE` `(soft, hard)` limits: the one `getrlimit`
/// owner behind the raise and the census readers.
pub fn read_nofile_limits() -> io::Result<(u64, u64)> {
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one initialized writable rlimit; no limit changes.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((current.rlim_cur, current.rlim_max))
}

/// Raise the `RLIMIT_NOFILE` soft limit to the hard limit once, at startup,
/// before the scan opens anything. A refused raise keeps the old soft
/// limit and carries the reason; only an unreadable limit table zeroes
/// the outcome.
pub fn raise_nofile_soft_to_hard() -> RaiseNofileOutcome {
    let (soft, hard) = match read_nofile_limits() {
        Ok(limits) => limits,
        Err(error) => return raise_nofile_soft_with(|| Err(error), |_| Ok(())),
    };
    raise_nofile_soft_with(
        || Ok((soft, hard)),
        |target| {
            let next = libc::rlimit {
                rlim_cur: target,
                rlim_max: hard,
            };
            // SAFETY: setrlimit with a valid rlimit; soft <= hard by
            // construction (the target is the hard limit), so raising the
            // soft limit is always permitted.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        },
    )
}

/// Raise the `RLIMIT_NOFILE` soft limit to the hard limit, best effort,
/// and report the usable budget: the form `process::raise_nofile` owns.
/// A constrained runtime may reject the raise; the current soft limit is
/// retained and reported instead. Fails only when the limits cannot be
/// read at all.
pub fn raise_nofile() -> io::Result<usize> {
    let (soft, hard) = read_nofile_limits()?;
    let raised = libc::rlimit {
        rlim_cur: hard,
        rlim_max: hard,
    };
    // Best effort: a constrained runtime may reject the raise; retain the
    // current soft limit and continue with a smaller pidfd budget.
    // rlim_t is 32-bit on ia32, so the u64 cast is needed off LP64.
    #[allow(clippy::unnecessary_cast)]
    // SAFETY: setrlimit with a valid rlimit; soft == hard is always permitted.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
        Ok(hard.min(usize::MAX as libc::rlim_t) as usize)
    } else {
        Ok(soft.min(usize::MAX as libc::rlim_t) as usize)
    }
}

/// True when fewer than `reserve` fds remain under `soft_limit`: the next
/// views must wait for the next tick instead of opening. An unlimited soft
/// limit never breaches (the subtraction saturates far above any reserve).
pub fn fd_reserve_breached(open_fds: u64, soft_limit: u64, reserve: u64) -> bool {
    soft_limit.saturating_sub(open_fds) < reserve
}

/// Count the entries of an fd directory (the `/proc/self/fd` reader seam:
/// production passes `/proc/self/fd`, tests a fixture dir). `None` when the
/// directory cannot be listed. The count is conservative: the enumeration
/// fd itself is listed.
pub fn open_fd_count_in(dir: &Path) -> Option<usize> {
    let mut count = 0usize;
    for entry in std::fs::read_dir(dir).ok()? {
        entry.ok()?;
        count = count.checked_add(1)?;
    }
    Some(count)
}

/// One tick's (or one discovery pass's) file-descriptor reserve reading:
/// the open count and soft limit sampled once before the loop, plus the
/// views opened and scan pins retained since. Call sites sample once per
/// tick and count their own opens instead of re-reading `/proc` per pid.
///
/// The reserve is not stored: it stays a named constant in the
/// application, and the judgments ([`FdReserveTick::breached`],
/// [`reserve_defers`], [`reserve_defers_next_open`]) take it as a
/// parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdReserveTick {
    open: u64,
    soft: u64,
    opened: u64,
}

impl FdReserveTick {
    /// A reading over injected counts (tests).
    pub fn from_counts(open: u64, soft: u64) -> Self {
        Self {
            open,
            soft,
            opened: 0,
        }
    }

    /// Sample the live reading: the soft limit plus this process's open
    /// count via `/proc/self/fd`, counted conservatively (the enumeration
    /// fd itself is listed). `None` when either cannot be read (fail
    /// open at the call site: proceed, report once, never defer).
    pub fn sample() -> Option<Self> {
        Self::sample_in(Path::new("/proc/self/fd"))
    }

    /// [`sample`] with the fd directory injected (tests).
    pub fn sample_in(fd_dir: &Path) -> Option<Self> {
        let (soft, _hard) = read_nofile_limits().ok()?;
        let open = u64::try_from(open_fd_count_in(fd_dir)?).ok()?;
        Some(Self::from_counts(open, soft))
    }

    /// True when fewer than `reserve` remains under the soft limit after
    /// this tick's own opens: the next views must wait for the next tick.
    /// Saturating: absurd counts breach, never wrap into admission.
    pub fn breached(&self, reserve: u64) -> bool {
        fd_reserve_breached(self.open.saturating_add(self.opened), self.soft, reserve)
    }

    /// Count one view opened since the snapshot (conservative within the
    /// tick: drops are not subtracted; the fresh snapshot bounds the drift
    /// every tick). The scan pins the admission retains are debited
    /// separately through [`note_opened_n`](Self::note_opened_n).
    pub fn note_opened(&mut self) {
        self.opened = self.opened.saturating_add(1);
    }

    /// Count `count` further persistent fds opened since the snapshot:
    /// the scan pins an admission retains beside its view's pidfd.
    /// Saturating, like [`note_opened`](Self::note_opened): absurd counts
    /// breach, never wrap into admission.
    pub fn note_opened_n(&mut self, count: u64) {
        self.opened = self.opened.saturating_add(count);
    }

    /// Debit one newly parked mount-table fd: the view held no park
    /// before its scan and holds one after. A resumed re-park nets zero
    /// (the same fd stays held all along); a park that discarded or
    /// completed holds nothing. Drops are never subtracted, like every
    /// same-tick debit — the fresh snapshot bounds the drift every tick.
    pub fn note_mount_table_park(&mut self, parked_before: bool, parked_after: bool) {
        if !parked_before && parked_after {
            self.note_opened();
        }
    }

    /// Same-tick debits so far (the park-debit drive tests observe the
    /// exact debit through this, not through a judgment boundary).
    pub fn opened(&self) -> u64 {
        self.opened
    }

    /// The sampled open count (tests observe the sampled reading
    /// through this, not through a judgment boundary).
    pub fn open(&self) -> u64 {
        self.open
    }

    /// The sampled soft limit (tests observe the sampled reading
    /// through this, not through a judgment boundary).
    pub fn soft(&self) -> u64 {
        self.soft
    }
}

/// True when the next views must wait for the next tick. Fail open: an
/// unreadable snapshot never defers (the caller proceeds and reports once).
pub fn reserve_defers(sample: Option<&FdReserveTick>, reserve: u64) -> bool {
    sample.is_some_and(|tick| tick.breached(reserve))
}

/// True when one more persistent open would breach the reserve: the tick
/// snapshot plus the tick's debited opens plus `scan_opens` already
/// opened by this scan, plus the open about to happen. Saturating like
/// [`FdReserveTick::breached`]: absurd counts defer, never wrap into
/// admission. Fail open like [`reserve_defers`]: no snapshot, no stop.
pub fn reserve_defers_next_open(
    sample: Option<&FdReserveTick>,
    scan_opens: u64,
    reserve: u64,
) -> bool {
    sample.is_some_and(|tick| {
        fd_reserve_breached(
            tick.open
                .saturating_add(tick.opened)
                .saturating_add(scan_opens)
                .saturating_add(1),
            tick.soft,
            reserve,
        )
    })
}

/// Claim the one unreadable-snapshot report: true on the first unreadable
/// snapshot, false after. Pure over the caller's slot, so tests pin the
/// once-only shape without touching any process flag. The process-wide
/// slot stays in the application beside its report text.
pub fn claim_unreadable_report(slot: &AtomicBool) -> bool {
    !slot.swap(true, Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// The application's fd reserve (stays an app constant; repeated here
    /// only so the judgment tests read at the production value).
    const RESERVE: u64 = 128;

    #[test]
    fn handle_budget_defers_at_the_cap() {
        assert!(!library_handle_budget_exhausted(999, 1000));
        assert!(library_handle_budget_exhausted(1000, 1000));
        assert!(library_handle_budget_exhausted(1001, 1000));
        assert!(!library_handle_budget_exhausted(0, 2));
        assert!(!library_handle_budget_exhausted(1, 2));
        assert!(library_handle_budget_exhausted(2, 2));
    }

    #[test]
    fn handle_budget_next_new_counts_tick_plus_scan() {
        assert!(!library_handle_budget_defers_next_new(999, 0, 1000));
        assert!(library_handle_budget_defers_next_new(999, 1, 1000));
        assert!(library_handle_budget_defers_next_new(1000, 0, 1000));
        assert!(library_handle_budget_defers_next_new(0, 0, 0));
        assert!(library_handle_budget_defers_next_new(usize::MAX, 0, 1000));
        assert!(library_handle_budget_defers_next_new(0, usize::MAX, 1000));
        assert!(library_handle_budget_defers_next_new(
            usize::MAX,
            usize::MAX,
            usize::MAX
        ));
    }

    #[test]
    fn exhaustion_errno_matches_only_emfile_and_enfile() {
        assert!(is_handle_exhaustion_errno(libc::EMFILE));
        assert!(is_handle_exhaustion_errno(libc::ENFILE));
        for errno in [
            0,
            libc::EACCES,
            libc::EPERM,
            libc::ENOENT,
            libc::EBADF,
            libc::EINTR,
            libc::EMFILE + libc::ENFILE,
            -1,
            i32::MAX,
            i32::MIN,
        ] {
            assert!(!is_handle_exhaustion_errno(errno), "errno {errno}");
        }
    }

    #[test]
    fn exhaustion_error_matches_only_exhaustion_errnos() {
        for errno in [libc::EMFILE, libc::ENFILE] {
            let error = io::Error::from_raw_os_error(errno);
            assert!(is_handle_exhaustion_error(&error), "errno {errno}");
        }
        for errno in [libc::EACCES, libc::EPERM, libc::ENOENT, 0] {
            let error = io::Error::from_raw_os_error(errno);
            assert!(!is_handle_exhaustion_error(&error), "errno {errno}");
        }
        assert!(!is_handle_exhaustion_error(&io::Error::other("no errno")));
    }

    #[test]
    fn soft_target_is_the_hard_limit() {
        assert_eq!(nofile_soft_target(1024, 524288), 524288);
        assert_eq!(nofile_soft_target(524288, 524288), 524288);
        assert_eq!(
            nofile_soft_target(1024, libc::RLIM_INFINITY),
            libc::RLIM_INFINITY
        );
        // The insane guard never lowers.
        assert_eq!(nofile_soft_target(524288, 1024), 524288);
    }

    #[test]
    fn injected_raise_reports_the_effective_limit() {
        let outcome = raise_nofile_soft_with(
            || Ok((1024, 524288)),
            |target| {
                assert_eq!(target, 524288);
                Ok(())
            },
        );
        assert!(outcome.raised);
        assert_eq!(outcome.previous_soft, 1024);
        assert_eq!(outcome.effective_soft, 524288);
        assert_eq!(outcome.hard, 524288);
        assert!(outcome.error.is_none());
    }

    #[test]
    fn injected_raise_skips_the_set_when_already_at_hard() {
        let outcome = raise_nofile_soft_with(
            || Ok((524288, 524288)),
            |_| panic!("no setrlimit when soft already equals the target"),
        );
        assert!(!outcome.raised);
        assert_eq!(outcome.effective_soft, 524288);
        assert!(outcome.error.is_none());
    }

    #[test]
    fn injected_raise_refusal_keeps_the_old_soft_limit() {
        let outcome = raise_nofile_soft_with(
            || Ok((1024, 524288)),
            |_| Err(io::Error::from_raw_os_error(libc::EPERM)),
        );
        assert!(!outcome.raised);
        assert_eq!(outcome.previous_soft, 1024);
        assert_eq!(outcome.effective_soft, 1024);
        assert_eq!(outcome.hard, 524288);
        assert_eq!(
            outcome.error.map(|error| error.raw_os_error()),
            Some(Some(libc::EPERM))
        );
    }

    #[test]
    fn injected_raise_get_failure_zeroes_the_outcome() {
        let outcome = raise_nofile_soft_with(
            || Err(io::Error::from_raw_os_error(libc::EBADF)),
            |_| panic!("no set without limits"),
        );
        assert!(!outcome.raised);
        assert_eq!(outcome.previous_soft, 0);
        assert_eq!(outcome.effective_soft, 0);
        assert_eq!(outcome.hard, 0);
        assert!(outcome.error.is_some());
    }

    #[test]
    fn live_limits_read_soft_and_hard() {
        let (soft, hard) = read_nofile_limits().expect("getrlimit succeeds");
        assert!(soft > 0, "soft {soft}");
        assert!(hard >= soft || hard == libc::RLIM_INFINITY);
    }

    #[test]
    fn live_raise_never_shrinks_soft() {
        let (before, _) = read_nofile_limits().expect("limits read");
        let outcome = raise_nofile_soft_to_hard();
        let (after, _) = read_nofile_limits().expect("limits re-read");
        assert!(after >= before, "soft {before} -> {after}");
        // A get failure zeroes the outcome instead of reporting limits.
        if outcome.hard != 0 || outcome.previous_soft != 0 {
            assert!(outcome.effective_soft >= before);
        }
        if outcome.error.is_none() {
            assert_eq!(
                outcome.effective_soft,
                outcome.hard.max(outcome.previous_soft)
            );
        }
    }

    #[test]
    fn live_raise_nofile_reports_a_usable_budget() {
        let (before, _) = read_nofile_limits().expect("limits read");
        let budget = raise_nofile().expect("raise reports a budget");
        let (after, _) = read_nofile_limits().expect("limits re-read");
        assert!(after >= before, "raise must never shrink the soft limit");
        assert!(budget as u64 >= before.min(u64::from(u32::MAX)));
    }

    /// Child side of the lowered-soft raise case: syscalls plus integer
    /// math only, no allocation, no panic. Returns the process exit
    /// code: 0 the wrappers report the hard limit exactly, 2 the
    /// environment cannot lower/raise (skip), 11+ the failing check.
    fn child_raise_case() -> i32 {
        let (_soft_before, hard) = match read_nofile_limits() {
            Ok(limits) => limits,
            Err(_) => return 11,
        };
        if hard < 16 {
            return 2;
        }
        let lowered = if hard <= 1024 { hard - 1 } else { 1024 };
        let set_soft = |target: u64| {
            let next = libc::rlimit {
                rlim_cur: target,
                rlim_max: hard,
            };
            // SAFETY: setrlimit with a valid rlimit; target <= hard.
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) == 0 }
        };
        if !set_soft(lowered) {
            return 2;
        }
        // Probe that raising back works here; a refused raise means a
        // constrained host (fail-open by design), not a bug.
        if !set_soft(hard) {
            return 2;
        }
        if !set_soft(lowered) {
            return 2;
        }
        #[allow(clippy::unnecessary_cast)]
        let want = hard.min(usize::MAX as libc::rlim_t) as usize;
        let budget = match raise_nofile() {
            Ok(budget) => budget,
            Err(_) => return 12,
        };
        if budget != want {
            return 13;
        }
        // Re-lower: the previous raise left soft at hard, and each
        // wrapper must observe the lowered state deterministically.
        if !set_soft(lowered) {
            return 2;
        }
        let outcome = raise_nofile_soft_to_hard();
        if outcome.error.is_some()
            || !outcome.raised
            || outcome.effective_soft != want as u64
            || outcome.previous_soft != lowered
            || outcome.hard != hard
        {
            return 14;
        }
        0
    }

    /// The live wrappers report the hard limit when the soft limit
    /// starts lowered: fork-isolated (the parent's limits never move),
    /// so the success branches that coincide with the fail-open
    /// branches at soft == hard are pinned exactly. Kills the
    /// setrlimit-condition mutants in `raise_nofile` and
    /// `raise_nofile_soft_to_hard`.
    #[test]
    fn live_raise_reports_hard_from_lowered_soft_in_child() {
        // SAFETY: the child only calls getrlimit/setrlimit and `_exit`;
        // the parent only reaps. No allocation, locks, or destructors
        // run post-fork on the child side.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe { libc::_exit(child_raise_case()) };
        }
        let mut status = 0;
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(
            libc::WIFEXITED(status),
            "child must exit, not crash: status {status:#x}"
        );
        match libc::WEXITSTATUS(status) {
            0 => {}
            2 => eprintln!("SKIP: environment refuses setrlimit raise"),
            other => panic!("lowered-soft raise case failed, exit {other}"),
        }
    }

    /// The live census tick reads on any sane host: `None` means an
    /// unreadable limit table or fd directory (fail-open at the call
    /// site). Only presence is asserted: counts move under parallel
    /// tests, so any cross-call equality here would race.
    #[test]
    fn live_sample_reads_soft_and_count() {
        assert!(FdReserveTick::sample().is_some());
    }

    #[test]
    fn reserve_breaches_only_below_the_reserve() {
        assert!(!fd_reserve_breached(500, 524288, RESERVE));
        assert!(!fd_reserve_breached(0, 1024, RESERVE));
        assert!(!fd_reserve_breached(1024 - RESERVE, 1024, RESERVE));
        assert!(fd_reserve_breached(1024 - RESERVE + 1, 1024, RESERVE));
        assert!(fd_reserve_breached(1024, 1024, RESERVE));
        assert!(fd_reserve_breached(u64::MAX, u64::MAX, RESERVE));
        assert!(!fd_reserve_breached(0, u64::MAX, RESERVE));
        assert!(!fd_reserve_breached(0, 1024, 0));
    }

    /// A scratch directory with `files` entries, removed on drop.
    struct ScratchDir {
        path: std::path::PathBuf,
    }

    impl ScratchDir {
        fn with_files(prefix: &str, files: &[&str]) -> Self {
            let path = std::env::temp_dir().join(format!(
                "scopekit-hostenv-{prefix}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock runs forward")
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("scratch dir creates");
            for name in files {
                std::fs::write(path.join(name), []).expect("scratch entry writes");
            }
            Self { path }
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn count_lists_directory_entries() {
        let dir = ScratchDir::with_files("count", &["0", "1", "2"]);
        assert_eq!(open_fd_count_in(&dir.path), Some(3));
        let empty = ScratchDir::with_files("empty", &[]);
        assert_eq!(open_fd_count_in(&empty.path), Some(0));
    }

    #[test]
    fn count_missing_directory_yields_none() {
        let missing = std::env::temp_dir().join(format!(
            "scopekit-hostenv-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock runs forward")
                .as_nanos()
        ));
        assert_eq!(open_fd_count_in(&missing), None);
        // A file is not a directory either.
        let dir = ScratchDir::with_files("notdir", &["0"]);
        assert_eq!(open_fd_count_in(&dir.path.join("0")), None);
    }

    /// The limits come from the kernel, soft and hard in that order, and a
    /// sample judges against that soft limit. `/proc/self/limits` is the
    /// kernel's own rendering. The raise first makes the values stable:
    /// other tests of this process only ever raise soft to hard.
    #[test]
    fn limits_and_sample_match_proc_self_limits() {
        raise_nofile().expect("limits readable");
        let text = std::fs::read_to_string("/proc/self/limits").expect("limits file reads");
        let row = text
            .lines()
            .find_map(|line| line.strip_prefix("Max open files"))
            .expect("open files row");
        let mut values = row
            .split_whitespace()
            .map(|value| value.parse::<u64>().expect("finite descriptor limit"));
        let (soft, hard) = (values.next().unwrap(), values.next().unwrap());
        assert_eq!(read_nofile_limits().expect("getrlimit"), (soft, hard));
        let sample = FdReserveTick::sample().expect("sample reads");
        assert_eq!(sample.soft(), soft);
    }

    #[test]
    fn tick_judges_by_the_passed_reserve() {
        let soft = 1024u64;
        let breached = FdReserveTick::from_counts(soft - RESERVE + 1, soft);
        assert!(breached.breached(RESERVE));
        assert!(!breached.breached(RESERVE - 1));
        let admitted = FdReserveTick::from_counts(soft - RESERVE, soft);
        assert!(!admitted.breached(RESERVE));
        assert!(reserve_defers(Some(&breached), RESERVE));
        assert!(!reserve_defers(Some(&admitted), RESERVE));
        assert!(!reserve_defers(None, RESERVE));
        assert!(!reserve_defers(None, 0));
    }

    #[test]
    fn tick_snapshot_counts_directory_entries() {
        let dir = ScratchDir::with_files("tick", &["0", "1", "2"]);
        let tick = FdReserveTick::sample_in(&dir.path).expect("a readable dir snapshots");
        assert_eq!(tick.open, 3);
        assert_eq!(
            tick.breached(RESERVE),
            fd_reserve_breached(3, tick.soft, RESERVE)
        );
    }

    #[test]
    fn tick_snapshot_unreadable_yields_none() {
        let missing = std::env::temp_dir().join(format!(
            "scopekit-hostenv-tick-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock runs forward")
                .as_nanos()
        ));
        assert!(FdReserveTick::sample_in(&missing).is_none());
    }

    #[test]
    fn tick_counter_trips_reserve_as_views_open() {
        let soft = 1024u64;
        let mut tick = FdReserveTick::from_counts(soft - RESERVE, soft);
        assert!(!tick.breached(RESERVE));
        tick.note_opened();
        assert_eq!(tick.opened(), 1);
        assert!(tick.breached(RESERVE));
        tick.note_opened_n(2);
        assert_eq!(tick.opened(), 3);
    }

    #[test]
    fn tick_counter_saturates_on_absurd_counts() {
        let mut tick = FdReserveTick::from_counts(u64::MAX, u64::MAX);
        assert!(tick.breached(RESERVE));
        tick.note_opened();
        assert!(tick.breached(RESERVE));
        let mut tick = FdReserveTick::from_counts(0, 1000);
        tick.note_opened_n(u64::MAX);
        assert_eq!(tick.opened(), u64::MAX);
        assert!(tick.breached(RESERVE));
    }

    #[test]
    fn mount_table_park_debits_only_a_newly_parked_fd() {
        for (before, after, debit) in [
            (false, true, 1),
            (false, false, 0),
            (true, true, 0),
            (true, false, 0),
        ] {
            let mut tick = FdReserveTick::from_counts(100, 1024);
            tick.note_mount_table_park(before, after);
            assert_eq!(tick.opened(), debit, "parked {before} -> {after}");
        }
    }

    #[test]
    fn next_open_projects_tick_plus_scan_plus_one() {
        let soft = 512u64;
        let tick = FdReserveTick::from_counts(350, soft);
        assert!(!reserve_defers(Some(&tick), RESERVE));
        // 350 + 0 + 0 + 1 = 351: 161 free, over the 128 reserve.
        assert!(!reserve_defers_next_open(Some(&tick), 0, RESERVE));
        // 350 + 0 + 33 + 1 = 384: exactly the reserve remains.
        assert!(!reserve_defers_next_open(Some(&tick), 33, RESERVE));
        // 350 + 0 + 34 + 1 = 385: 127 free, below the reserve.
        assert!(reserve_defers_next_open(Some(&tick), 34, RESERVE));
        let mut tick = tick;
        tick.note_opened();
        assert!(reserve_defers_next_open(Some(&tick), 33, RESERVE));
        assert!(!reserve_defers_next_open(Some(&tick), 32, RESERVE));
    }

    #[test]
    fn next_open_saturates_and_fails_open() {
        let absurd = FdReserveTick::from_counts(u64::MAX, u64::MAX);
        assert!(reserve_defers_next_open(Some(&absurd), 0, RESERVE));
        let mut tick = FdReserveTick::from_counts(0, 1000);
        tick.note_opened_n(u64::MAX);
        assert!(reserve_defers_next_open(Some(&tick), 0, RESERVE));
        assert!(!reserve_defers_next_open(None, 0, RESERVE));
        assert!(!reserve_defers_next_open(None, u64::MAX, RESERVE));
    }

    #[test]
    fn unreadable_report_claims_once() {
        let slot = AtomicBool::new(false);
        assert!(claim_unreadable_report(&slot));
        assert!(!claim_unreadable_report(&slot));
        assert!(!claim_unreadable_report(&slot));
        let taken = AtomicBool::new(true);
        assert!(!claim_unreadable_report(&taken));
    }
}
