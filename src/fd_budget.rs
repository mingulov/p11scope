//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Capture-process file-descriptor budget (scan-1k guard round): raise the
//! `RLIMIT_NOFILE` soft limit toward the hard limit at startup, and hold a
//! fixed reserve so fanotify/file learning and later attaches never run the
//! table into `EMFILE`. When the reserve would be breached, views wait for
//! the next tick instead of failing.

use std::sync::atomic::AtomicBool;

/// Fds that must stay free under the soft limit before another process view
/// may open: one fanotify group fd, a late provider attach burst (a full
/// single-module uprobe set is dozens of links; the G0 wall snapshot holds
/// 166 links across every module), and transient opens (the `/proc/self/fd`
/// enumeration itself plus short-lived maps/stat reads). The startup rlimit
/// raise makes this bind only where the hard limit is tiny too.
pub(crate) const VIEW_ADMISSION_FD_RESERVE: u64 = 128;

/// Concurrent library handles a capture may hold at once (view-collapse
/// fix6 A2, owner 20:20): scan pins, manifest pins and pre-arm pins hold
/// one fd per physical file (see the per-lane handle tables), and
/// their distinct held files never exceed this. Past it, admissions wait
/// for the next tick under the counted named gap below, never dropped.
/// The lifetime number of distinct libraries stays unlimited: handles
/// release when their view drops and every pass recounts from the live
/// sets.
pub(crate) const MAX_CONCURRENT_LIBRARY_HANDLES: usize = 1000;

/// True when `held` distinct library handles reach the concurrent `cap`:
/// the next admissions must wait for the next tick. Production passes
/// [`MAX_CONCURRENT_LIBRARY_HANDLES`]; tests script small caps.
pub(crate) use scopekit_hostenv::fd::library_handle_budget_exhausted;

/// True when one more genuinely-new library handle would breach the
/// concurrent `cap` (view-collapse fix8 F2): `held` handles retained
/// at the tick plus `scan_new` new handles this scan already holds, so
/// the handle about to be taken is the one that would exceed. Pinning
/// checks this before each would-be-new open; only pins the post-scan
/// share cannot absorb count (a scan whose files all duplicate
/// retained lenders proceeds even at the cap). Saturating: absurd
/// counts defer, never wrap into admission.
pub(crate) use scopekit_hostenv::fd::library_handle_budget_defers_next_new;

/// The fixed subject of the over-budget deferral gap: admissions held
/// back by the concurrent library-handle cap.
pub(crate) const LIBRARY_HANDLE_BUDGET_SUBJECT: &str = "library handles";

/// The fixed reasons beside it, per admission loop (mirroring the fd
/// reserve's initial/live pair): the cap, the wait, never a drop.
pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_INITIAL: &str = "capture library-handle budget exhausted (1000 concurrent handles); remaining processes deferred to the next tick";
pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_LIVE: &str = "capture library-handle budget exhausted (1000 concurrent handles); remaining new processes deferred to the next tick";
/// Trusted inputs that exceed the cap take this permanent gap: no wait,
/// no retry — the reservation covers the full trusted total up to the
/// cap, so anything past it can never file.
pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_TRUSTED: &str = "capture library-handle budget exhausted (1000 concurrent handles); trusted input object skipped permanently";
/// Learned candidates that find the table full wait for the next drain
/// instead of settling: the candidate stays learnable.
pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_LEARNED: &str = "capture library-handle budget exhausted (1000 concurrent handles); learned candidate deferred to the next tick";
/// Count-manifest objects that find the collector table full wait for
/// the next pass instead of skipping permanently: the collector
/// retries every pass under its reservation.
pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST: &str = "capture library-handle budget exhausted (1000 concurrent handles); count manifest object deferred to the next pass";
/// Count-manifest objects that find a one-shot run's table full:
/// trusted-class admission like the pass retry above, but the run
/// never retries, so the stop names the terminal wait.
pub(crate) const LIBRARY_HANDLE_BUDGET_REASON_COUNT_MANIFEST_ONESHOT: &str = "capture library-handle budget exhausted (1000 concurrent handles); count manifest object skipped: the run does not retry";

/// True for the open(2)-family errnos that mean "out of handles, wait":
/// `EMFILE` (this process's fd table is full) and `ENFILE` (the
/// system-wide file table is full). Either leaves the item pending for
/// the next tick with a counted named gap — never a permanent skip,
/// never the end of the capture (view-collapse fix6 A3, owner 20:25).
pub(crate) use scopekit_hostenv::fd::is_handle_exhaustion_errno;

/// What the startup raise did. Never fatal: a refused raise keeps the old
/// soft limit and carries the reason for the `-v` line.
pub(crate) use scopekit_hostenv::fd::RaiseNofileOutcome;

/// Raise the `RLIMIT_NOFILE` soft limit to the hard limit once, at startup,
/// before the scan opens anything. One pidfd per retained view plus the
/// fixed BPF/pin set crosses soft 1024 at ~700 views (guard-round G0); the
/// raise is what lets a 1k-capped capture keep fanotify and later attaches
/// off `EMFILE`.
pub(crate) use scopekit_hostenv::fd::raise_nofile_soft_to_hard;

/// One `-v` line naming what the startup raise did: the effective soft
/// limit always, the raise or the refusal reason beside it.
pub(crate) fn nofile_startup_line(outcome: &RaiseNofileOutcome) -> String {
    if let Some(error) = &outcome.error {
        return format!(
            "p11scope: rlimit-nofile soft={} hard={} (raise refused: {error}; continuing)",
            outcome.effective_soft, outcome.hard
        );
    }
    if outcome.raised {
        return format!(
            "p11scope: rlimit-nofile soft={} hard={} (raised from {})",
            outcome.effective_soft, outcome.hard, outcome.previous_soft
        );
    }
    format!(
        "p11scope: rlimit-nofile soft={} hard={} (already at the hard limit)",
        outcome.effective_soft, outcome.hard
    )
}

/// The open descriptors of a test's own process, read like the tick does.
#[cfg(test)]
pub(crate) use scopekit_hostenv::fd::open_fd_count_in;

/// One tick's file-descriptor reserve reading and the two judgments on it.
/// Both take [`VIEW_ADMISSION_FD_RESERVE`].
pub(crate) use scopekit_hostenv::fd::{FdReserveTick, reserve_defers, reserve_defers_next_open};

/// The fixed subject of the one unreadable-snapshot report: the reserve
/// guard went blind and views proceed without it.
pub(crate) const UNREADABLE_SUBJECT: &str = "capture file-descriptor reserve";

/// The fixed reason beside it: no pids, paths or run detail beyond the
/// `/proc/self/fd` source itself.
pub(crate) const UNREADABLE_REASON: &str = "the capture's open file count could not be read (/proc/self/fd), so the file-descriptor reserve guard is blind; views proceed without it";

/// The one unreadable-snapshot report per process: `/proc` unreadable once
/// stays unreadable, so every later tick must not file another gap.
static UNREADABLE_REPORTED: AtomicBool = AtomicBool::new(false);

/// Claim the one unreadable-snapshot report: true on the first unreadable
/// snapshot, false after. Pure over the caller's slot, so the twin pins
/// the once-only shape without touching the process flag.
pub(crate) use scopekit_hostenv::fd::claim_unreadable_report;

/// Claim the process-wide report (production call sites).
pub(crate) fn note_unreadable_reported() -> bool {
    claim_unreadable_report(&UNREADABLE_REPORTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Handle-table twin of `reviewed_fd_snapshot_must_count_retained_scan_pins`:
    /// each admission retains its view's pidfd plus its scan pins, and
    /// the once-per-tick estimate must debit both — the pins via the
    /// table's inserted rows. With soft AND hard `RLIMIT_NOFILE` at 512
    /// (a host whose hard limit itself is small, where the startup raise
    /// cannot help), admissions holding one pidfd plus one real scan pin
    /// must defer while the 128-fd reserve still holds — never reach
    /// `EMFILE`. Same 512/512 isolated child, same final fd-count
    /// assertion.
    #[test]
    fn handle_table_inserted_rows_debit_the_fd_reserve() {
        const TEST: &str = "fd_budget::tests::handle_table_inserted_rows_debit_the_fd_reserve";
        if !crate::test_support::isolation::enter(TEST, "pin-reserve") {
            return;
        }
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 512,
            "the box must allow a 512 hard fd limit for the pin-reserve child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(512);
        let mut tick = FdReserveTick::sample().expect("a readable snapshot under 512");
        assert_eq!(tick.soft(), 512);
        let dir = tempfile::tempdir().expect("a pin file directory");
        let mut table =
            crate::discovery::handle_table::HandleTable::new(MAX_CONCURRENT_LIBRARY_HANDLES);
        let mut held_views: Vec<std::fs::File> = Vec::new();
        let mut held_pins = Vec::new();
        let mut admitted = 0u32;
        let deferred = loop {
            if reserve_defers(Some(&tick), VIEW_ADMISSION_FD_RESERVE) {
                break true;
            }
            // One admission: its pidfd plus one real retained scan pin,
            // debited through the production path — the pidfd directly,
            // the pin via its inserted table rows. Each admission pins
            // its own file (like distinct providers in production)
            // through the production acquire step, so the cap check,
            // the prune-then-retry and the row filing are all real.
            let pidfd = std::fs::File::open("/dev/null")
                .expect("a pidfd stand-in must open before the reserve trips");
            held_views.push(pidfd);
            tick.note_opened();
            let pin_path = dir.path().join(format!("pin{admitted:04}.so"));
            std::fs::write(&pin_path, b"pin").expect("a pin file per admission");
            let mut pins = crate::discovery::identity::test_fixture::real_scan_pin(
                &pin_path,
                None,
                0,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            );
            let admits_before = table.stats().admits;
            pins.acquire_existing_handles_into(
                &mut table,
                crate::discovery::handle_table::DeferredReason::Live,
            );
            held_pins.push(pins);
            tick.note_opened_n(table.stats().admits - admits_before);
            admitted = admitted.saturating_add(1);
            assert!(admitted < 2000, "the reserve never deferred");
        };
        assert!(deferred, "admissions must defer, never fail");
        assert!(admitted > 0, "the guard must admit under headroom");
        let open = open_fd_count_in(std::path::Path::new("/proc/self/fd"))
            .expect("a readable count after the loop");
        assert!(
            open as u64 + VIEW_ADMISSION_FD_RESERVE <= 512 + 4,
            "held {open} fds against soft 512 with reserve {VIEW_ADMISSION_FD_RESERVE}: the estimate undercounted"
        );
    }

    /// View-collapse fix5 F2 healthy control: pidfd-only admissions (no
    /// scan pins) under the same 512/512 ceiling hold the reserve with
    /// the view debit alone. Passes before and after the pin-debit fix:
    /// it proves the child harness reaches deferral without `EMFILE`
    /// when the accounting is complete.
    #[test]
    fn reviewed_fd_snapshot_pidfd_only_views_hold_reserve() {
        const TEST: &str = "fd_budget::tests::reviewed_fd_snapshot_pidfd_only_views_hold_reserve";
        if !crate::test_support::isolation::enter(TEST, "pidfd-only") {
            return;
        }
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 512,
            "the box must allow a 512 hard fd limit for the pidfd-only child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(512);
        let mut tick = FdReserveTick::sample().expect("a readable snapshot under 512");
        assert_eq!(tick.soft(), 512);
        let mut held: Vec<std::fs::File> = Vec::new();
        let mut admitted = 0u32;
        let deferred = loop {
            if reserve_defers(Some(&tick), VIEW_ADMISSION_FD_RESERVE) {
                break true;
            }
            let pidfd = std::fs::File::open("/dev/null")
                .expect("a pidfd stand-in must open before the reserve trips");
            held.push(pidfd);
            tick.note_opened();
            admitted = admitted.saturating_add(1);
            assert!(admitted < 2000, "the reserve never deferred");
        };
        assert!(deferred, "admissions must defer, never fail");
        assert!(admitted > 0, "the guard must admit under headroom");
        let open = open_fd_count_in(std::path::Path::new("/proc/self/fd"))
            .expect("a readable count after the loop");
        assert!(
            open as u64 + VIEW_ADMISSION_FD_RESERVE <= 512 + 4,
            "held {open} fds against soft 512 with reserve {VIEW_ADMISSION_FD_RESERVE}"
        );
    }

    /// View-collapse fix6 A2: the handle limit is
    /// concurrent — at most 1000 library handles held at once, while the
    /// lifetime number of distinct libraries stays unlimited.
    #[test]
    fn library_handle_budget_holds_a_thousand_concurrent_handles() {
        assert_eq!(VIEW_ADMISSION_FD_RESERVE, 128);
        assert_eq!(MAX_CONCURRENT_LIBRARY_HANDLES, 1000);
        assert!(!library_handle_budget_exhausted(
            999,
            MAX_CONCURRENT_LIBRARY_HANDLES
        ));
        assert!(library_handle_budget_exhausted(
            1000,
            MAX_CONCURRENT_LIBRARY_HANDLES
        ));
        assert!(library_handle_budget_exhausted(
            1001,
            MAX_CONCURRENT_LIBRARY_HANDLES
        ));
    }
}
