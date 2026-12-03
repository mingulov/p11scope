//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::fd` against frozen copies of
//! the in-tree logic at base `85a4fb307`.
//!
//! Each `oracle::` item is a verbatim copy of the in-tree source (only
//! the path is noted); the tests run the oracle and the crate on the
//! same inputs — transcribed in-tree unit-test vectors plus generated
//! boundary sweeps — and assert identical results, success and refusal
//! alike. The two serving shapes (typed `io::Error` instead of `String`,
//! reserve passed as a parameter) are compared through their in-tree
//! values: oracle errors as the `String` the in-tree code stored,
//! judgments at `FD_RESERVE = 128`.

use scopekit_hostenv::fd as port;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

// ---------------------------------------------------------------------------
// Frozen oracles (verbatim in-tree logic at 85a4fb307).
// ---------------------------------------------------------------------------

mod oracle {
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The application's fd reserve (stays an app constant; frozen here
    /// only so the oracle judgments run at the production value).
    pub const FD_RESERVE: u64 = 128;

    // src/fd_budget.rs:33
    pub fn library_handle_budget_exhausted(held: usize, cap: usize) -> bool {
        held >= cap
    }

    // src/fd_budget.rs:45
    pub fn library_handle_budget_defers_next_new(held: usize, scan_new: usize, cap: usize) -> bool {
        held.saturating_add(scan_new) >= cap
    }

    // src/fd_budget.rs:82
    pub fn is_handle_exhaustion_errno(errno: i32) -> bool {
        errno == libc::EMFILE || errno == libc::ENFILE
    }

    // src/sink.rs:673
    pub fn sink_is_fd_exhaustion(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(code) if code == libc::EMFILE || code == libc::ENFILE
        )
    }

    // crates/bpf-multi/src/lib.rs:298
    pub fn bpf_multi_is_exhaustion_err(e: &io::Error) -> bool {
        e.raw_os_error()
            .is_some_and(|errno| errno == libc::EMFILE || errno == libc::ENFILE)
    }

    // src/fd_budget.rs:89
    pub fn nofile_soft_target(soft: u64, hard: u64) -> u64 {
        hard.max(soft)
    }

    // src/fd_budget.rs:96
    #[derive(Debug)]
    pub struct RaiseNofileOutcome {
        pub raised: bool,
        pub previous_soft: u64,
        pub effective_soft: u64,
        pub hard: u64,
        pub error: Option<String>,
    }

    // src/fd_budget.rs:105
    pub fn raise_nofile_soft_with(
        get: impl FnOnce() -> Result<(u64, u64), String>,
        set_soft: impl FnOnce(u64) -> Result<(), String>,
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

    // src/fd_budget.rs:208
    pub fn fd_reserve_breached(open_fds: u64, soft_limit: u64, reserve: u64) -> bool {
        soft_limit.saturating_sub(open_fds) < reserve
    }

    // src/fd_budget.rs:215
    pub fn open_fd_count_in(dir: &Path) -> Option<usize> {
        let mut count = 0usize;
        for entry in std::fs::read_dir(dir).ok()? {
            entry.ok()?;
            count = count.checked_add(1)?;
        }
        Some(count)
    }

    // src/fd_budget.rs:229
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FdReserveTick {
        pub open: u64,
        pub soft: u64,
        pub opened: u64,
    }

    impl FdReserveTick {
        // src/fd_budget.rs:237
        pub fn from_counts(open: u64, soft: u64) -> Self {
            Self {
                open,
                soft,
                opened: 0,
            }
        }

        // src/fd_budget.rs:255
        pub fn sample_in(fd_dir: &Path) -> Option<Self> {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
                return None;
            }
            let open = u64::try_from(open_fd_count_in(fd_dir)?).ok()?;
            Some(Self::from_counts(open, limit.rlim_cur))
        }

        // src/fd_budget.rs:271
        pub fn breached(&self) -> bool {
            fd_reserve_breached(self.open.saturating_add(self.opened), self.soft, FD_RESERVE)
        }

        // src/fd_budget.rs:279
        pub fn note_opened(&mut self) {
            self.opened = self.opened.saturating_add(1);
        }

        // src/fd_budget.rs:287
        pub fn note_opened_n(&mut self, count: u64) {
            self.opened = self.opened.saturating_add(count);
        }

        // src/fd_budget.rs:296
        pub fn note_mount_table_park(&mut self, parked_before: bool, parked_after: bool) {
            if !parked_before && parked_after {
                self.note_opened();
            }
        }
    }

    // src/fd_budget.rs:312
    pub fn reserve_defers(sample: Option<&FdReserveTick>) -> bool {
        sample.is_some_and(FdReserveTick::breached)
    }

    // src/fd_budget.rs:324
    pub fn reserve_defers_next_open(sample: Option<&FdReserveTick>, scan_opens: u64) -> bool {
        sample.is_some_and(|tick| {
            fd_reserve_breached(
                tick.open
                    .saturating_add(tick.opened)
                    .saturating_add(scan_opens)
                    .saturating_add(1),
                tick.soft,
                FD_RESERVE,
            )
        })
    }

    // src/fd_budget.rs:352
    pub fn claim_unreadable_report(slot: &AtomicBool) -> bool {
        !slot.swap(true, Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

/// Deterministic xorshift64 (no dependencies): generated inputs are
/// reproducible across runs and hosts.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    /// Biased toward edges: 0, 1, max, reserve neighborhoods, small ints,
    /// plus uniform draws.
    fn edge_u64(&mut self) -> u64 {
        match self.below(10) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - self.below(3),
            4 => 128 + self.below(3),
            5 => 128u64.saturating_sub(self.below(3)),
            6 => self.below(300),
            7 => 1024 + self.below(257),
            8 => 512 + self.below(257),
            _ => self.next(),
        }
    }
}

/// A scratch directory, removed on drop.
struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn with_files(prefix: &str, files: &[&str]) -> Self {
        let path = std::env::temp_dir().join(format!(
            "scopekit-hostenv-diff-{prefix}-{}-{}",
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

    fn missing_path(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "scopekit-hostenv-diff-{prefix}-absent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock runs forward")
                .as_nanos()
        ))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn assert_same_outcome(
    oracle: &oracle::RaiseNofileOutcome,
    port: &port::RaiseNofileOutcome,
    context: &str,
) {
    assert_eq!(oracle.raised, port.raised, "{context}");
    assert_eq!(oracle.previous_soft, port.previous_soft, "{context}");
    assert_eq!(oracle.effective_soft, port.effective_soft, "{context}");
    assert_eq!(oracle.hard, port.hard, "{context}");
    assert_eq!(
        oracle.error.as_deref(),
        port.error
            .as_ref()
            .map(|error| error.to_string())
            .as_deref(),
        "{context}"
    );
}

// ---------------------------------------------------------------------------
// Differential tests.
// ---------------------------------------------------------------------------

#[test]
fn soft_target_matches_the_oracle() {
    // Transcribed in-tree vectors (fd_budget.rs tests).
    for (soft, hard) in [
        (1024, 524288),
        (524288, 524288),
        (1024, libc::RLIM_INFINITY),
    ] {
        assert_eq!(
            oracle::nofile_soft_target(soft, hard),
            port::nofile_soft_target(soft, hard),
            "soft={soft} hard={hard}"
        );
    }
    let mut rng = Rng(0x5eed_5eed_0001);
    for _ in 0..2000 {
        let (soft, hard) = (rng.edge_u64(), rng.edge_u64());
        assert_eq!(
            oracle::nofile_soft_target(soft, hard),
            port::nofile_soft_target(soft, hard),
            "soft={soft} hard={hard}"
        );
    }
}

#[test]
fn raise_matches_the_oracle_on_every_path() {
    // Each case: the injected get/set results and whether the set runs.
    // The oracle takes Strings; the port takes io::Errors carrying the
    // same message text, so success fields and refusal texts compare.
    struct Case {
        get: Result<(u64, u64), io::Error>,
        set_ok: bool,
        set_runs: bool,
    }
    let eperm = || io::Error::from_raw_os_error(libc::EPERM);
    let cases = [
        Case {
            get: Ok((1024, 524288)),
            set_ok: true,
            set_runs: true,
        },
        Case {
            get: Ok((1024, 524288)),
            set_ok: false,
            set_runs: true,
        },
        Case {
            get: Ok((524288, 524288)),
            set_ok: true,
            set_runs: false,
        },
        Case {
            get: Ok((1024, libc::RLIM_INFINITY)),
            set_ok: true,
            set_runs: true,
        },
        Case {
            get: Ok((0, 0)),
            set_ok: true,
            set_runs: false,
        },
        Case {
            get: Ok((0, 1024)),
            set_ok: true,
            set_runs: true,
        },
        // Insane getrlimit result: the max guard holds soft.
        Case {
            get: Ok((524288, 1024)),
            set_ok: true,
            set_runs: false,
        },
        Case {
            get: Err(eperm()),
            set_ok: true,
            set_runs: false,
        },
    ];
    for (index, case) in cases.iter().enumerate() {
        let context = format!("case {index}");
        let oracle_get = case
            .get
            .as_ref()
            .map(|limits| *limits)
            .map_err(|error| error.to_string());
        let oracle_target = std::cell::Cell::new(None);
        let oracle = oracle::raise_nofile_soft_with(
            || oracle_get,
            |target| {
                assert!(case.set_runs, "{context}: oracle set must not run");
                oracle_target.set(Some(target));
                if case.set_ok {
                    Ok(())
                } else {
                    Err("injected set refusal".to_string())
                }
            },
        );
        // The port's closures mirror the oracle's, error for error.
        let port_get = case
            .get
            .as_ref()
            .map(|limits| *limits)
            .map_err(|error| io::Error::new(error.kind(), error.to_string()));
        let port_target = std::cell::Cell::new(None);
        let port = port::raise_nofile_soft_with(
            || port_get,
            |target| {
                assert!(case.set_runs, "{context}: port set must not run");
                port_target.set(Some(target));
                if case.set_ok {
                    Ok(())
                } else {
                    Err(io::Error::other("injected set refusal"))
                }
            },
        );
        assert_same_outcome(&oracle, &port, &context);
        assert_eq!(
            oracle_target.get(),
            port_target.get(),
            "{context}: set target"
        );
        // The target is the hard limit, literally (the insane max guard
        // only holds soft by skipping the set, never by lowering).
        if case.set_runs {
            let (soft, hard) = case
                .get
                .as_ref()
                .map(|limits| *limits)
                .expect("a run needs limits");
            assert_eq!(port_target.get(), Some(hard.max(soft)), "{context}");
        }
    }

    // Generated (soft, hard) over the success path, both set outcomes.
    let mut rng = Rng(0x5eed_5eed_0002);
    for round in 0..2000 {
        let (soft, hard) = (rng.edge_u64(), rng.edge_u64());
        let set_ok = round % 2 == 0;
        let oracle = oracle::raise_nofile_soft_with(
            || Ok((soft, hard)),
            |_| {
                if set_ok {
                    Ok(())
                } else {
                    Err("refused".to_string())
                }
            },
        );
        let port = port::raise_nofile_soft_with(
            || Ok((soft, hard)),
            |_| {
                if set_ok {
                    Ok(())
                } else {
                    Err(io::Error::other("refused"))
                }
            },
        );
        assert_same_outcome(
            &oracle,
            &port,
            &format!("soft={soft} hard={hard} set_ok={set_ok}"),
        );
    }
}

#[test]
fn live_raise_matches_direct_limit_reads() {
    let _guard = RLIMIT_MUTEX.lock().unwrap();
    // The live entry points against kernel truth: before/after getrlimit
    // reads plus the budget the `process::raise_nofile` shape reports.
    let (soft_before, hard_before) = port::read_nofile_limits().expect("limits read");
    let outcome = port::raise_nofile_soft_to_hard();
    let (soft_after, hard_after) = port::read_nofile_limits().expect("limits re-read");
    assert_eq!(
        hard_after, hard_before,
        "a raise never moves the hard limit"
    );
    assert!(soft_after >= soft_before);
    assert_eq!(outcome.previous_soft, soft_before);
    assert_eq!(outcome.hard, hard_before);
    if outcome.error.is_none() {
        assert_eq!(outcome.effective_soft, soft_after);
        assert_eq!(soft_after, hard_before.max(soft_before));
        assert_eq!(outcome.raised, soft_after != soft_before);
    } else {
        assert!(!outcome.raised);
        assert_eq!(outcome.effective_soft, soft_before);
    }
    // The usize-budget shape: the same raise, the clamped effective value.
    // A refused set changes nothing, so the reported budget is always the
    // live soft limit afterwards (the ia32 clamp is a no-op: rlim_t is u32).
    let budget = port::raise_nofile().expect("budget raise succeeds");
    let (soft_now, _) = port::read_nofile_limits().expect("limits re-read");
    // The code's own clamp, widened: identity on LP64, u32::MAX on ia32.
    assert_eq!(budget as u64, soft_now.min(usize::MAX as u64));
    assert!(budget as u64 >= soft_before.min(usize::MAX as u64));
}

#[test]
fn reserve_predicate_matches_the_oracle() {
    // Transcribed in-tree vectors (fd_budget.rs tests, reserve 128).
    for (open, soft, reserve, breached) in [
        (500u64, 524288u64, 128u64, false),
        (0, 1024, 128, false),
        (1024, 1024, 128, true),
        (1024 - 128 + 1, 1024, 128, true),
        (1024 - 128, 1024, 128, false),
    ] {
        assert_eq!(
            oracle::fd_reserve_breached(open, soft, reserve),
            breached,
            "oracle pins open={open} soft={soft}"
        );
        assert_eq!(
            port::fd_reserve_breached(open, soft, reserve),
            breached,
            "port matches open={open} soft={soft}"
        );
    }
    let mut rng = Rng(0x5eed_5eed_0003);
    for _ in 0..5000 {
        let (open, soft, reserve) = (rng.edge_u64(), rng.edge_u64(), rng.edge_u64());
        assert_eq!(
            oracle::fd_reserve_breached(open, soft, reserve),
            port::fd_reserve_breached(open, soft, reserve),
            "open={open} soft={soft} reserve={reserve}"
        );
    }
}

#[test]
fn count_matches_the_oracle_on_fixtures() {
    for files in [&[][..], &["0"][..], &["0", "1", "2"][..]] {
        let dir = ScratchDir::with_files("count", files);
        assert_eq!(
            oracle::open_fd_count_in(&dir.path),
            port::open_fd_count_in(&dir.path),
            "files={files:?}"
        );
        assert_eq!(
            port::open_fd_count_in(&dir.path),
            Some(files.len()),
            "exact count for {files:?}"
        );
    }
    // A live directory: both count the same entries at once. A parallel
    // test thread may open mid-read, so retry; at least one round must
    // agree exactly (no vacuous pass).
    let mut matched = false;
    for _ in 0..25 {
        let oracle = oracle::open_fd_count_in(Path::new("/proc/self/fd"));
        let port = port::open_fd_count_in(Path::new("/proc/self/fd"));
        if oracle == port && port.is_some_and(|count| count >= 3) {
            matched = true;
            break;
        }
    }
    assert!(matched, "oracle and port must agree on the live directory");
    let missing = ScratchDir::missing_path("count");
    assert_eq!(oracle::open_fd_count_in(&missing), None);
    assert_eq!(port::open_fd_count_in(&missing), None);
    // A regular file is not listable: both fail closed.
    let dir = ScratchDir::with_files("notdir", &["0"]);
    let file = dir.path.join("0");
    assert_eq!(oracle::open_fd_count_in(&file), None);
    assert_eq!(port::open_fd_count_in(&file), None);
}

#[test]
fn tick_matches_the_oracle_on_corpus_and_generated() {
    const RESERVE: u64 = oracle::FD_RESERVE;
    // Drive both ticks through the same scripted debit program and
    // compare judgments after every step.
    let mut rng = Rng(0x5eed_5eed_0004);
    for round in 0..2000 {
        let (open, soft) = (rng.edge_u64(), rng.edge_u64());
        let mut oracle_tick = oracle::FdReserveTick::from_counts(open, soft);
        let mut port_tick = port::FdReserveTick::from_counts(open, soft);
        for step in 0..4 {
            match rng.below(4) {
                0 => {
                    oracle_tick.note_opened();
                    port_tick.note_opened();
                }
                1 => {
                    let count = rng.edge_u64();
                    oracle_tick.note_opened_n(count);
                    port_tick.note_opened_n(count);
                }
                2 => {
                    let (before, after) = (rng.below(2) == 0, rng.below(2) == 0);
                    oracle_tick.note_mount_table_park(before, after);
                    port_tick.note_mount_table_park(before, after);
                }
                _ => {}
            }
            let context = format!("round={round} step={step} open={open} soft={soft}");
            assert_eq!(oracle_tick.opened, port_tick.opened(), "{context}");
            assert_eq!(
                oracle_tick.breached(),
                port_tick.breached(RESERVE),
                "{context}"
            );
            assert_eq!(
                oracle::reserve_defers(Some(&oracle_tick)),
                port::reserve_defers(Some(&port_tick), RESERVE),
                "{context}"
            );
            let scan_opens = rng.edge_u64();
            assert_eq!(
                oracle::reserve_defers_next_open(Some(&oracle_tick), scan_opens),
                port::reserve_defers_next_open(Some(&port_tick), scan_opens, RESERVE),
                "{context} scan_opens={scan_opens}"
            );
        }
    }
    // Fail-open: no snapshot never defers, on either side.
    let mut rng = Rng(0x5eed_5eed_0005);
    for _ in 0..200 {
        let scan_opens = rng.edge_u64();
        assert!(!oracle::reserve_defers(None));
        assert!(!port::reserve_defers(None, RESERVE));
        assert!(!oracle::reserve_defers_next_open(None, scan_opens));
        assert!(!port::reserve_defers_next_open(None, scan_opens, RESERVE));
    }
    // Transcribed boundary vectors (fd_budget.rs tests).
    let tick = port::FdReserveTick::from_counts(350, 512);
    let oracle_tick = oracle::FdReserveTick::from_counts(350, 512);
    for (scan_opens, defers) in [(0u64, false), (33, false), (34, true)] {
        assert_eq!(
            oracle::reserve_defers_next_open(Some(&oracle_tick), scan_opens),
            defers
        );
        assert_eq!(
            port::reserve_defers_next_open(Some(&tick), scan_opens, RESERVE),
            defers
        );
    }
}

/// Serializes the tests that mutate the soft `RLIMIT_NOFILE` against the
/// test that samples it: the live raise and the live sample must not
/// interleave. Lib unit tests run in a separate process (their own
/// limits), so only this binary's two tests share the mutex.
static RLIMIT_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn tick_sample_matches_the_oracle_on_fixtures() {
    let _guard = RLIMIT_MUTEX.lock().unwrap();
    let dir = ScratchDir::with_files("sample", &["0", "1", "2"]);
    let oracle = oracle::FdReserveTick::sample_in(&dir.path).expect("oracle snapshots");
    let port = port::FdReserveTick::sample_in(&dir.path).expect("port snapshots");
    // No concurrent raise can land under the mutex, so both sampled the
    // same live soft limit; the port's fields are private, so the sample
    // is compared through judgments at computed boundary reserves.
    assert_eq!(oracle.open, 3);
    assert_eq!(oracle.opened, 0);
    assert_eq!(port.opened(), 0);
    assert_eq!(
        oracle.breached(),
        port.breached(oracle::FD_RESERVE),
        "the same pure judgment over the same sample"
    );
    let headroom = oracle.soft.saturating_sub(oracle.open);
    let mut reserves = vec![0, 1, 2, 3, 127, 128, 129, 1024, u64::MAX];
    reserves.push(headroom);
    reserves.push(headroom.saturating_add(1));
    reserves.push(headroom.saturating_sub(1));
    for reserve in reserves {
        let context = format!(
            "reserve={reserve} soft={} open={}",
            oracle.soft, oracle.open
        );
        assert_eq!(
            oracle_tick_breached_at(&oracle, reserve),
            port.breached(reserve),
            "{context}"
        );
        assert_eq!(
            oracle_tick_defers_at(&oracle, reserve),
            port::reserve_defers(Some(&port), reserve),
            "{context}"
        );
        for scan_opens in [0, 5] {
            assert_eq!(
                oracle_tick_defers_next_at(&oracle, scan_opens, reserve),
                port::reserve_defers_next_open(Some(&port), scan_opens, reserve),
                "{context} scan_opens={scan_opens}"
            );
        }
    }
    let missing = ScratchDir::missing_path("sample");
    assert!(oracle::FdReserveTick::sample_in(&missing).is_none());
    assert!(port::FdReserveTick::sample_in(&missing).is_none());
}

/// The oracle tick's judgments re-evaluated at an arbitrary reserve (the
/// oracle bakes in `FD_RESERVE`; the math is the same pure predicate).
fn oracle_tick_breached_at(tick: &oracle::FdReserveTick, reserve: u64) -> bool {
    oracle::fd_reserve_breached(tick.open.saturating_add(tick.opened), tick.soft, reserve)
}

fn oracle_tick_defers_at(tick: &oracle::FdReserveTick, reserve: u64) -> bool {
    oracle_tick_breached_at(tick, reserve)
}

fn oracle_tick_defers_next_at(tick: &oracle::FdReserveTick, scan_opens: u64, reserve: u64) -> bool {
    oracle::fd_reserve_breached(
        tick.open
            .saturating_add(tick.opened)
            .saturating_add(scan_opens)
            .saturating_add(1),
        tick.soft,
        reserve,
    )
}

#[test]
fn handle_predicates_match_the_oracle() {
    // Transcribed vectors (fd_budget.rs tests, cap 1000 and cap 2).
    for (held, cap, exhausted) in [
        (999usize, 1000usize, false),
        (1000, 1000, true),
        (1001, 1000, true),
        (0, 2, false),
        (1, 2, false),
        (2, 2, true),
        (3, 2, true),
    ] {
        assert_eq!(
            oracle::library_handle_budget_exhausted(held, cap),
            exhausted
        );
        assert_eq!(
            port::library_handle_budget_exhausted(held, cap),
            exhausted,
            "held={held} cap={cap}"
        );
    }
    for (held, scan_new, cap, defers) in [
        (0usize, 0usize, 1000usize, false),
        (999, 0, 1000, false),
        (999, 1, 1000, true),
        (1000, 0, 1000, true),
        (0, 0, 2, false),
        (1, 0, 2, false),
        (0, 1, 2, false),
        (1, 1, 2, true),
        (0, 2, 2, true),
        (0, 0, 0, true),
        (usize::MAX, 0, 1000, true),
        (0, usize::MAX, 1000, true),
        (usize::MAX, usize::MAX, usize::MAX, true),
    ] {
        assert_eq!(
            oracle::library_handle_budget_defers_next_new(held, scan_new, cap),
            defers
        );
        assert_eq!(
            port::library_handle_budget_defers_next_new(held, scan_new, cap),
            defers,
            "held={held} scan_new={scan_new} cap={cap}"
        );
    }
    let mut rng = Rng(0x5eed_5eed_0006);
    for _ in 0..5000 {
        let held = rng.edge_u64() as usize;
        let scan_new = rng.edge_u64() as usize;
        let cap = rng.edge_u64() as usize;
        assert_eq!(
            oracle::library_handle_budget_exhausted(held, cap),
            port::library_handle_budget_exhausted(held, cap),
            "held={held} cap={cap}"
        );
        assert_eq!(
            oracle::library_handle_budget_defers_next_new(held, scan_new, cap),
            port::library_handle_budget_defers_next_new(held, scan_new, cap),
            "held={held} scan_new={scan_new} cap={cap}"
        );
    }
}

#[test]
fn exhaustion_classifier_matches_all_three_oracles() {
    // errno sweep: every small errno, every libc error constant nearby,
    // extremes, and generated draws.
    let mut errnos: Vec<i32> = (-5..70).collect();
    errnos.extend([
        libc::EMFILE,
        libc::ENFILE,
        100,
        1000,
        i32::MAX,
        i32::MIN,
        -1,
    ]);
    let mut rng = Rng(0x5eed_5eed_0007);
    for _ in 0..2000 {
        errnos.push(rng.next() as i32);
    }
    for errno in errnos {
        let expected = oracle::is_handle_exhaustion_errno(errno);
        assert_eq!(
            port::is_handle_exhaustion_errno(errno),
            expected,
            "errno={errno}"
        );
        let error = io::Error::from_raw_os_error(errno);
        assert_eq!(
            oracle::sink_is_fd_exhaustion(&error),
            expected,
            "sink oracle errno={errno}"
        );
        assert_eq!(
            oracle::bpf_multi_is_exhaustion_err(&error),
            expected,
            "bpf-multi oracle errno={errno}"
        );
        assert_eq!(
            port::is_handle_exhaustion_error(&error),
            expected,
            "port error shape errno={errno}"
        );
    }
    // Errors without an errno never read as exhaustion, on any shape.
    let other = io::Error::other("no errno");
    assert!(!oracle::sink_is_fd_exhaustion(&other));
    assert!(!oracle::bpf_multi_is_exhaustion_err(&other));
    assert!(!port::is_handle_exhaustion_error(&other));
}

#[test]
fn unreadable_claim_matches_the_oracle() {
    for taken in [false, true] {
        let oracle_slot = AtomicBool::new(taken);
        let port_slot = AtomicBool::new(taken);
        for round in 0..3 {
            assert_eq!(
                oracle::claim_unreadable_report(&oracle_slot),
                port::claim_unreadable_report(&port_slot),
                "taken={taken} round={round}"
            );
        }
        assert!(
            !oracle::claim_unreadable_report(&oracle_slot),
            "oracle stays silent"
        );
        assert!(
            !port::claim_unreadable_report(&port_slot),
            "port stays silent"
        );
    }
}
