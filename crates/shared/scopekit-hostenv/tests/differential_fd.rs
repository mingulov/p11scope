//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::fd` against the CURRENT in-tree
//! implementation at base `85a4fb307`.
//!
//! Pure `pub(crate)` functions cannot be called from outside the product
//! crate, so their expected outputs are RECORDED from in-tree code by
//! `scripts/record-parity.sh` (`tests/data/fd-*.txt`); these tests replay
//! the same inputs through the crate and assert identical results. Live
//! syscalls are checked directly against kernel truth (raw `getrlimit`,
//! fixture directories). No frozen copies remain.

use scopekit_hostenv::fd as port;
use std::io;
use std::path::{Path, PathBuf};

#[path = "support/mod.rs"]
mod support;

use support::{
    bytes_to_string, check_width, field, fields, lines, parse_bool01, parse_i32, parse_u64,
    parse_usize, split_case,
};

/// The reserve the in-tree judgments bake in (`FD_RESERVE`, a named app
/// constant); the port takes it as a parameter (S2) and the replay runs
/// it at the recorded value.
const RECORDED_RESERVE: u64 = 128;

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

/// Raw `getrlimit` read: the kernel-truth reference for the live tests.
/// This is the syscall itself, not in-tree logic.
fn raw_nofile_limits() -> (u64, u64) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one initialized writable rlimit.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0,
        "test reads its own limits"
    );
    (limit.rlim_cur, limit.rlim_max)
}

/// Serializes the tests that mutate the soft `RLIMIT_NOFILE` against the
/// test that samples it. Lib unit tests run in a separate process (their
/// own limits), so only this binary's two tests share the mutex.
static RLIMIT_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn recorded_predicates_match() {
    let mut counts = std::collections::BTreeMap::new();
    for line in lines("fd-pure.txt") {
        if line.starts_with("WIDTH ") {
            check_width(&line);
            continue;
        }
        let (tag, input, out) = split_case(&line);
        *counts.entry(tag.to_string()).or_insert(0usize) += 1;
        match tag {
            "HEXHAUST" => {
                let errno = parse_i32(input);
                let expected = parse_bool01(out);
                assert_eq!(
                    port::is_handle_exhaustion_errno(errno),
                    expected,
                    "errno={errno}"
                );
                // The `io::Error` serving shape (S3) over the same verdict.
                let error = io::Error::from_raw_os_error(errno);
                assert_eq!(
                    port::is_handle_exhaustion_error(&error),
                    expected,
                    "error shape errno={errno}"
                );
            }
            "TARGET" => {
                let parts: Vec<&str> = input.split_whitespace().collect();
                assert_eq!(parts.len(), 2, "TARGET soft hard");
                let (soft, hard) = (parse_u64(parts[0]), parse_u64(parts[1]));
                assert_eq!(
                    port::nofile_soft_target(soft, hard),
                    parse_u64(out),
                    "soft={soft} hard={hard}"
                );
            }
            "HANDLE" => {
                let parts: Vec<&str> = input.split_whitespace().collect();
                assert_eq!(parts.len(), 2, "HANDLE held cap");
                let (held, cap) = (parse_usize(parts[0]), parse_usize(parts[1]));
                assert_eq!(
                    port::library_handle_budget_exhausted(held, cap),
                    parse_bool01(out),
                    "held={held} cap={cap}"
                );
            }
            "HANDLENEXT" => {
                let parts: Vec<&str> = input.split_whitespace().collect();
                assert_eq!(parts.len(), 3, "HANDLENEXT held new cap");
                let (held, new, cap) = (
                    parse_usize(parts[0]),
                    parse_usize(parts[1]),
                    parse_usize(parts[2]),
                );
                assert_eq!(
                    port::library_handle_budget_defers_next_new(held, new, cap),
                    parse_bool01(out),
                    "held={held} new={new} cap={cap}"
                );
            }
            "BREACH" => {
                let parts: Vec<&str> = input.split_whitespace().collect();
                assert_eq!(parts.len(), 3, "BREACH open soft reserve");
                let (open, soft, reserve) = (
                    parse_u64(parts[0]),
                    parse_u64(parts[1]),
                    parse_u64(parts[2]),
                );
                assert_eq!(
                    port::fd_reserve_breached(open, soft, reserve),
                    parse_bool01(out),
                    "open={open} soft={soft} reserve={reserve}"
                );
            }
            "CLAIM" => {
                let taken = parse_bool01(field(&fields(input), "init"));
                let expected = out;
                assert_eq!(expected.len(), 4, "four recorded claims");
                let slot = std::sync::atomic::AtomicBool::new(taken);
                for (round, bit) in expected.bytes().enumerate() {
                    assert_eq!(
                        port::claim_unreadable_report(&slot),
                        bit == b'1',
                        "taken={taken} round={round}"
                    );
                }
            }
            "COUNT" => {} // replayed with fixtures below
            _ => panic!("unknown fd-pure tag: {tag}"),
        }
    }
    // The corpus must not silently shrink (truncated recording).
    for (tag, min) in [
        ("HEXHAUST", 2000),
        ("TARGET", 2000),
        ("HANDLE", 5000),
        ("HANDLENEXT", 5000),
        ("BREACH", 5000),
        ("COUNT", 6),
        ("CLAIM", 2),
    ] {
        assert!(
            counts.get(tag).is_some_and(|count| *count >= min),
            "corpus {tag} has at least {min} cases: {counts:?}"
        );
    }
    // Errors without an errno never read as exhaustion (both in-tree
    // shapes share this: `raw_os_error()` is `None`).
    assert!(!port::is_handle_exhaustion_error(&io::Error::other(
        "no errno"
    )));
}

#[test]
fn recorded_count_matches_on_fixtures() {
    let mut seen = 0;
    for line in lines("fd-pure.txt") {
        if !line.starts_with("COUNT") {
            continue;
        }
        let (tag, input, out) = split_case(&line);
        assert_eq!(tag, "COUNT");
        seen += 1;
        if input == "case=missing" {
            assert_eq!(out, "none");
            let missing = ScratchDir::missing_path("count");
            assert_eq!(port::open_fd_count_in(&missing), None);
        } else if input == "case=notdir" {
            assert_eq!(out, "none");
            let dir = ScratchDir::with_files("notdir", &["0"]);
            assert_eq!(port::open_fd_count_in(&dir.path.join("0")), None);
        } else {
            let names = field(&fields(input), "files");
            let files: Vec<&str> = if names.is_empty() {
                Vec::new()
            } else {
                names.split('+').collect()
            };
            let expected = if out == "none" {
                None
            } else {
                Some(out.parse::<usize>().expect("count parses"))
            };
            let dir = ScratchDir::with_files("count", &files);
            assert_eq!(
                port::open_fd_count_in(&dir.path),
                expected,
                "files={files:?}"
            );
        }
    }
    assert_eq!(seen, 6, "all recorded COUNT cases replay");
    // The live directory is a smoke shape only (its count varies under
    // parallel tests): it must list, with at least stdio.
    assert!(
        port::open_fd_count_in(Path::new("/proc/self/fd")).is_some_and(|count| count >= 3),
        "live directory lists"
    );
}

#[test]
fn recorded_raise_matches() {
    let mut seen = 0;
    for line in lines("fd-raise.txt") {
        let (tag, input, out) = split_case(&line);
        assert_eq!(tag, "RAISE");
        seen += 1;
        let inputs = fields(input);
        let outputs = fields(out);
        let (getspec, setspec) = (field(&inputs, "get"), field(&inputs, "set"));
        // Rebuild the injected closures: get-errors from the recorded
        // errno (identical `io::Error`), set-refusals from the recorded
        // text (the harness literal, echoed like production echoes its
        // refusal).
        let geterr = field(&outputs, "geterr");
        let port_get: io::Result<(u64, u64)> = if let Some(limits) = getspec.strip_prefix("ok,") {
            let (soft, hard) = limits.split_once(',').expect("ok,soft,hard");
            Ok((parse_u64(soft), parse_u64(hard)))
        } else if let Some(errno) = getspec.strip_prefix("errno,") {
            assert_eq!(geterr, errno, "geterr echoes the errno");
            Err(io::Error::from_raw_os_error(parse_i32(errno)))
        } else {
            panic!("getspec shape: {getspec:?}");
        };
        let set_runs = std::cell::Cell::new(None);
        let outcome = port::raise_nofile_soft_with(
            || port_get,
            |target| {
                set_runs.set(Some(target));
                if setspec == "ok" {
                    Ok(())
                } else {
                    assert_eq!(setspec, "refused");
                    let text = field(&outputs, "err");
                    assert_ne!(text, "none");
                    Err(io::Error::other(bytes_to_string(
                        &text
                            .split(',')
                            .map(|b| b.parse::<u8>().expect("err byte"))
                            .collect::<Vec<_>>(),
                    )))
                }
            },
        );
        let context = format!("case {seen}: {line}");
        assert_eq!(
            outcome.raised,
            parse_bool01(field(&outputs, "raised")),
            "{context}"
        );
        assert_eq!(
            outcome.previous_soft,
            parse_u64(field(&outputs, "prev")),
            "{context}"
        );
        assert_eq!(
            outcome.effective_soft,
            parse_u64(field(&outputs, "eff")),
            "{context}"
        );
        assert_eq!(
            outcome.hard,
            parse_u64(field(&outputs, "hard")),
            "{context}"
        );
        let expected_target = match field(&outputs, "target") {
            "-" => None,
            target => Some(parse_u64(target)),
        };
        assert_eq!(set_runs.get(), expected_target, "{context}: set target");
        match field(&outputs, "err") {
            "none" => assert!(outcome.error.is_none(), "{context}: no error"),
            recorded => {
                let error = outcome.error.as_ref().expect("{context}: error present");
                if geterr != "-" {
                    // Get-errors: identical errno, identical rendering.
                    assert_eq!(
                        error.raw_os_error(),
                        Some(parse_i32(geterr)),
                        "{context}: errno"
                    );
                    assert_eq!(
                        error.to_string().as_bytes(),
                        recorded
                            .split(',')
                            .map(|b| b.parse::<u8>().expect("err byte"))
                            .collect::<Vec<_>>()
                            .as_slice(),
                        "{context}: rendering"
                    );
                } else {
                    // Set-refusals echo the injected text, like production
                    // echoes its refusal; presence is the assertion.
                    assert_eq!(
                        error.to_string().as_bytes(),
                        recorded
                            .split(',')
                            .map(|b| b.parse::<u8>().expect("err byte"))
                            .collect::<Vec<_>>()
                            .as_slice(),
                        "{context}: refusal text"
                    );
                }
            }
        }
    }
    assert!(seen >= 2000, "all recorded RAISE cases replay: {seen}");
}

#[test]
fn recorded_tick_matches() {
    let mut seen = 0;
    for line in lines("fd-tick.txt") {
        let (tag, input, out) = split_case(&line);
        assert_eq!(tag, "TICK");
        seen += 1;
        let inputs = fields(input);
        let (open, soft) = (
            parse_u64(field(&inputs, "open")),
            parse_u64(field(&inputs, "soft")),
        );
        let ops: Vec<&str> = field(&inputs, "ops").split(',').collect();
        let scans: Vec<u64> = field(&inputs, "scans").split(',').map(parse_u64).collect();
        let states: Vec<&str> = out.split(';').collect();
        assert_eq!(ops.len(), 4, "four ops per program");
        assert_eq!(scans.len(), 4, "four scans per program");
        assert_eq!(states.len(), 4, "four recorded states");
        let mut tick = port::FdReserveTick::from_counts(open, soft);
        for (step, ((op, scan), state)) in
            ops.iter().zip(scans.iter()).zip(states.iter()).enumerate()
        {
            if let Some(count) = op.strip_prefix('n') {
                tick.note_opened_n(parse_u64(count));
            } else if let Some(flags) = op.strip_prefix('p') {
                assert_eq!(flags.len(), 2, "park flags");
                tick.note_mount_table_park(
                    flags.as_bytes()[0] == b'1',
                    flags.as_bytes()[1] == b'1',
                );
            } else if *op == "o" {
                tick.note_opened();
            } else {
                assert_eq!(*op, "-", "known op");
            }
            let expect: Vec<&str> = state.split(',').collect();
            assert_eq!(expect.len(), 4, "opened,breached,defers,next");
            let context = format!("case {seen} step {step} open={open} soft={soft}");
            assert_eq!(tick.opened(), parse_u64(expect[0]), "{context}");
            assert_eq!(
                tick.breached(RECORDED_RESERVE),
                parse_bool01(expect[1]),
                "{context}"
            );
            assert_eq!(
                port::reserve_defers(Some(&tick), RECORDED_RESERVE),
                parse_bool01(expect[2]),
                "{context}"
            );
            assert_eq!(
                port::reserve_defers_next_open(Some(&tick), *scan, RECORDED_RESERVE),
                parse_bool01(expect[3]),
                "{context} scan={scan}"
            );
        }
    }
    assert!(seen >= 2000, "all recorded TICK programs replay: {seen}");
    // Fail-open: no snapshot never defers (unit-pinned too).
    assert!(!port::reserve_defers(None, RECORDED_RESERVE));
    assert!(!port::reserve_defers_next_open(None, 0, RECORDED_RESERVE));
    assert!(!port::reserve_defers_next_open(
        None,
        u64::MAX,
        RECORDED_RESERVE
    ));
}

#[test]
fn live_limits_match_raw_getrlimit() {
    let (soft, hard) = raw_nofile_limits();
    assert_eq!(
        port::read_nofile_limits().expect("limits read"),
        (soft, hard)
    );
    assert!(soft > 0, "soft {soft}");
}

#[test]
fn live_raise_matches_direct_limit_reads() {
    let _guard = RLIMIT_MUTEX.lock().unwrap();
    let (soft_before, hard_before) = raw_nofile_limits();
    let outcome = port::raise_nofile_soft_to_hard();
    let (soft_after, hard_after) = raw_nofile_limits();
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
    // live soft limit afterwards.
    let budget = port::raise_nofile().expect("budget raise succeeds");
    let (soft_now, _) = raw_nofile_limits();
    assert_eq!(budget as u64, soft_now.min(usize::MAX as u64));
    assert!(budget as u64 >= soft_before.min(usize::MAX as u64));
}

#[test]
fn tick_sample_matches_direct_reads() {
    let _guard = RLIMIT_MUTEX.lock().unwrap();
    let dir = ScratchDir::with_files("sample", &["0", "1", "2"]);
    let tick = port::FdReserveTick::sample_in(&dir.path).expect("port snapshots");
    // No concurrent raise can land under the mutex: the sample's soft
    // limit is the live one, and the count is the fixture's 3. Both are
    // observed through judgments at computed boundary reserves (fields
    // are private).
    let (soft, _) = raw_nofile_limits();
    let headroom = soft.saturating_sub(3);
    for reserve in [
        0,
        1,
        2,
        3,
        127,
        128,
        129,
        1024,
        u64::MAX,
        headroom,
        headroom.saturating_add(1),
        headroom.saturating_sub(1),
    ] {
        let expected = port::fd_reserve_breached(3, soft, reserve);
        assert_eq!(tick.breached(reserve), expected, "reserve={reserve}");
        assert_eq!(
            port::reserve_defers(Some(&tick), reserve),
            expected,
            "reserve={reserve}"
        );
        for scan_opens in [0, 5] {
            assert_eq!(
                port::reserve_defers_next_open(Some(&tick), scan_opens, reserve),
                port::fd_reserve_breached(
                    3u64.saturating_add(tick.opened())
                        .saturating_add(scan_opens)
                        .saturating_add(1),
                    soft,
                    reserve
                ),
                "reserve={reserve} scan_opens={scan_opens}"
            );
        }
    }
    assert_eq!(tick.opened(), 0);
    let missing = ScratchDir::missing_path("sample");
    assert!(port::FdReserveTick::sample_in(&missing).is_none());
}
