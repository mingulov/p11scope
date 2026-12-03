//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::caps` against the CURRENT
//! in-tree implementation at base `85a4fb307`.
//!
//! Bit numbers are recorded from in-tree `pub(crate)` constants by
//! `scripts/record-parity.sh` (`tests/data/caps-bits.txt`); the
//! effective-set read is compared live against the in-tree `pub`
//! function through the test-only dev-dependency. `drop_to_keep` and
//! `read_sets_via_capget` are `pub(crate)` and live, so their evidence
//! is recorded fork-child behavior (`tests/data/caps-live.txt`): keep
//! mask to resulting four-set state for the drop (degradation explicitly
//! typed: unprivileged starts observe only the no-op), and capget-vs-`/proc`
//! agreement snapshots for the read, each re-verified live on the port.
//! (`CapEff` parsing belongs to `scopekit-procfs` and is not tested
//! here.) No frozen copies remain.

use scopekit_hostenv::caps as port;

#[path = "support/mod.rs"]
mod support;

use support::{field, fields, lines, parse_u32, parse_u64, split_case};

#[test]
fn bit_numbers_match_recorded_in_tree_consts() {
    let mut seen = 0;
    for line in lines("caps-bits.txt") {
        let (tag, name, out) = split_case(&line);
        assert_eq!(tag, "BIT");
        seen += 1;
        let expected = parse_u32(out);
        let actual = match name {
            "CAP_CHOWN_BIT" => port::CAP_CHOWN_BIT,
            "CAP_DAC_OVERRIDE_BIT" => port::CAP_DAC_OVERRIDE_BIT,
            "CAP_DAC_READ_SEARCH_BIT" => port::CAP_DAC_READ_SEARCH_BIT,
            "CAP_FOWNER_BIT" => port::CAP_FOWNER_BIT,
            "CAP_KILL_BIT" => port::CAP_KILL_BIT,
            "CAP_SETGID_BIT" => port::CAP_SETGID_BIT,
            "CAP_SETUID_BIT" => port::CAP_SETUID_BIT,
            "CAP_SYS_PTRACE_BIT" => port::CAP_SYS_PTRACE_BIT,
            "CAP_SYS_ADMIN_BIT" => port::CAP_SYS_ADMIN_BIT,
            "CAP_PERFMON_BIT" => port::CAP_PERFMON_BIT,
            "CAP_BPF_BIT" => port::CAP_BPF_BIT,
            "CAP_CHECKPOINT_RESTORE_BIT" => port::CAP_CHECKPOINT_RESTORE_BIT,
            _ => panic!("unknown recorded bit: {name}"),
        };
        assert_eq!(actual, expected, "bit {name}");
    }
    assert_eq!(seen, 12, "all recorded bits replay");
}

#[test]
fn live_read_matches_in_tree_and_kernel() {
    // Port and CURRENT in-tree function read the same live file in the
    // same process: must agree exactly.
    assert_eq!(p11scope::caps::read_effective(), port::read_effective());
    // The `capget` join cross-checked against the kernel file read: both
    // report the same live effective set.
    let via_capget = port::read_sets_via_capget().map(|sets| sets.effective).ok();
    assert_eq!(via_capget, port::read_effective(), "capget and /proc agree");
    // The full sets are self-consistent: effective inside permitted.
    if let Ok(sets) = port::read_sets_via_capget() {
        assert_eq!(sets.effective & !sets.permitted, 0);
    }
}

fn read_child_sets(pid: u32) -> Option<(u64, u64, u64, u64)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let at = |label: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(label))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
    };
    Some((
        at("CapEff:")?,
        at("CapPrm:")?,
        at("CapInh:")?,
        at("CapAmb:")?,
    ))
}

fn parse_sets(s: &str) -> (u64, u64, u64, u64) {
    let parts: Vec<&str> = s.split(',').collect();
    assert_eq!(parts.len(), 4, "quad set");
    (
        parse_u64(parts[0]),
        parse_u64(parts[1]),
        parse_u64(parts[2]),
        parse_u64(parts[3]),
    )
}

/// Runs the port's drop in a fork child and polls the child's own
/// `/proc/<pid>/status` until all four sets reach `expect` (200 polls
/// × 5 ms). Returns the last observed quadruple. The child must still
/// be alive (spinning) at kill time: a zombie's `/proc` entry stays
/// readable with its pre-drop sets, which would equal a degraded
/// expectation and hide an erroring drop, so `waitpid` must report
/// the SIGKILL, never an early `_exit(41)`.
fn child_sets_after_drop(
    keep: u64,
    expect: (u64, u64, u64, u64),
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    // SAFETY: the child runs only the syscall-only drop, then spins on
    // `usleep` until killed; it `_exit`s on every path.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        let outcome = port::drop_to_keep(keep);
        unsafe {
            if outcome.is_err() {
                libc::_exit(41);
            }
            for _ in 0..200 {
                libc::usleep(100_000);
            }
            libc::_exit(42);
        }
    }
    let child = child as u32;
    let mut observed = (None, None, None, None);
    for _ in 0..200 {
        std::thread::sleep(std::time::Duration::from_millis(5));
        let Ok(status) = std::fs::read_to_string(format!("/proc/{child}/status")) else {
            break;
        };
        let at = |label: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(label))
                .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        };
        observed = (at("CapEff:"), at("CapPrm:"), at("CapInh:"), at("CapAmb:"));
        if observed
            == (
                Some(expect.0),
                Some(expect.1),
                Some(expect.2),
                Some(expect.3),
            )
        {
            break;
        }
    }
    unsafe {
        libc::kill(child as i32, libc::SIGKILL);
    }
    let mut status = 0;
    unsafe {
        libc::waitpid(child as i32, &mut status, 0);
    }
    let signalled = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL;
    assert!(
        signalled,
        "drop child survived until SIGKILL (status {status:#x})"
    );
    observed
}

#[test]
fn recorded_drop_matches() {
    let mut seen = 0;
    let mut full = 0;
    for line in lines("caps-live.txt") {
        let (tag, input, out) = split_case(&line);
        if tag != "DROP" {
            continue;
        }
        seen += 1;
        let inputs = fields(input);
        let outputs = fields(out);
        let keep = parse_u64(field(&inputs, "keep"));
        let start = parse_sets(field(&inputs, "start"));
        let expected = parse_sets(field(&outputs, "end"));
        let degraded = field(&outputs, "degraded") == "1";
        if !degraded {
            full += 1;
        }
        // The replay is only valid from the recorded start state: a
        // drifted environment fails loudly (re-record there) instead of
        // comparing incomparable states.
        let now = read_child_sets(std::process::id()).expect("own status parses");
        assert_eq!(
            now, start,
            "keep={keep:#x}: test host starts at {start:?}, recorded {now:?}; re-record on this host class"
        );
        let observed = child_sets_after_drop(keep, expected);
        assert_eq!(
            observed,
            (
                Some(expected.0),
                Some(expected.1),
                Some(expected.2),
                Some(expected.3)
            ),
            "keep={keep:#x} degraded={degraded}"
        );
        if degraded {
            // Degraded cases (nothing held) still pin the no-op: the end
            // must equal the start, and the drop must not error.
            assert_eq!(expected, start, "degraded case is a no-op");
        }
    }
    assert!(seen >= 20, "all recorded DROP cases replay: {seen}");
    // The degraded/full split is reported, not asserted: unprivileged
    // hosts observe nothing but the no-op, privileged hosts the full
    // shed. Either way every case above compared exactly.
    eprintln!("drop replay: {full} full-observation cases of {seen}");
}

#[test]
fn recorded_read_relationships_match() {
    // The recording pins in-tree capget-vs-/proc agreement snapshots;
    // the port must show the same relationships live. Same-process
    // comparison is impossible (`pub(crate)`), so agreement-with-kernel
    // on both sides, plus the unit-pinned join, is the parity chain.
    let mut seen = 0;
    for line in lines("caps-live.txt") {
        let (tag, _, out) = split_case(&line);
        if tag != "READ" {
            continue;
        }
        seen += 1;
        let outputs = fields(out);
        let (eff, prm, _inh, proc) = (
            parse_u64(field(&outputs, "eff")),
            parse_u64(field(&outputs, "prm")),
            parse_u64(field(&outputs, "inh")),
            parse_u64(field(&outputs, "proc")),
        );
        assert_eq!(eff, proc, "recorded in-tree capget agreed with /proc");
        assert_eq!(eff & !prm, 0, "recorded sets consistent");
        let live = port::read_sets_via_capget().expect("capget succeeds");
        assert_eq!(
            Some(live.effective),
            port::read_effective(),
            "port capget agrees with /proc"
        );
        assert_eq!(live.effective & !live.permitted, 0, "port sets consistent");
    }
    assert_eq!(seen, 5, "all recorded READ cases replay");
}
