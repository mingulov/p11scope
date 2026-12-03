//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::caps` against frozen copies of
//! the in-tree logic at base `85a4fb307`.
//!
//! Each `oracle::` item is a verbatim copy of the in-tree source (only
//! the path is noted). The two in-tree `CapEff` parsers (`caps.rs` and
//! the `uretprobe_hazard.rs` duplicate) are both frozen and must agree
//! with each other and with the crate on the same inputs.

use scopekit_hostenv::caps as port;

// ---------------------------------------------------------------------------
// Frozen oracles (verbatim in-tree logic at 85a4fb307).
// ---------------------------------------------------------------------------

mod oracle {
    use std::io;

    // src/caps.rs:325
    pub fn caps_parse_cap_eff(status: &str) -> Option<u64> {
        let hex = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))?;
        u64::from_str_radix(hex.trim(), 16).ok()
    }

    // src/uretprobe_hazard.rs:649
    pub fn uretprobe_parse_cap_eff(status: &str) -> Option<u64> {
        let hex = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))?;
        u64::from_str_radix(hex.trim(), 16).ok()
    }

    // src/caps.rs:320
    pub fn read_effective() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        caps_parse_cap_eff(&status)
    }

    // src/caps.rs bit constants (17-49).
    pub const BITS: [(u32, &str); 13] = [
        (0, "CAP_CHOWN"),
        (1, "CAP_DAC_OVERRIDE"),
        (2, "CAP_DAC_READ_SEARCH"),
        (3, "CAP_FOWNER"),
        (5, "CAP_KILL"),
        (6, "CAP_SETGID"),
        (7, "CAP_SETUID"),
        (19, "CAP_SYS_PTRACE"),
        (21, "CAP_SYS_ADMIN"),
        (38, "CAP_PERFMON"),
        (39, "CAP_BPF"),
        (40, "CAP_CHECKPOINT_RESTORE"),
        // Sentinel: the table length itself is pinned below.
        (u32::MAX, ""),
    ];

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    // src/caps.rs:278 (effective set only; the join is the pinned logic).
    pub fn read_effective_via_capget() -> io::Result<u64> {
        let mut header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let mut data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((data[0].effective as u64) | ((data[1].effective as u64) << 32))
    }

    // src/caps.rs:392
    pub fn drop_to_keep(keep: u64) -> io::Result<()> {
        let mut header = CapHeader {
            version: 0x2008_0522,
            pid: 0,
        };
        let mut current = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        if unsafe { libc::syscall(libc::SYS_capget, &mut header, current.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let half = |word: CapData, shift: u32| {
            let keep_half = (keep >> shift) as u32;
            let permitted = word.permitted & keep_half;
            CapData {
                effective: word.effective & permitted,
                permitted,
                inheritable: word.inheritable & keep_half,
            }
        };
        let masked = [half(current[0], 0), half(current[1], 32)];
        if unsafe { libc::syscall(libc::SYS_capset, &mut header, masked.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

/// Deterministic xorshift64 (no dependencies).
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
}

fn assert_all_three_agree(status: &str, context: &str) {
    let caps = oracle::caps_parse_cap_eff(status);
    let uretprobe = oracle::uretprobe_parse_cap_eff(status);
    let port = port::parse_cap_eff(status);
    assert_eq!(caps, uretprobe, "{context}: the in-tree parsers agree");
    assert_eq!(caps, port, "{context}: {status:?}");
}

/// Runs `action` (syscalls only) in a fork child and polls the child's
/// own `/proc/<pid>/status` until (`CapEff`, `CapPrm`, `CapInh`,
/// `CapAmb`) reaches `expect`. Returns the last observed quadruple.
/// Bounded: 200 polls × 5 ms.
fn child_cap_sets_after(
    expect: (u64, u64, u64, u64),
    action: impl FnOnce() -> std::io::Result<()>,
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        let outcome = action();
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
    let status_path = format!("/proc/{child}/status");
    let mut observed = (None, None, None, None);
    for _ in 0..200 {
        std::thread::sleep(std::time::Duration::from_millis(5));
        let Ok(status) = std::fs::read_to_string(&status_path) else {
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
    observed
}

// ---------------------------------------------------------------------------
// Differential tests.
// ---------------------------------------------------------------------------

#[test]
fn bit_numbers_match_the_frozen_table() {
    let port_bits = [
        (port::CAP_CHOWN_BIT, "CAP_CHOWN"),
        (port::CAP_DAC_OVERRIDE_BIT, "CAP_DAC_OVERRIDE"),
        (port::CAP_DAC_READ_SEARCH_BIT, "CAP_DAC_READ_SEARCH"),
        (port::CAP_FOWNER_BIT, "CAP_FOWNER"),
        (port::CAP_KILL_BIT, "CAP_KILL"),
        (port::CAP_SETGID_BIT, "CAP_SETGID"),
        (port::CAP_SETUID_BIT, "CAP_SETUID"),
        (port::CAP_SYS_PTRACE_BIT, "CAP_SYS_PTRACE"),
        (port::CAP_SYS_ADMIN_BIT, "CAP_SYS_ADMIN"),
        (port::CAP_PERFMON_BIT, "CAP_PERFMON"),
        (port::CAP_BPF_BIT, "CAP_BPF"),
        (port::CAP_CHECKPOINT_RESTORE_BIT, "CAP_CHECKPOINT_RESTORE"),
    ];
    assert_eq!(oracle::BITS.len(), port_bits.len() + 1, "frozen length");
    for (index, (bit, name)) in port_bits.iter().enumerate() {
        assert_eq!(&oracle::BITS[index], &(*bit, *name), "bit {name}");
    }
}

#[test]
fn parse_matches_both_oracles_on_corpus() {
    let corpus = [
        // Healthy shapes.
        "Name:\tx\nCapEff:\t0000000000200000\n",
        "CapEff: 0\n",
        "CapEff:\tffffffffffffffff\n",
        "CapEff:  00000000A0000000  \n",
        "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000001\nCapBnd:\t0000000000000001\n",
        // First CapEff line wins.
        "CapEff:\t0000000000200000\nCapEff:\tffffffffffffffff\n",
        "CapEff:\tzz\nCapEff:\t1\n",
        // Malformed.
        "",
        "Name:\tx\n",
        "CapEff:\tzz\n",
        "CapEff:\n",
        "CapEff:\t\n",
        "CapEff: -1\n",
        "CapEff: 0x10\n",
        "CapEff: 1ffffffffffffffff\n",
        "CapEff:\tfffffffffffffffff\n",
        // Prefix traps: a longer label must not read.
        "CapEffective:\t1\n",
        "CapEffX:\t1\n",
        "XCapEff:\t1\n",
        "capeff:\t1\n",
        "CAPEFF:\t1\n",
        // Whitespace-only and control-heavy lines.
        "CapEff:\t \n",
        "\n\nCapEff:\t2\n\n",
        "CapEff:\t1\t\n",
    ];
    for (index, status) in corpus.iter().enumerate() {
        assert_all_three_agree(status, &format!("corpus {index}"));
    }
}

#[test]
fn parse_matches_both_oracles_on_generated() {
    let mut rng = Rng(0xca95_0001);
    const PIECES: &[&str] = &[
        "CapEff:",
        "CapEff",
        "CapInh:",
        "CapPrm:",
        "CapAmb:",
        "CapBnd:",
        "CapEffective:",
        "capeff:",
        "0",
        "1",
        "a",
        "F",
        "zz",
        "ffffffffffffffff",
        "1ffffffffffffffff",
        "-1",
        "0x10",
        " ",
        "\t",
        "  ",
        "\n",
        "Name:\tx",
        ":",
        "[]",
    ];
    for round in 0..4000 {
        let mut status = String::new();
        let pieces = 1 + rng.below(6) as usize;
        for _ in 0..pieces {
            status.push_str(PIECES[rng.below(PIECES.len() as u64) as usize]);
        }
        assert_all_three_agree(&status, &format!("generated {round}"));
    }
}

#[test]
fn live_reads_match_oracle_and_kernel() {
    // Oracle and port read the same live file.
    assert_eq!(oracle::read_effective(), port::read_effective());
    // Both agree with a direct read.
    let status = std::fs::read_to_string("/proc/self/status").expect("status reads");
    let direct = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok());
    assert_eq!(port::read_effective(), direct);
    // The capget join matches /proc on the effective set, both sides.
    let oracle_capget = oracle::read_effective_via_capget().ok();
    let port_capget = port::read_sets_via_capget().map(|sets| sets.effective).ok();
    assert_eq!(oracle_capget, port_capget);
    assert_eq!(port_capget, direct, "capget and /proc agree");
    // The full sets are self-consistent: effective inside permitted.
    if let Ok(sets) = port::read_sets_via_capget() {
        assert_eq!(sets.effective & !sets.permitted, 0);
    }
}

#[test]
fn drop_matches_the_oracle_in_fork_children() {
    let parent_before = port::read_effective();
    // Drop to zero: both reach zero in every set.
    let oracle = child_cap_sets_after((0, 0, 0, 0), || oracle::drop_to_keep(0));
    assert_eq!(
        oracle,
        (Some(0), Some(0), Some(0), Some(0)),
        "oracle zeroes the child"
    );
    let port = child_cap_sets_after((0, 0, 0, 0), || port::drop_to_keep(0));
    assert_eq!(
        port,
        (Some(0), Some(0), Some(0), Some(0)),
        "port zeroes the child"
    );
    assert_eq!(oracle, port);
    // Drop to the full mask: both keep the child whole.
    let child = port::read_sets_via_capget().expect("capget succeeds");
    let whole = (child.effective, child.permitted, child.inheritable, 0);
    let oracle = child_cap_sets_after(whole, || oracle::drop_to_keep(u64::MAX));
    let port = child_cap_sets_after(whole, || port::drop_to_keep(u64::MAX));
    assert_eq!(
        oracle,
        (
            Some(child.effective),
            Some(child.permitted),
            Some(child.inheritable),
            Some(0)
        )
    );
    assert_eq!(
        port,
        (
            Some(child.effective),
            Some(child.permitted),
            Some(child.inheritable),
            Some(0)
        )
    );
    assert_eq!(
        port::read_effective(),
        parent_before,
        "the parent keeps its sets"
    );
}
