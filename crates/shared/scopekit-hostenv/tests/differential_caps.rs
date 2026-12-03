//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::caps` against the CURRENT
//! in-tree implementation at base `85a4fb307`.
//!
//! Bit numbers are recorded from in-tree `pub(crate)` constants by
//! `scripts/record-parity.sh` (`tests/data/caps-bits.txt`); the
//! effective-set read is compared live against the in-tree `pub`
//! function through the test-only dev-dependency; the `capget` join is
//! cross-checked live against the in-tree read. `drop_to_keep` is
//! covered by the fork-child end-state unit tests (same assertions as
//! the in-tree fork tests); no static oracle exists for live syscalls.
//! (`CapEff` parsing belongs to `scopekit-procfs` and is not tested
//! here.) No frozen copies remain.

use scopekit_hostenv::caps as port;

#[path = "support/mod.rs"]
mod support;

use support::{lines, parse_u32, split_case};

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
    // same process: must agree exactly (this also covers the inline
    // `CapEff` read inside `read_effective` on the live status).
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
