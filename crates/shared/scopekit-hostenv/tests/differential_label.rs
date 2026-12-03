//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::label` against the CURRENT
//! in-tree implementation at base `85a4fb307`.
//!
//! The pure `pub(crate)` parsers cannot be called from outside the
//! product crate, so their expected outputs are RECORDED from in-tree
//! code by `scripts/record-parity.sh` (`tests/data/label.txt`); these
//! tests replay the same inputs and assert identical results. The live
//! label read is checked directly against the attr files. No frozen
//! copies remain.

use scopekit_hostenv::label as port;

#[path = "support/mod.rs"]
mod support;

use support::{bytes_to_string, lines, parse_bool01, parse_opt_bytes, split_case};

#[test]
fn recorded_parse_matches() {
    let mut seen = 0;
    for line in lines("label.txt") {
        let (tag, input, out) = split_case(&line);
        if tag != "LABEL" {
            continue;
        }
        seen += 1;
        let text = bytes_to_string(&support::parse_bytes(input));
        let expected = parse_opt_bytes(out).map(|bytes| bytes_to_string(&bytes));
        assert_eq!(port::parse_label(&text), expected, "text={text:?}");
    }
    assert!(seen >= 6000, "all recorded LABEL cases replay: {seen}");
}

#[test]
fn recorded_unconfined_matches() {
    let mut seen = 0;
    for line in lines("label.txt") {
        let (tag, input, out) = split_case(&line);
        if tag != "UNCONF" {
            continue;
        }
        seen += 1;
        let label = bytes_to_string(&support::parse_bytes(input));
        assert_eq!(
            port::is_unconfined(&label),
            parse_bool01(out),
            "label={label:?}"
        );
    }
    assert!(seen >= 2000, "all recorded UNCONF cases replay: {seen}");
}

#[test]
fn live_own_label_matches_direct_reads() {
    // This pins file choice + precedence only; the parse itself is
    // proven by the recorded replay above, so using it here as the
    // comparison function is not circular.
    let direct = std::fs::read_to_string("/proc/self/attr/apparmor/current")
        .or_else(|_| std::fs::read_to_string("/proc/self/attr/current"))
        .ok()
        .and_then(|text| port::parse_label(&text));
    assert_eq!(port::own_label(), direct);
    // The AppArmor file wins over the generic one when both exist; either
    // way the outcome is one of the two files' parses, never a mix.
    let apparmor = std::fs::read_to_string("/proc/self/attr/apparmor/current")
        .ok()
        .and_then(|text| port::parse_label(&text));
    if apparmor.is_some() {
        assert_eq!(port::own_label(), apparmor);
    }
}
