//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential test: the ported membership parser against the recorded
//! oracle outcomes (`tests/corpus/membership.txt`, captured from the real
//! `parse_cgroup_membership` at base; see `ORACLE.md`).
//!
//! Every vector pins the expanded input length and hash (`ilen`, `isha`),
//! so the test proves it parsed the same bytes the oracle parsed —
//! including the 16 KiB boundary, row/component limits, and every
//! v1/hybrid refusal.

#[path = "support/codec.rs"]
mod codec;

use scopekit_cgroup::membership::{CgroupMembership, parse_cgroup_membership};

fn fmt_membership(membership: CgroupMembership) -> String {
    let container = membership.container.map_or("-".to_owned(), |hint| {
        format!("{}:{:?}", hint.id.as_str(), hint.runtime)
    });
    let pod = membership
        .pod
        .map_or("-".to_owned(), |hint| hint.uid.as_str().to_owned());
    let reason = membership
        .reason
        .map_or("-".to_owned(), |r| format!("{r:?}"));
    format!(
        "st={:?} rs={reason} ct={container} pod={pod}",
        membership.status
    )
}

#[test]
fn membership_corpus_replays_oracle_outcomes() {
    let text = include_str!("corpus/membership.txt");
    let mut replayed = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (input, recorded) = codec::split_line(line);
        let (case, pairs) = codec::parse_input(input, 'm');
        let bytes = codec::expand(codec::get(&pairs, "in"));
        let outcome = parse_cgroup_membership(&bytes);
        let fresh = format!(
            "{} ilen={} isha={}",
            fmt_membership(outcome),
            bytes.len(),
            codec::hash8(&bytes)
        );
        assert_eq!(fresh, recorded, "membership case {case}");
        replayed += 1;
    }
    assert_eq!(replayed, 59, "every corpus vector must replay");
}
