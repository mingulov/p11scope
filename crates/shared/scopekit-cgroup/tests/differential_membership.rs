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

use scopekit_cgroup::membership::{
    CgroupMembership, ParseReason, parse_cgroup_membership, parse_container_id,
    shared_container_index, validate_path,
};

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

#[test]
fn shared_path_validation_keeps_the_existing_application_input_shape() {
    assert_eq!(
        validate_path(b"/user.slice/user@1000.service/app.slice"),
        Ok(vec![
            b"user.slice".as_slice(),
            b"user@1000.service",
            b"app.slice"
        ])
    );
    assert_eq!(validate_path(b"/a//b"), Err(ParseReason::Malformed));
    assert_eq!(validate_path(b"/a/../b"), Err(ParseReason::Malformed));
    assert_eq!(
        validate_path(b"/a/child\\xQ0.scope"),
        Err(ParseReason::MalformedEscape)
    );
    assert_eq!(
        validate_path(b"/a/child\\x20.scope"),
        Ok(vec![b"a".as_slice(), b"child\\x20.scope"])
    );
}

#[test]
fn shared_container_position_does_not_confuse_labels_with_matching_ids() {
    let uppercase = "AB".repeat(32);
    let id = parse_container_id(uppercase.as_bytes()).expect("full ASCII ID");
    assert_eq!(id.as_str(), "ab".repeat(32));
    assert_eq!(parse_container_id(&uppercase.as_bytes()[..63]), None);

    let path = format!("docker/{uppercase}/libpod-{uppercase}.scope/workload-{uppercase}.service");
    let parsed = parse_cgroup_membership(format!("0::/{path}\n").as_bytes());
    let hint = parsed.container.expect("known Docker hint");
    assert_eq!(hint.id, id);
    assert_eq!(shared_container_index(&path, hint), Some(1));
    assert_eq!(
        shared_container_index(&format!("libpod-{uppercase}.scope"), hint),
        None
    );
    assert_eq!(
        shared_container_index(&format!("docker/{uppercase}/docker/{uppercase}"), hint),
        Some(3)
    );
}
