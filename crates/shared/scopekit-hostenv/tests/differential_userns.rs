//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::userns` against the CURRENT
//! in-tree implementation at base `85a4fb307`, replayed from
//! `tests/data/userns.txt` recorded by `scripts/record-parity.sh`.
//! Live comparison stays in the application integration target.
//! (The `user:[<inode>]` link grammar belongs to `scopekit-procfs` and
//! is not tested here; the port takes the parse outcome as input.)
//! No frozen copies remain.

use scopekit_hostenv::userns as port;

#[path = "support/mod.rs"]
mod support;

use support::{
    bytes_to_string, field, fields, lines, parse_bytes, parse_i32, parse_u64, split_case,
};

fn parse_opt_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        "none" => None,
        other => panic!("bool bit: {other:?}"),
    }
}

fn replay(parsed: Option<u64>, escaped: &str) -> port::ObserverUserNs {
    match parsed {
        Some(inode) => port::classify_outcome(port::UserNsLinkOutcome::Parsed(inode)),
        None => port::classify_outcome(port::UserNsLinkOutcome::Malformed {
            escaped_link: escaped,
        }),
    }
}

#[test]
fn recorded_classify_matches() {
    // Exact typed equality: the port's verdict `Debug` and `as_bool`
    // must equal the in-tree `classify` verdict recorded from the same
    // (parsed, escaped) outcome — initial, nested, malformed (plain and
    // hostile), and unreadable.
    let mut seen_userns = 0;
    let mut seen_unreadable = 0;
    for line in lines("userns.txt") {
        let (tag, input, out) = split_case(&line);
        if tag == "USERNS" {
            seen_userns += 1;
            let inputs = fields(input);
            let outputs = fields(out);
            let parsed = match field(&inputs, "parsed") {
                "none" => None,
                n => Some(parse_u64(n)),
            };
            let escaped = bytes_to_string(&parse_bytes(field(&inputs, "escaped")));
            let actual = replay(parsed, &escaped);
            let expected = bytes_to_string(&parse_bytes(field(&outputs, "verdict")));
            assert_eq!(format!("{actual:?}"), expected, "line {line:?}");
            assert_eq!(
                actual.as_bool(),
                parse_opt_bool(field(&outputs, "bool")),
                "line {line:?}"
            );
        } else if tag == "UNREADABLE" {
            seen_unreadable += 1;
            let inputs = fields(input);
            let outputs = fields(out);
            let errno = parse_i32(field(&inputs, "errno"));
            let actual = port::classify_outcome(port::UserNsLinkOutcome::Unreadable(
                std::io::Error::from_raw_os_error(errno),
            ));
            let expected = bytes_to_string(&parse_bytes(field(&outputs, "verdict")));
            assert_eq!(format!("{actual:?}"), expected, "errno {errno}");
            assert_eq!(actual.as_bool(), None, "errno {errno}");
        }
    }
    assert_eq!(seen_userns, 30, "all USERNS cases replay");
    assert_eq!(seen_unreadable, 4, "all UNREADABLE cases replay");
}

#[test]
fn recorded_singleton_stable_and_agrees() {
    // The cached-query contract: the in-tree singleton is stable across
    // reads, and the port's pure classification of the same outcome
    // agrees with the cached verdict exactly.
    let mut seen = 0;
    for line in lines("userns.txt") {
        let (tag, input, out) = split_case(&line);
        if tag != "OBSERVER" {
            continue;
        }
        seen += 1;
        let inputs = fields(input);
        let outputs = fields(out);
        let obs1 = bytes_to_string(&parse_bytes(field(&outputs, "obs1")));
        let obs2 = bytes_to_string(&parse_bytes(field(&outputs, "obs2")));
        assert_eq!(obs1, obs2, "singleton stable across reads");
        assert_eq!(field(&outputs, "sameptr"), "1", "same allocation");
        let parsed = match field(&inputs, "parsed") {
            "none" => None,
            n => Some(parse_u64(n)),
        };
        let escaped = bytes_to_string(&parse_bytes(field(&inputs, "escaped")));
        let actual = replay(parsed, &escaped);
        assert_eq!(format!("{actual:?}"), obs1, "port agrees with cache");
        assert_eq!(
            actual.as_bool(),
            parse_opt_bool(field(&outputs, "ininit")),
            "query agrees with cache"
        );
    }
    assert_eq!(seen, 1, "the OBSERVER case replays");
}
