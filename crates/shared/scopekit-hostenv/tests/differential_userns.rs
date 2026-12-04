//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::userns` against the CURRENT
//! in-tree implementation at base `85a4fb307`, called live through the
//! test-only dev-dependency (`pub mod userns`) and replayed from
//! `tests/data/userns.txt` recorded by `scripts/record-parity.sh`.
//! (The `user:[<inode>]` link grammar belongs to `scopekit-procfs` and
//! is not tested here; the port takes the parse outcome as input.)
//! No frozen copies remain.

use scopekit_hostenv::userns as port;

#[path = "support/mod.rs"]
mod support;

use support::{
    bytes_to_string, field, fields, lines, parse_bytes, parse_i32, parse_u64, split_case,
};

#[test]
fn init_inode_matches_in_tree() {
    assert_eq!(
        p11scope::userns::INIT_USER_NS_INODE,
        port::INIT_USER_NS_INODE
    );
    assert_eq!(port::INIT_USER_NS_INODE, 0xEFFF_FFFD);
    assert_eq!(port::INIT_USER_NS_INODE, 4026531837);
}

#[test]
fn verdict_methods_match_in_tree() {
    // Same inputs on both sides; Debug renderings compare the enums
    // across the crate boundary.
    let cases: &[(p11scope::userns::ObserverUserNs, port::ObserverUserNs)] = &[
        (
            p11scope::userns::ObserverUserNs::Initial,
            port::ObserverUserNs::Initial,
        ),
        (
            p11scope::userns::ObserverUserNs::Nested,
            port::ObserverUserNs::Nested,
        ),
        (
            p11scope::userns::ObserverUserNs::Unknown(String::new()),
            port::ObserverUserNs::Unknown(String::new()),
        ),
        (
            p11scope::userns::ObserverUserNs::Unknown("/proc/self/ns/user:/x".to_string()),
            port::ObserverUserNs::Unknown("/proc/self/ns/user:/x".to_string()),
        ),
    ];
    for (intree, port) in cases {
        assert_eq!(format!("{intree:?}"), format!("{port:?}"));
        assert_eq!(intree.label(), port.label(), "{intree:?}");
        assert_eq!(intree.as_bool(), port.as_bool(), "{intree:?}");
        assert_eq!(
            intree.is_nested_proven(),
            port.is_nested_proven(),
            "{intree:?}"
        );
    }
    // The unknown payload never affects the verdict, on either side.
    for payload in ["", "x", "user:[1]", "\u{0}control\u{7}"] {
        assert_eq!(
            p11scope::userns::ObserverUserNs::Unknown(payload.to_string()).as_bool(),
            port::ObserverUserNs::Unknown(payload.to_string()).as_bool(),
        );
        assert_eq!(
            p11scope::userns::ObserverUserNs::Unknown(payload.to_string()).label(),
            port::ObserverUserNs::Unknown(payload.to_string()).label(),
        );
    }
}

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

#[test]
fn live_query_matches_singleton() {
    // Same process, same instant, no corpus: the port's read plus the
    // in-tree grammar (dev-dep) plus the port's verdict must equal the
    // in-tree cached singleton exactly. The live link is kernel-shaped
    // (`user:[N]`, control-free), so the escaped form is the link
    // itself — asserted, not assumed.
    let link = port::read_own_userns_link().expect("own link reads");
    let raw = std::fs::read_link("/proc/self/ns/user")
        .map(|link| link.to_string_lossy().into_owned())
        .expect("kernel link reads");
    assert_eq!(link, raw, "port read is the kernel link");
    assert!(
        !link.chars().any(char::is_control),
        "live link escapes to itself: {link:?}"
    );
    let parsed = p11scope::userns::parse_user_ns_link(&link);
    let actual = replay(parsed, &link);
    let intree = p11scope::userns::observer();
    assert_eq!(format!("{actual:?}"), format!("{intree:?}"));
    assert_eq!(actual.as_bool(), p11scope::userns::in_init_user_ns());
}
