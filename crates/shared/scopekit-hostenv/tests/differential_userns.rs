//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::userns` against frozen copies
//! of the in-tree logic at base `85a4fb307`.
//!
//! Each `oracle::` item is a verbatim copy of the in-tree source (only
//! the path is noted); the tests run the oracle and the crate on the
//! same inputs — transcribed in-tree unit-test vectors plus generated
//! hostile links — and assert identical results.

use scopekit_hostenv::userns as port;

// ---------------------------------------------------------------------------
// Frozen oracles (verbatim in-tree logic at 85a4fb307).
// ---------------------------------------------------------------------------

mod oracle {
    // src/userns.rs:25
    pub const INIT_USER_NS_INODE: u64 = 0xEFFF_FFFD;

    // src/userns.rs:49
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ObserverUserNs {
        Initial,
        Nested,
        Unknown(String),
    }

    impl ObserverUserNs {
        // src/userns.rs:61
        pub fn label(&self) -> &'static str {
            match self {
                Self::Initial => "initial",
                Self::Nested => "non-initial",
                Self::Unknown(_) => "unknown",
            }
        }

        // src/userns.rs:71
        pub fn as_bool(&self) -> Option<bool> {
            match self {
                Self::Initial => Some(true),
                Self::Nested => Some(false),
                Self::Unknown(_) => None,
            }
        }

        // src/userns.rs:81
        pub fn is_nested_proven(&self) -> bool {
            matches!(self, Self::Nested)
        }
    }

    // src/userns.rs:107
    pub fn parse_user_ns_link(link: &str) -> Option<u64> {
        let digits = link.strip_prefix("user:[")?.strip_suffix(']')?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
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

// ---------------------------------------------------------------------------
// Differential tests.
// ---------------------------------------------------------------------------

#[test]
fn init_inode_matches_the_oracle() {
    assert_eq!(oracle::INIT_USER_NS_INODE, port::INIT_USER_NS_INODE);
    assert_eq!(port::INIT_USER_NS_INODE, 0xEFFF_FFFD);
    assert_eq!(port::INIT_USER_NS_INODE, 4026531837);
}

#[test]
fn parse_matches_the_oracle_on_corpus() {
    // Transcribed vectors (userns.rs and uretprobe_hazard.rs tests).
    let corpus: &[(&str, Option<u64>)] = &[
        ("user:[4026531837]", Some(4026531837)),
        ("user:[4026532001]", Some(4026532001)),
        ("pid:[4026531837]", None),
        ("", None),
        ("user:[0]", Some(0)),
        ("user:[18446744073709551615]", Some(u64::MAX)),
        ("user:[99999999999999999999999]", None),
        ("user:", None),
        ("user:[", None),
        ("user:]", None),
        ("user:[]", None),
        ("user:[4026531837", None),
        ("user:4026531837]", None),
        ("user:[4026531837]x", None),
        ("xuser:[4026531837]", None),
        ("user:[ 4026531837]", None),
        ("user:[4026531837 ]", None),
        ("user:[+4026531837]", None),
        ("user:[-1]", None),
        ("user:[0x10]", None),
        ("user:[１２３]", None),
        ("user:[4 026531837]", None),
        ("user:[\t4026531837]", None),
        ("user:[4026531837\n]", None),
        ("USER:[4026531837]", None),
        ("user:[4026531837]]", None),
        ("[[user:[4026531837]]", None),
    ];
    for (link, expected) in corpus {
        assert_eq!(oracle::parse_user_ns_link(link), *expected, "{link:?}");
        assert_eq!(port::parse_user_ns_link(link), *expected, "{link:?}");
    }
}

#[test]
fn parse_matches_the_oracle_on_generated() {
    let mut rng = Rng(0x05e8_0001);
    const PIECES: &[&str] = &[
        "user:[",
        "pid:[",
        "user:",
        "user",
        "[",
        "]",
        "[]",
        "0",
        "1",
        "9",
        "4026531837",
        "99999999999999999999999",
        "+",
        "-",
        " ",
        "\t",
        "x",
        ":",
        "１",
        "\n",
    ];
    for round in 0..6000 {
        let mut link = String::new();
        let pieces = 1 + rng.below(5) as usize;
        for _ in 0..pieces {
            link.push_str(PIECES[rng.below(PIECES.len() as u64) as usize]);
        }
        assert_eq!(
            oracle::parse_user_ns_link(&link),
            port::parse_user_ns_link(&link),
            "round={round} {link:?}"
        );
    }
}

#[test]
fn verdict_methods_match_the_oracle() {
    let cases: &[(oracle::ObserverUserNs, port::ObserverUserNs)] = &[
        (
            oracle::ObserverUserNs::Initial,
            port::ObserverUserNs::Initial,
        ),
        (oracle::ObserverUserNs::Nested, port::ObserverUserNs::Nested),
        (
            oracle::ObserverUserNs::Unknown(String::new()),
            port::ObserverUserNs::Unknown(String::new()),
        ),
        (
            oracle::ObserverUserNs::Unknown("/proc/self/ns/user:/x".to_string()),
            port::ObserverUserNs::Unknown("/proc/self/ns/user:/x".to_string()),
        ),
    ];
    for (oracle, port) in cases {
        assert_eq!(oracle.label(), port.label(), "{oracle:?}");
        assert_eq!(oracle.as_bool(), port.as_bool(), "{oracle:?}");
        assert_eq!(
            oracle.is_nested_proven(),
            port.is_nested_proven(),
            "{oracle:?}"
        );
    }
    // The unknown payload never affects the verdict, on either side.
    for payload in ["", "x", "user:[1]", "\u{0}control\u{7}"] {
        assert_eq!(
            oracle::ObserverUserNs::Unknown(payload.to_string()).as_bool(),
            port::ObserverUserNs::Unknown(payload.to_string()).as_bool(),
        );
        assert_eq!(
            oracle::ObserverUserNs::Unknown(payload.to_string()).label(),
            port::ObserverUserNs::Unknown(payload.to_string()).label(),
        );
    }
}

#[test]
fn live_link_classifies_through_both() {
    let link = std::fs::read_link("/proc/self/ns/user")
        .map(|link| link.to_string_lossy().into_owned())
        .expect("/proc/self/ns/user reads");
    let oracle = oracle::parse_user_ns_link(&link);
    let port = port::parse_user_ns_link(&link);
    assert_eq!(oracle, port);
    let inode = oracle.expect("the live link parses");
    // The inode comparison behind `classify` agrees on both constants.
    assert_eq!(
        oracle.map(|inode| inode == oracle::INIT_USER_NS_INODE),
        port.map(|inode| inode == port::INIT_USER_NS_INODE),
    );
    assert_ne!(inode, 0);
}
