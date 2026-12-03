//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::userns` against frozen copies
//! of the in-tree logic at base `85a4fb307`.
//!
//! Each `oracle::` item is a verbatim copy of the in-tree source (only
//! the path is noted). (The `user:[<inode>]` link grammar belongs to
//! `scopekit-procfs` and is not tested here.)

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
