//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::userns` against the CURRENT
//! in-tree implementation at base `85a4fb307`, called live through the
//! test-only dev-dependency (`pub mod userns`). (The `user:[<inode>]`
//! link grammar belongs to `scopekit-procfs` and is not tested here.)
//! No frozen copies remain.

use scopekit_hostenv::userns as port;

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
