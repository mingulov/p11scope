//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live comparison against the application owners; the shared crate
//! can run its independent recorded corpus without a reverse dependency.

mod caps {
    use scopekit_hostenv::caps as port;

    #[test]
    fn live_read_matches_in_tree_and_kernel() {
        // Port and CURRENT in-tree function read the same live file in the
        // same process: must agree exactly.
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
}

mod userns {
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

    #[test]
    fn live_query_matches_singleton() {
        // Same process, same instant, no corpus: the port's read plus the
        // in-tree grammar plus the port's verdict must equal the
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
        let actual = port::classify_outcome(match parsed {
            Some(inode) => port::UserNsLinkOutcome::Parsed(inode),
            None => port::UserNsLinkOutcome::Malformed {
                escaped_link: &link,
            },
        });
        let intree = p11scope::userns::observer();
        assert_eq!(format!("{actual:?}"), format!("{intree:?}"));
        assert_eq!(actual.as_bool(), p11scope::userns::in_init_user_ns());
    }
}
