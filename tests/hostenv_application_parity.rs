//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live comparison against the application owners; the shared crate
//! can run its independent recorded corpus without a reverse dependency.

mod caps {
    #[test]
    fn live_read_matches_in_tree_and_kernel() {
        // The application path reads the same live file the kernel
        // serves: an independent line parse must agree exactly.
        let status = std::fs::read_to_string("/proc/self/status").expect("status reads");
        let expected = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok());
        assert_eq!(p11scope::caps::read_effective(), expected);
        // The `capget` join cross-checked against the application read:
        // both report the same live effective set.
        let via_capget = scopekit_hostenv::caps::read_sets_via_capget()
            .map(|sets| sets.effective)
            .ok();
        assert_eq!(
            via_capget,
            p11scope::caps::read_effective(),
            "capget and /proc agree"
        );
        // The full sets are self-consistent: effective inside permitted.
        if let Ok(sets) = scopekit_hostenv::caps::read_sets_via_capget() {
            assert_eq!(sets.effective & !sets.permitted, 0);
        }
    }
}

mod userns {
    use p11scope::userns as app;

    // These are the old application's own raw links, errno inputs and exact
    // output bytes, recorded before shared was on the application's path.
    const HISTORY: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/shared/scopekit-hostenv/tests/data/userns.txt"
    ));

    fn field<'a>(fields: &'a str, key: &str) -> &'a str {
        fields
            .split_ascii_whitespace()
            .map(|pair| pair.split_once('=').expect("recorded field is key=value"))
            .find_map(|(name, value)| (name == key).then_some(value))
            .expect("recorded field is present")
    }

    fn utf8_bytes(value: &str) -> String {
        if value.is_empty() {
            return String::new();
        }
        let bytes = value
            .split(',')
            .map(|byte| byte.parse::<u8>().expect("recorded byte parses"))
            .collect::<Vec<_>>();
        String::from_utf8(bytes).expect("recorded input or output is UTF-8")
    }

    #[test]
    fn app_classification_matches_frozen_recordings() {
        let mut counts = [0; 3];
        for line in HISTORY
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let (inputs, outputs) = line.split_once(" => ").expect("recorded separator");
            let (tag, inputs) = inputs.split_once(' ').expect("recorded tag");
            match tag {
                "USERNS" => {
                    let link = utf8_bytes(field(inputs, "link"));
                    let parsed = match field(inputs, "parsed") {
                        "none" => None,
                        inode => Some(inode.parse::<u64>().expect("recorded inode parses")),
                    };
                    assert_eq!(
                        scopekit_procfs::ns::parse_user_ns_link(&link),
                        parsed,
                        "{link:?}"
                    );
                    let actual = app::classify(Ok(link.clone()));
                    assert_eq!(
                        format!("{actual:?}"),
                        utf8_bytes(field(outputs, "verdict")),
                        "{link:?}"
                    );
                    let expected = match field(outputs, "bool") {
                        "true" => Some(true),
                        "false" => Some(false),
                        "none" => None,
                        invalid => panic!("invalid recorded boolean {invalid}"),
                    };
                    assert_eq!(actual.as_bool(), expected, "{link:?}");
                    counts[0] += 1;
                }
                "UNREADABLE" => {
                    let errno = field(inputs, "errno")
                        .parse()
                        .expect("recorded errno parses");
                    let actual = app::classify(Err(std::io::Error::from_raw_os_error(errno)));
                    assert_eq!(
                        format!("{actual:?}"),
                        utf8_bytes(field(outputs, "verdict")),
                        "errno {errno}"
                    );
                    assert_eq!(actual.as_bool(), None);
                    assert!(!actual.is_nested_proven());
                    counts[1] += 1;
                }
                // The live test below checks this contract against the *current*
                // kernel, not against the recording machine's namespace.
                "OBSERVER" => counts[2] += 1,
                invalid => panic!("unrecognised recorded case {invalid}"),
            }
        }
        assert_eq!(counts, [30, 4, 1], "the complete corpus was accounted for");
    }

    #[test]
    fn app_verdict_labels_preserve_legacy_constants() {
        use app::ObserverUserNs::{Initial, Nested, Unknown};

        assert_eq!(app::INIT_USER_NS_INODE, 0xEFFF_FFFD);
        assert_eq!(app::INIT_USER_NS_INODE, 4026531837);
        for (verdict, label, initial, nested) in [
            (Initial, "initial", Some(true), false),
            (Nested, "non-initial", Some(false), true),
            (Unknown(String::new()), "unknown", None, false),
            (
                Unknown("/proc/self/ns/user:/x".into()),
                "unknown",
                None,
                false,
            ),
        ] {
            assert_eq!(verdict.label(), label);
            assert_eq!(verdict.as_bool(), initial);
            assert_eq!(verdict.is_nested_proven(), nested);
        }
        for payload in ["", "x", "user:[1]", "\u{0}control\u{7}"] {
            let verdict = Unknown(payload.into());
            assert_eq!(verdict.label(), "unknown");
            assert_eq!(verdict.as_bool(), None);
            assert!(!verdict.is_nested_proven());
        }
    }

    #[test]
    fn live_query_matches_kernel_link_and_caches() {
        let raw = std::fs::read_link("/proc/self/ns/user").expect("own kernel link reads");
        let text = raw.to_str().expect("kernel link is UTF-8");
        assert!(
            !text.chars().any(char::is_control),
            "kernel link needs no terminal escaping"
        );
        let inode = text
            .strip_prefix("user:[")
            .and_then(|digits| digits.strip_suffix(']'))
            .expect("kernel supplies the user namespace tag")
            .parse::<u64>()
            .expect("kernel supplies a decimal inode");
        assert_eq!(scopekit_procfs::ns::parse_user_ns_link(text), Some(inode));
        let initial = inode == 4026531837;
        let actual = app::observer();
        assert_eq!(actual.as_bool(), Some(initial));
        assert_eq!(actual.is_nested_proven(), !initial);
        assert_eq!(app::in_init_user_ns(), Some(initial));
        assert!(std::ptr::eq(actual, app::observer()));
    }
}
