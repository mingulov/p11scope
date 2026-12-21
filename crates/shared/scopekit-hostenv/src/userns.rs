//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Which user namespace the observer runs in: the link read, the verdict
//! construction from a parsed outcome, and the verdict type.
//!
//! Ported from the mechanism parts of `src/userns.rs` at base `85a4fb307`.
//! The `user:[<inode>]` link grammar has one owner, `scopekit-procfs`
//! (plan §2.8 rule 2); this crate keeps no copy of it and takes the
//! parse outcome as input. The link-text escaper
//! (`render::escape_controls`) and the cause vocabulary stay in the
//! application. It composes read and verdict here with its own cached
//! query, exact grammar and terminal evidence; see `CALLERS.md`.

/// `PROC_USER_INIT_INO`: the nsfs inode of the initial user namespace
/// (`include/linux/proc_ns.h`).
pub const INIT_USER_NS_INODE: u64 = 0xEFFF_FFFD;

/// Where the observer runs, relative to the namespace BPF judges
/// capabilities in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserverUserNs {
    /// The initial user namespace: capabilities held here count for BPF.
    Initial,
    /// A child user namespace: capabilities held here count for nothing
    /// BPF or uprobe-related.
    Nested,
    /// The namespace could not be read. Never treated as proven either way.
    Unknown(String),
}

impl ObserverUserNs {
    /// The published label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Nested => "non-initial",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Whether the initial namespace is proven (`Some(true)`), a child
    /// namespace is proven (`Some(false)`), or nothing is proven (`None`).
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Initial => Some(true),
            Self::Nested => Some(false),
            Self::Unknown(_) => None,
        }
    }

    /// Whether a child user namespace is proven: the only state that
    /// names the userns cause. Unknown keeps the old diagnostics.
    pub fn is_nested_proven(&self) -> bool {
        matches!(self, Self::Nested)
    }
}

/// The read + parse outcome the verdict builds on. The application (and,
/// at wave 3 step 0, hostenv's own observer query) produces this from
/// [`read_own_userns_link`] plus the procfs `user:[N]` grammar; hostenv
/// owns everything from here to the verdict.
///
/// Coherence contract: `Malformed.escaped_link` must be the link text
/// that produced the `None` parse, escaped exactly as the evidence
/// renderer escapes it (app-side `render::escape_controls`). A mismatched
/// pair misattributes evidence text, never the verdict.
#[derive(Debug)]
pub enum UserNsLinkOutcome<'a> {
    /// The link read and parsed to this namespace inode.
    Parsed(u64),
    /// The link read but did not parse. The escaped text is embedded
    /// verbatim in the unknown evidence.
    Malformed { escaped_link: &'a str },
    /// The link did not read. The `io::Error` renders via stdlib
    /// `Display`, so this arm moves whole.
    Unreadable(std::io::Error),
}

/// Classifies the observer's user namespace from an already-read link
/// and its already-parsed outcome: the initial inode → initial, any
/// other inode → nested, unreadable or malformed → unknown carrying
/// the evidence. Pure: the same outcome always yields the same verdict,
/// which is the property the application singleton's cache relies on.
pub fn classify_outcome(outcome: UserNsLinkOutcome<'_>) -> ObserverUserNs {
    match outcome {
        UserNsLinkOutcome::Parsed(INIT_USER_NS_INODE) => ObserverUserNs::Initial,
        UserNsLinkOutcome::Parsed(_) => ObserverUserNs::Nested,
        UserNsLinkOutcome::Malformed { escaped_link } => ObserverUserNs::Unknown(format!(
            "/proc/self/ns/user: unexpected link {escaped_link:?}"
        )),
        UserNsLinkOutcome::Unreadable(error) => {
            ObserverUserNs::Unknown(format!("/proc/self/ns/user: {error}"))
        }
    }
}

/// Reads this process's user namespace link. `/proc/self` always names the
/// reading task, whichever procfs instance serves it.
pub fn read_own_userns_link() -> std::io::Result<String> {
    std::fs::read_link("/proc/self/ns/user").map(|link| link.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_inode_is_the_proc_ns_constant() {
        assert_eq!(INIT_USER_NS_INODE, 0xEFFF_FFFD);
        assert_eq!(INIT_USER_NS_INODE, 4026531837);
    }

    #[test]
    fn verdict_truth_table() {
        assert_eq!(ObserverUserNs::Initial.label(), "initial");
        assert_eq!(ObserverUserNs::Nested.label(), "non-initial");
        assert_eq!(ObserverUserNs::Unknown("x".to_string()).label(), "unknown");
        assert_eq!(ObserverUserNs::Initial.as_bool(), Some(true));
        assert_eq!(ObserverUserNs::Nested.as_bool(), Some(false));
        assert_eq!(ObserverUserNs::Unknown("x".to_string()).as_bool(), None);
        assert!(!ObserverUserNs::Initial.is_nested_proven());
        assert!(ObserverUserNs::Nested.is_nested_proven());
        assert!(!ObserverUserNs::Unknown("x".to_string()).is_nested_proven());
    }

    #[test]
    fn live_namespace_link_has_the_user_shape() {
        // The grammar itself belongs to scopekit-procfs; this only pins
        // that the port's read still yields the `user:[<inode>]` shape
        // the verdict compares against.
        let link = read_own_userns_link().expect("/proc/self/ns/user reads");
        assert!(
            link.starts_with("user:[") && link.ends_with(']'),
            "unexpected live link shape: {link:?}"
        );
    }

    #[test]
    fn classify_outcome_truth_table() {
        use UserNsLinkOutcome as Outcome;
        assert_eq!(
            classify_outcome(Outcome::Parsed(INIT_USER_NS_INODE)),
            ObserverUserNs::Initial
        );
        // Any other inode is nested, edges included.
        for inode in [
            0,
            1,
            INIT_USER_NS_INODE - 1,
            INIT_USER_NS_INODE + 1,
            u64::MAX,
        ] {
            assert_eq!(
                classify_outcome(Outcome::Parsed(inode)),
                ObserverUserNs::Nested,
                "inode {inode}"
            );
        }
        // Malformed evidence carries the escaped text, `{:?}`-quoted.
        assert_eq!(
            classify_outcome(Outcome::Malformed {
                escaped_link: "pid:[4026531837]"
            }),
            ObserverUserNs::Unknown(
                "/proc/self/ns/user: unexpected link \"pid:[4026531837]\"".to_string()
            )
        );
        // An already-escaped control plus a quote pins the quoting.
        assert_eq!(
            classify_outcome(Outcome::Malformed {
                escaped_link: "a\\nb\"q"
            }),
            ObserverUserNs::Unknown(
                "/proc/self/ns/user: unexpected link \"a\\\\nb\\\"q\"".to_string()
            )
        );
        // Unreadable evidence carries the stdlib error text.
        let error = std::io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(
            classify_outcome(Outcome::Unreadable(error)),
            ObserverUserNs::Unknown(format!(
                "/proc/self/ns/user: {}",
                std::io::Error::from_raw_os_error(libc::EACCES)
            ))
        );
    }

    #[test]
    fn unknown_evidence_never_affects_the_verdict() {
        use UserNsLinkOutcome as Outcome;
        for unknown in [
            classify_outcome(Outcome::Malformed { escaped_link: "" }),
            classify_outcome(Outcome::Malformed {
                escaped_link: "user:[1]",
            }),
            classify_outcome(Outcome::Unreadable(std::io::Error::from_raw_os_error(
                libc::ENOENT,
            ))),
        ] {
            assert_eq!(unknown.label(), "unknown");
            assert_eq!(unknown.as_bool(), None);
            assert!(!unknown.is_nested_proven());
        }
    }

    #[test]
    fn classify_outcome_is_pure_and_repeatable() {
        // The property the application singleton's cache relies on: the
        // same outcome always yields the same verdict, with no hidden
        // state between calls.
        use UserNsLinkOutcome as Outcome;
        let first = classify_outcome(Outcome::Parsed(7));
        let second = classify_outcome(Outcome::Parsed(7));
        assert_eq!(first, second);
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        let err = || std::io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(
            classify_outcome(Outcome::Unreadable(err())),
            classify_outcome(Outcome::Unreadable(err()))
        );
    }
}
