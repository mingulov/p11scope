//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Which user namespace the observer runs in. The cause vocabulary stays in
//! the application.

use std::sync::OnceLock;

use scopekit_procfs::ns::{parse_user_ns_link, read_own_user_ns_link};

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

/// Classifies the target of `/proc/self/ns/user` (or why it was unreadable).
///
/// The link text is `user:[<inode>]`. Anything else is not a user namespace
/// link and reads as unknown: the link text is the evidence, never a bare
/// inode.
pub fn classify(link: std::io::Result<String>) -> ObserverUserNs {
    let link = match link {
        Ok(link) => link,
        Err(error) => return ObserverUserNs::Unknown(format!("/proc/self/ns/user: {error}")),
    };
    match parse_user_ns_link(&link) {
        Some(INIT_USER_NS_INODE) => ObserverUserNs::Initial,
        Some(_) => ObserverUserNs::Nested,
        None => ObserverUserNs::Unknown(format!("/proc/self/ns/user: unexpected link {link:?}")),
    }
}

/// This observer's user namespace. A task's own user namespace never
/// changes for the task itself, so one read serves the whole process.
pub fn observer() -> &'static ObserverUserNs {
    static OBSERVER: OnceLock<ObserverUserNs> = OnceLock::new();
    OBSERVER.get_or_init(|| classify(read_own_user_ns_link()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_inode_is_the_proc_ns_constant() {
        assert_eq!(INIT_USER_NS_INODE, 4026531837);
    }

    #[test]
    fn classify_reads_initial_nested_and_unknown() {
        assert_eq!(
            classify(Ok("user:[4026531837]".to_string())),
            ObserverUserNs::Initial
        );
        for nested in ["user:[0]", "user:[4026531836]", "user:[4026531838]"] {
            assert_eq!(classify(Ok(nested.to_string())), ObserverUserNs::Nested);
        }
        for unknown in [
            classify(Ok("pid:[4026531837]".to_string())),
            classify(Ok(String::new())),
            classify(Err(std::io::Error::from_raw_os_error(libc::EACCES))),
        ] {
            assert!(matches!(unknown, ObserverUserNs::Unknown(_)), "{unknown:?}");
            assert_eq!(unknown.label(), "unknown");
            assert_eq!(unknown.as_bool(), None);
            assert!(!unknown.is_nested_proven());
        }
    }

    #[test]
    fn verdict_truth_table() {
        assert_eq!(ObserverUserNs::Initial.label(), "initial");
        assert_eq!(ObserverUserNs::Nested.label(), "non-initial");
        assert_eq!(ObserverUserNs::Initial.as_bool(), Some(true));
        assert_eq!(ObserverUserNs::Nested.as_bool(), Some(false));
        assert!(!ObserverUserNs::Initial.is_nested_proven());
        assert!(ObserverUserNs::Nested.is_nested_proven());
    }

    #[test]
    fn live_namespace_link_has_the_user_shape() {
        let link = read_own_user_ns_link().expect("/proc/self/ns/user reads");
        assert!(
            link.starts_with("user:[") && link.ends_with(']'),
            "unexpected live link shape: {link:?}"
        );
    }
}
