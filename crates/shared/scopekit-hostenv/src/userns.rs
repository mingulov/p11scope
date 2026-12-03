//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Which user namespace the observer runs in: the initial-namespace inode
//! constant and the verdict type.
//!
//! Ported from the mechanism parts of `src/userns.rs` at base `85a4fb307`.
//! The `user:[<inode>]` link grammar has one owner, `scopekit-procfs`
//! (plan §2.8 rule 2); this crate keeps no copy of it. The evidence
//! formatting (`classify`), the process singleton (`observer`,
//! `in_init_user_ns`) and the cause text stay in the application beside
//! `render::escape_controls`; see `CALLERS.md`.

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
        // that the live link still carries the `user:[<inode>]` shape the
        // verdict compares against.
        let link = std::fs::read_link("/proc/self/ns/user")
            .map(|link| link.to_string_lossy().into_owned())
            .expect("/proc/self/ns/user reads");
        assert!(
            link.starts_with("user:[") && link.ends_with(']'),
            "unexpected live link shape: {link:?}"
        );
    }
}
