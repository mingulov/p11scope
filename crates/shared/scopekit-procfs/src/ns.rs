//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Namespace link-target parsing (`/proc/<pid>/ns/*`).
//!
//! Ports `parse_pid_ns_link` of `src/pidns.rs`, generalized from `pid`
//! to any namespace kind: the acceptance per kind is identical
//! (`kind:[<digits>]`, all ASCII, non-empty), so the pid behaviour is
//! exact and the other kinds (`mnt`, `net`, …) share the shape instead
//! of growing a second copy.

/// This process's user namespace link. `/proc/self` always names the reading
/// task, whichever procfs instance serves it.
pub fn read_own_user_ns_link() -> std::io::Result<String> {
    std::fs::read_link("/proc/self/ns/user").map(|link| link.to_string_lossy().into_owned())
}

/// Parse a namespace link target (`pid:[4026531836]`) into its kind and
/// inode. Any other shape — including an empty or non-digit inode, or a
/// `stat` that silently resolved elsewhere — is `None`: the link text
/// is the evidence, never a bare inode.
pub fn parse_ns_link(link: &str) -> Option<(&str, u64)> {
    let (kind, rest) = link.split_once(":[")?;
    let digits = rest.strip_suffix(']')?;
    if kind.is_empty() || digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((kind, digits.parse().ok()?))
}

/// Parse a `user:` namespace link target into its inode.
pub fn parse_user_ns_link(link: &str) -> Option<u64> {
    match parse_ns_link(link) {
        Some(("user", ino)) => Some(ino),
        _ => None,
    }
}

/// Parse a `pid:` namespace link target into its inode (the exact
/// `parse_pid_ns_link` shape).
pub fn parse_pid_ns_link(link: &str) -> Option<u64> {
    match parse_ns_link(link) {
        Some(("pid", ino)) => Some(ino),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kind_and_inode_strictly() {
        assert_eq!(parse_ns_link("pid:[4026531836]"), Some(("pid", 4026531836)));
        assert_eq!(parse_ns_link("mnt:[4026531840]"), Some(("mnt", 4026531840)));
        assert_eq!(parse_ns_link("pid:[]"), None);
        assert_eq!(parse_ns_link("pid:[12x]"), None);
        assert_eq!(parse_ns_link("pid:4026531836"), None);
        assert_eq!(parse_ns_link("[4026531836]"), None);
        assert_eq!(parse_ns_link(""), None);
        // A stat-resolved path is never a namespace inode.
        assert_eq!(parse_ns_link("/proc/1/ns/pid"), None);
    }

    #[test]
    fn user_shape_takes_only_user_links() {
        assert_eq!(parse_user_ns_link("user:[4026531837]"), Some(4026531837));
        assert_eq!(parse_user_ns_link("pid:[4026531837]"), None);
        assert_eq!(parse_user_ns_link("user:[]"), None);
        assert_eq!(parse_user_ns_link(""), None);
    }

    #[test]
    fn pid_shape_matches_the_caller() {
        assert_eq!(parse_pid_ns_link("pid:[4026531836]"), Some(4026531836));
        assert_eq!(parse_pid_ns_link("mnt:[4026531836]"), None);
        let own = std::fs::read_link("/proc/self/ns/pid").unwrap();
        assert!(parse_pid_ns_link(&own.to_string_lossy()).is_some());
    }
}
