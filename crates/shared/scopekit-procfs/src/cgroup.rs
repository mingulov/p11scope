//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `/proc/<pid>/cgroup` file reads (the cgroupfs walks belong to the
//! cgroup lane).
//!
//! Ports the bounded text read of `src/app_hint.rs` (`read_cgroup_text`,
//! 64 KiB) and the `0::` (cgroup v2) line extraction its hint reader
//! uses. The second in-tree reader
//! (`src/discovery/caller_registry.rs`) reads the file unbounded; on
//! real files (a few lines) the two agree, and the bounded shape is
//! the canonical one (delta D3).

use std::io::Read;

/// The bound for one cgroup file read: 64 KiB (the file is a few
/// lines; anything larger is not parsed).
pub const CGROUP_TEXT_LIMIT: usize = 65536;

/// `/proc/<pid>/cgroup` text, defensively bounded: at most the first
/// [`CGROUP_TEXT_LIMIT`] bytes, which must be UTF-8.
pub fn read_cgroup_text<R: Read>(reader: R) -> std::io::Result<String> {
    let mut text = String::new();
    reader
        .take(CGROUP_TEXT_LIMIT as u64)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// The cgroup v2 path of a cgroup file text: the first `0::` line's
/// remainder, verbatim. `None` when no v2 line is present.
pub fn cgroup_v2_path(cgroup: &str) -> Option<&str> {
    cgroup.lines().find_map(|line| line.strip_prefix("0::"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_the_v2_line() {
        let text = "11:memory:/user.slice\n0::/system.slice/sshd.service\n";
        assert_eq!(cgroup_v2_path(text), Some("/system.slice/sshd.service"));
        assert_eq!(cgroup_v2_path("11:memory:/x\n"), None);
        assert_eq!(cgroup_v2_path(""), None);
    }

    #[test]
    fn read_is_bounded_and_live() {
        let big = "0::/".to_string() + &"x".repeat(CGROUP_TEXT_LIMIT + 100);
        let text = read_cgroup_text(big.as_bytes()).unwrap();
        assert_eq!(text.len(), CGROUP_TEXT_LIMIT);
        let live = std::fs::File::open("/proc/self/cgroup").unwrap();
        let live_text = read_cgroup_text(live).unwrap();
        // Any live file reads; the v2 line exists only on cgroup v2 hosts.
        assert!(!live_text.is_empty());
        if live_text.lines().any(|line| line.starts_with("0::")) {
            assert!(cgroup_v2_path(&live_text).is_some());
        }
    }
}
