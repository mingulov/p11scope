//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `fdinfo` mount-id parsing.
//!
//! Ports the `mnt_id:` reads of `crates/manifest/src/identity.rs`
//! (`fd_mount_id`) and `src/discovery/identity.rs` (the tmpfs
//! uniqueness proof), which both spell the strict kernel shape
//! (`mnt_id:` plus a tab). The `src/fanotify.rs` reader strips
//! `mnt_id:` and trims instead; on kernel-emitted text (always
//! `mnt_id:\t<N>`) the shapes agree, and the divergence on
//! non-kernel text is pinned by the differential tests (delta D2).

use crate::error::ParseError;

/// The raw `mnt_id:` field of an `fdinfo` text: the first line with the
/// strict `mnt_id:\t` prefix, verbatim. Refuses when the line is
/// missing (the `fd_mount_id` shape, which returns the text and lets
/// the caller parse it).
pub fn fdinfo_mnt_id_text(fdinfo: &str) -> Result<&str, ParseError> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:\t"))
        .ok_or_else(|| ParseError::missing("fdinfo mnt_id"))
}

/// The mount id an opened fd was opened through, from its `fdinfo`
/// text: the key every mount-table resolution matches exactly.
pub fn fdinfo_mnt_id(fdinfo: &str) -> Result<u64, ParseError> {
    fdinfo_mnt_id_text(fdinfo)?
        .parse::<u64>()
        .map_err(|_| ParseError::invalid("fdinfo mnt_id"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FDINFO: &str = "pos:\t0\nflags:\t0100000\nmnt_id:\t23\nino:\t42\n";

    #[test]
    fn reads_the_strict_kernel_shape() {
        assert_eq!(fdinfo_mnt_id_text(FDINFO), Ok("23"));
        assert_eq!(fdinfo_mnt_id(FDINFO), Ok(23));
        assert!(fdinfo_mnt_id("pos:\t0\n").is_err());
        assert!(fdinfo_mnt_id("mnt_id:\txx\n").is_err());
        // First match wins.
        assert_eq!(fdinfo_mnt_id("mnt_id:\t7\nmnt_id:\t8\n"), Ok(7));
    }

    #[test]
    fn reads_a_live_fdinfo() {
        let file = std::fs::File::open("/proc/self/stat").unwrap();
        let text = std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            std::os::fd::AsRawFd::as_raw_fd(&file)
        ))
        .unwrap();
        assert!(fdinfo_mnt_id(&text).is_ok());
    }
}
