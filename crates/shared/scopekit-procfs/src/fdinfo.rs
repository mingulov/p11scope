//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! `fdinfo` mount-id parsing.
//!
//! Every reader of the mount id wants the kernel's exact shape, `mnt_id:` plus
//! a tab, and takes the first such line or nothing.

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

/// The owning pid of an `fdinfo` text (`Pid:`): the first line with
/// the prefix, trimmed and parsed as `u32`. Refuses when the line is
/// missing or malformed — a dead task reads `Pid: -1`, which fails
/// the parse and yields the refusal (callers read that as "loader
/// already gone", never as a skip).
pub fn fdinfo_pid(fdinfo: &str) -> Result<u32, ParseError> {
    parse_pid_field(fdinfo)
}

/// The same first-line grammar for the descriptor census, which keeps
/// the kernel's signed target value (including the dead-task sentinel).
/// Live pidfd identity consumers must use the unsigned parser.
pub fn fdinfo_pid_signed(fdinfo: &str) -> Result<i32, ParseError> {
    parse_pid_field(fdinfo)
}

fn parse_pid_field<T: std::str::FromStr>(fdinfo: &str) -> Result<T, ParseError> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| ParseError::invalid("fdinfo Pid"))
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

    #[test]
    fn pid_needs_a_parsable_first_line() {
        assert_eq!(fdinfo_pid("pos:\t0\nPid:\t42\n"), Ok(42));
        assert!(fdinfo_pid("pos:\t0\n").is_err());
        // A dead task reads `Pid: -1`: the refusal, never a skip.
        assert!(fdinfo_pid("Pid:\t-1\n").is_err());
        assert!(fdinfo_pid("Pid:\txx\n").is_err());
        assert_eq!(fdinfo_pid("Pid:\t7\nPid:\t8\n"), Ok(7));
    }
}
