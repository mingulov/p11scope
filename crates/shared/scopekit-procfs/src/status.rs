//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `/proc/<pid>/status` field parsers (plus the `/proc/self/io`
//! accounting parser, which shares the line-prefix shape).
//!
//! Ports the `Tgid` reads (`src/process/view_filesystem.rs`,
//! `src/discovery/retained_member.rs`, `src/process/leader_exit.rs`
//! twice), the `NSpid` parser (`src/pidns.rs`) and the `VmHWM` and I/O
//! parsers (`src/timing.rs`). All three `Tgid` sites spell the same
//! acceptance (`strip_prefix("Tgid:")`, trim, `parse::<u32>`), so one
//! function serves them.

use crate::error::ParseError;

/// The unanimous in-tree bound for one status read: 8192 bytes
/// (`STATUS_LIMIT` in `view_filesystem.rs`, `STATUS_BYTES` in
/// `leader_exit.rs`).
pub const STATUS_LIMIT: u64 = 8192;

/// The `Tgid:` field of a `/proc/<pid>/status` text: the first line with
/// the prefix, trimmed and parsed as `u32`. Refuses when the line is
/// missing or malformed (the three call sites all fail their proof on
/// `None`).
pub fn status_tgid(status: &str) -> Result<u32, ParseError> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .ok_or_else(|| ParseError::invalid("status Tgid"))
}

/// The raw `NSpid:` field of a `/proc/<pid>/status` text, or `None`
/// when the line is missing.
fn nspid_field(status: &str) -> Option<&str> {
    status.lines().find_map(|line| line.strip_prefix("NSpid:"))
}

/// Parsed `NSpid` values (outermost first) of a `/proc/<pid>/status`
/// text, or `None` when the line is missing, empty or unparsable
/// (kernels before 4.1 have no `NSpid`).
pub fn parse_nspid(status: &str) -> Option<Vec<u32>> {
    let values: Vec<u32> = nspid_field(status)?
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (!values.is_empty()).then_some(values)
}

/// True when parsed `NSpid` values name a container init: more than one
/// level with an innermost 1, while the outermost is not 1 (the
/// observer's own pid 1 is caught by number, never here).
pub fn nspid_is_container_init(nspid: &[u32]) -> bool {
    nspid.len() > 1 && nspid.last() == Some(&1) && nspid.first() != Some(&1)
}

/// Parses the peak resident set (`VmHWM`, in kB) from
/// `/proc/self/status`. The value is read as kB, the unit the kernel
/// emits; a missing or malformed `VmHWM:` line yields `None`, never
/// zero. Other resident lines (`VmRSS:`, `RssAnon:`, …) never answer
/// for the peak.
pub fn parse_status_hwm_kb(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| rest.split_ascii_whitespace().next())
        .and_then(|value| value.parse().ok())
}

/// Parses `read_bytes`/`write_bytes` from `/proc/self/io`. Both must be
/// present and parse; any line without a colon refuses the whole sample
/// (the in-tree early-`?` shape, pinned by the differential tests).
pub fn parse_io_bytes(io: &str) -> Option<(u64, u64)> {
    let mut read_bytes = None;
    let mut write_bytes = None;
    for line in io.lines() {
        let (key, value) = line.split_once(':')?;
        match key {
            "read_bytes" => read_bytes = Some(value.trim().parse().ok()?),
            "write_bytes" => write_bytes = Some(value.trim().parse().ok()?),
            _ => {}
        }
    }
    Some((read_bytes?, write_bytes?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\tp11scope\nTgid:\t42\nPid:\t43\nNSpid:\t42\nVmHWM:\t906112 kB\n";

    #[test]
    fn tgid_needs_the_prefixed_line() {
        assert_eq!(status_tgid(STATUS), Ok(42));
        assert_eq!(status_tgid("Tgid:  7\n"), Ok(7));
        assert!(status_tgid("Name:\tx\n").is_err());
        assert!(status_tgid("Tgid:\txx\n").is_err());
        assert!(status_tgid("Tgid:\n").is_err());
    }

    #[test]
    fn nspid_parses_levels_or_nothing() {
        assert_eq!(parse_nspid(STATUS), Some(vec![42]));
        assert_eq!(parse_nspid("NSpid:\t10\t1\n"), Some(vec![10, 1]));
        assert_eq!(parse_nspid("NSpid:\n"), None);
        assert_eq!(parse_nspid("NSpid:\t10\txx\n"), None);
        assert_eq!(parse_nspid("Name:\tx\n"), None);
        assert!(nspid_is_container_init(&[10, 1]));
        assert!(!nspid_is_container_init(&[1]));
        assert!(!nspid_is_container_init(&[1, 1]));
    }

    #[test]
    fn hwm_parses_the_peak_only() {
        assert_eq!(parse_status_hwm_kb(STATUS), Some(906112));
        assert_eq!(parse_status_hwm_kb("Name:\tp11scope\n"), None);
        assert_eq!(parse_status_hwm_kb(""), None);
        assert_eq!(parse_status_hwm_kb("VmHWM:\t   xx kB\n"), None);
        assert_eq!(parse_status_hwm_kb("VmRSS:\t5 kB\n"), None);
    }

    #[test]
    fn io_needs_both_counters_and_coloned_lines() {
        let sample = "rchar: 1\nread_bytes: 2\nwrite_bytes: 3\n";
        assert_eq!(parse_io_bytes(sample), Some((2, 3)));
        assert_eq!(parse_io_bytes("read_bytes: 2\n"), None);
        // A line without a colon refuses the whole sample.
        assert_eq!(
            parse_io_bytes("read_bytes: 2\ngarbage\nwrite_bytes: 3\n"),
            None
        );
        assert_eq!(parse_io_bytes("read_bytes: xx\nwrite_bytes: 3\n"), None);
    }

    #[test]
    fn tgid_of_a_live_status_is_this_process() {
        let text = std::fs::read_to_string("/proc/self/status").expect("live status");
        assert_eq!(status_tgid(&text).expect("live tgid"), std::process::id());
    }
}
