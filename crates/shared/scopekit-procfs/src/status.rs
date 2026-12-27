//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
use std::io::{self, Read};

/// The unanimous in-tree bound for one status read: 8192 bytes
/// (`STATUS_LIMIT` in `view_filesystem.rs`, `STATUS_BYTES` in
/// `leader_exit.rs`).
pub const STATUS_LIMIT: u64 = 8192;

/// The largest status text read: `Groups:` alone can reach ~720 KiB.
pub const STATUS_TEXT_LIMIT: u64 = 1 << 20;

/// One whole status text, at most [`STATUS_TEXT_LIMIT`] bytes. `Name:` is
/// whatever bytes the process chose; a name that is not UTF-8 reads with
/// replacement characters, never as a failed read.
pub fn read_status_text<R: Read>(reader: R) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader.take(STATUS_TEXT_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > STATUS_TEXT_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "status exceeds its bound",
        ));
    }
    Ok(crate::stat::lossy(bytes))
}

/// The status text at `path`, read by [`read_status_text`].
pub fn read_status_path(path: impl AsRef<std::path::Path>) -> io::Result<String> {
    read_status_text(std::fs::File::open(path)?)
}

/// The `Tgid:` field of a `/proc/<pid>/status` text: the first line with
/// the prefix, trimmed and parsed as `u32`. Refuses when the line is
/// missing or malformed. Callers keep their own acquisition and refusal
/// rules; the first field is authoritative even when a later one parses.
pub fn status_tgid(status: &str) -> Result<u32, ParseError> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .ok_or_else(|| ParseError::invalid("status Tgid"))
}

/// The raw `NSpid:` field of a `/proc/<pid>/status` text, or `None`
/// when the line is missing.
pub fn nspid_field(status: &str) -> Option<&str> {
    status.lines().find_map(|line| line.strip_prefix("NSpid:"))
}

/// The `NSpid` words as written (outermost first), or `None` when the line
/// is missing. For a caller that must quote a value it rejects.
pub fn nspid_words(status: &str) -> Option<Vec<&str>> {
    Some(nspid_field(status)?.split_whitespace().collect())
}

/// Parsed `NSpid` values (outermost first) of a `/proc/<pid>/status`
/// text, or `None` when the line is missing, empty or unparsable
/// (kernels before 4.1 have no `NSpid`).
pub fn parse_nspid(status: &str) -> Option<Vec<u32>> {
    let values: Vec<u32> = nspid_words(status)?
        .into_iter()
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

/// True when `TracerPid:` reads `0`; a missing line does not count.
pub fn status_untraced(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .map(str::trim)
        == Some("0")
}

/// Whether `SIGSTOP` is in the process-wide pending set (`ShdPnd:`);
/// `None` when the line is missing or malformed.
pub fn status_stop_pending(status: &str) -> Option<bool> {
    let set = status
        .lines()
        .find_map(|line| line.strip_prefix("ShdPnd:"))?;
    let set = u64::from_str_radix(set.trim(), 16).ok()?;
    Some(set & (1 << (libc::SIGSTOP - 1)) != 0)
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

/// The observer's own `VmRSS`/`VmHWM` pair in kB: every `key: value`
/// line contributes its first token to the matching slot, later lines
/// overwrite earlier ones, and both slots must fill. `None` unless
/// both parse. (The `self_rss_hwm_kb` shape: last-wins and paired,
/// unlike the first-match [`parse_status_hwm_kb`].)
pub fn status_rss_hwm_kb(status: &str) -> Option<(u64, u64)> {
    let mut rss = None;
    let mut hwm = None;
    for line in status.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(value) = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        match key {
            "VmRSS" => rss = Some(value),
            "VmHWM" => hwm = Some(value),
            _ => {}
        }
    }
    Some((rss?, hwm?))
}

/// The union of the inheritable, permitted, effective and ambient
/// capability masks of a status text; `None` unless all four lines are
/// there and parse.
pub fn status_active_caps(status: &str) -> Option<u64> {
    let mut caps = 0u64;
    let mut seen = 0;
    for line in status.lines() {
        let value = ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"]
            .into_iter()
            .find_map(|prefix| line.strip_prefix(prefix));
        let Some(value) = value else { continue };
        caps |= u64::from_str_radix(value.trim(), 16).ok()?;
        seen += 1;
    }
    (seen == 4).then_some(caps)
}

/// The effective capability mask (`CapEff:`, hex) of a status text:
/// the first line with the prefix, trimmed, parsed base 16. `None`
/// when the line is missing or malformed. One shape serves the three
/// in-tree copies (`caps.rs`, `doctor.rs`, `uretprobe_hazard.rs`).
pub fn status_cap_eff(status: &str) -> Option<u64> {
    status_cap_eff_detailed(status).ok()
}

/// Why the first effective-capabilities field could not be decoded.
#[derive(Debug, PartialEq, Eq)]
pub enum CapEffError<'a> {
    /// There was no exact `CapEff:` field.
    Missing,
    /// The first field existed but its trimmed value was not a hexadecimal u64.
    Invalid {
        /// Original field after the colon, including whitespace for diagnostics.
        field: &'a str,
        /// Integer parser error; callers own the wording of their diagnostic.
        error: std::num::ParseIntError,
    },
}

/// Same acceptance as [`status_cap_eff`], with a typed diagnostic distinction.
pub fn status_cap_eff_detailed(status: &str) -> Result<u64, CapEffError<'_>> {
    let field = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .ok_or(CapEffError::Missing)?;
    u64::from_str_radix(field.trim(), 16).map_err(|error| CapEffError::Invalid { field, error })
}

/// The `Seccomp:` field's trimmed value of a status text, for callers
/// that match modes as text (`"0"`/`"1"`/`"2"`). `None` when the line
/// is missing. The mode enum and its fail-closed default stay with the
/// caller.
pub fn status_seccomp_value(status: &str) -> Option<&str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))
        .map(str::trim)
}

/// The `Seccomp_filters:` count of a status text. `None` when the line
/// is missing or malformed.
pub fn status_seccomp_filters(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp_filters:"))?
        .trim()
        .parse()
        .ok()
}

/// The `Threads:` count of a status text: the first line with the
/// prefix, trimmed and parsed as `u32`. Refuses when the line is
/// missing or malformed.
pub fn status_threads(status: &str) -> Result<u32, ParseError> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        .ok_or_else(|| ParseError::invalid("status Threads"))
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
    fn nspid_words_keep_what_was_written() {
        let status = "Name:\tx\nNSpid:\t5\tno\n";
        assert_eq!(nspid_words(status), Some(vec!["5", "no"]));
        assert_eq!(parse_nspid(status), None);
        assert_eq!(nspid_words("Name:\tx\n"), None);
    }

    #[test]
    fn active_caps_need_all_four_masks() {
        let text = "CapInh:\t1\nCapPrm:\t2\nCapEff:\t4\nCapBnd:\tff\nCapAmb:\t8\n";
        assert_eq!(status_active_caps(text), Some(0xf));
        assert_eq!(status_active_caps("CapInh:\t1\nCapEff:\t4\n"), None);
        assert_eq!(status_active_caps(&text.replace("\t8", "\tz")), None);
    }

    #[test]
    fn tgid_needs_the_prefixed_line() {
        assert_eq!(status_tgid(STATUS), Ok(42));
        assert_eq!(status_tgid("Tgid:  7\n"), Ok(7));
        assert!(status_tgid("Name:\tx\n").is_err());
        assert!(status_tgid("Tgid:\txx\n").is_err());
        assert!(status_tgid("Tgid:\n").is_err());
        assert!(status_tgid("Pid:\t43\nNStgid:\t42\n").is_err());
        assert!(status_tgid("Tgid:\txx\nTgid:\t42\n").is_err());
        assert_eq!(status_tgid("Tgid:\t42\nTgid:\t43\n"), Ok(42));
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
    fn a_status_with_a_name_that_is_not_utf8_still_reads() {
        let text = read_status_text(&b"Name:\t\xff\xfe\nTgid:\t7\n"[..]).unwrap();
        assert_eq!(status_tgid(&text), Ok(7));
    }

    #[test]
    fn tgid_of_a_live_status_is_this_process() {
        let text = std::fs::read_to_string("/proc/self/status").expect("live status");
        assert_eq!(status_tgid(&text).expect("live tgid"), std::process::id());
    }

    #[test]
    fn cap_eff_parses_hex_or_nothing() {
        assert_eq!(status_cap_eff("CapEff:\t0000000000000000\n"), Some(0));
        assert_eq!(
            status_cap_eff("CapEff:\t0000003fffffffff\n"),
            Some(0x3fffffffff)
        );
        assert_eq!(status_cap_eff("CapEff:  ff\n"), Some(0xff));
        assert_eq!(status_cap_eff("Name:\tx\n"), None);
        assert_eq!(status_cap_eff("CapEff:\txx\n"), None);
        assert_eq!(status_cap_eff("CapEff:\n"), None);
        // First line wins.
        assert_eq!(status_cap_eff("CapEff:\t1\nCapEff:\t2\n"), Some(1));
    }

    #[test]
    fn seccomp_value_and_filters() {
        assert_eq!(status_seccomp_value("Seccomp:\t2\n"), Some("2"));
        assert_eq!(status_seccomp_value("Seccomp:\n"), Some(""));
        assert_eq!(status_seccomp_value("Name:\tx\n"), None);
        // Matched as text upstream: "00" is not "0".
        assert_eq!(status_seccomp_value("Seccomp:\t00\n"), Some("00"));
        assert_eq!(status_seccomp_filters("Seccomp_filters:\t3\n"), Some(3));
        assert_eq!(status_seccomp_filters("Seccomp_filters:\txx\n"), None);
        assert_eq!(status_seccomp_filters(""), None);
    }

    #[test]
    fn threads_needs_the_prefixed_line() {
        assert_eq!(status_threads("Threads:\t4\n"), Ok(4));
        assert!(status_threads("Name:\tx\n").is_err());
        assert!(status_threads("Threads:\txx\n").is_err());
        assert!(status_threads("Threads:\t99999999999\n").is_err());
    }

    #[test]
    fn rss_hwm_pair_is_last_wins_and_paired() {
        let both = "VmRSS:\t100 kB\nVmHWM:\t200 kB\n";
        assert_eq!(status_rss_hwm_kb(both), Some((100, 200)));
        // Later lines overwrite.
        assert_eq!(
            status_rss_hwm_kb("VmRSS:\t1 kB\nVmRSS:\t2 kB\nVmHWM:\t3 kB\n"),
            Some((2, 3))
        );
        // Both must fill; colonless and malformed lines skip.
        assert_eq!(status_rss_hwm_kb("VmRSS:\t1 kB\n"), None);
        assert_eq!(status_rss_hwm_kb("garbage\nVmHWM:\t2 kB\n"), None);
        assert_eq!(status_rss_hwm_kb("VmRSS:\txx kB\nVmHWM:\t2 kB\n"), None);
        assert_eq!(status_rss_hwm_kb(""), None);
    }
}
