//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Parsers of the small `/proc` files that describe the host or this
//! process as a whole: `uptime`, `meminfo`, `smaps_rollup` and
//! `timens_offsets`, which the caller reads, and the reader of this
//! process's LSM attribute.

/// This process's LSM attribute text: the AppArmor file first, the generic
/// one behind it.
pub fn read_own_lsm_attr() -> Option<String> {
    std::fs::read_to_string("/proc/self/attr/apparmor/current")
        .or_else(|_| std::fs::read_to_string("/proc/self/attr/current"))
        .ok()
}

/// Seconds since boot: the first field of `/proc/uptime`.
pub fn parse_uptime_secs(uptime: &str) -> Option<f64> {
    uptime.split_ascii_whitespace().next()?.parse().ok()
}

/// Parse MemTotal (kB) from `/proc/meminfo` text into bytes. Only the
/// MemTotal line is read; nothing else in the file is parsed or retained.
pub fn mem_total_bytes_from_meminfo(text: &str) -> Result<u64, String> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let value = parts
            .next()
            .ok_or_else(|| "MemTotal line has no value".to_string())?;
        let unit = parts
            .next()
            .ok_or_else(|| "MemTotal line has no unit".to_string())?;
        if unit != "kB" {
            return Err(format!("MemTotal unit is {unit}, expected kB"));
        }
        let kb: u64 = value
            .parse()
            .map_err(|_| format!("MemTotal value {value:?} is not a number"))?;
        return kb
            .checked_mul(1024)
            .ok_or_else(|| "MemTotal does not fit u64 bytes".to_string());
    }
    Err("MemTotal not found in meminfo".to_string())
}

/// `Private_Dirty` in kB from a `smaps_rollup` text.
pub fn smaps_private_dirty_kb(rollup: &str) -> Option<u64> {
    rollup.lines().find_map(|line| {
        let rest = line.strip_prefix("Private_Dirty:")?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

/// The one monotonic offset in a `timens_offsets` body, in
/// nanoseconds: exactly one `monotonic <sec> <nsec>` line with no
/// extra fields, in the kernel's canonical normalized-timespec
/// form (any signed `sec`, `0 <= nsec < 1e9`; negative offsets
/// carry into `sec`, e.g. `-1 500000000` is -0.5 s). A
/// non-canonical sub-second field is an unknown offset and fails
/// closed, like every other malformed shape.
pub fn timens_monotonic_offset_ns(offsets: &str) -> Option<i128> {
    let mut monotonic = None;
    for line in offsets.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("monotonic") {
            continue;
        }
        if monotonic.is_some() {
            return None;
        }
        let (Some(sec), Some(nsec)) = (fields.next(), fields.next()) else {
            return None;
        };
        if fields.next().is_some() {
            return None;
        }
        let (Ok(sec), Ok(nsec)) = (sec.parse::<i64>(), nsec.parse::<i64>()) else {
            return None;
        };
        if !(0..1_000_000_000).contains(&nsec) {
            return None;
        }
        monotonic = Some(i128::from(sec) * 1_000_000_000 + i128::from(nsec));
    }
    monotonic
}

/// Whether the `boottime` line of a `timens_offsets` body names any
/// nonzero offset; `None` when the line is missing or malformed.
pub fn timens_boottime_skewed(offsets: &str) -> Option<bool> {
    let line = offsets
        .lines()
        .find(|line| line.split_whitespace().next() == Some("boottime"))?;
    let fields: Vec<&str> = line.split_whitespace().skip(1).collect();
    if fields.is_empty() {
        return None;
    }
    let mut offset = false;
    for field in fields {
        offset |= field.parse::<i64>().ok()? != 0;
    }
    Some(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_is_the_first_field() {
        assert_eq!(parse_uptime_secs("12.50 30.00\n"), Some(12.5));
        assert_eq!(parse_uptime_secs(""), None);
        assert_eq!(parse_uptime_secs("soon 1\n"), None);
    }

    #[test]
    fn meminfo_parser_reads_memtotal_kilobytes_only() {
        let text = "MemTotal:       16384000 kB\nMemFree:         1234567 kB\n";
        assert_eq!(
            mem_total_bytes_from_meminfo(text).unwrap(),
            16_384_000 * 1024
        );
        assert!(mem_total_bytes_from_meminfo("MemFree: 1 kB\n").is_err());
        assert!(mem_total_bytes_from_meminfo("MemTotal: lots kB\n").is_err());
        assert!(mem_total_bytes_from_meminfo("MemTotal: 1 MB\n").is_err());
        assert!(mem_total_bytes_from_meminfo("MemTotal: 18446744073709551615 kB\n").is_err());
    }

    #[test]
    fn private_dirty_is_read_from_its_own_line() {
        let text = "Rss: 9 kB\nPrivate_Clean: 3 kB\nPrivate_Dirty:      44 kB\n";
        assert_eq!(smaps_private_dirty_kb(text), Some(44));
        assert_eq!(smaps_private_dirty_kb("Rss: 9 kB\n"), None);
    }

    #[test]
    fn boottime_skew_reads_the_boottime_line() {
        // Any nonzero field skews; zeros do not; a missing or
        // malformed boottime line is unknown, never quiet.
        for (text, expected) in [
            (
                "monotonic           0         0\nboottime            0         0\n",
                Some(false),
            ),
            (
                "monotonic           0         0\nboottime         3600         0\n",
                Some(true),
            ),
            ("boottime            0         5\n", Some(true)),
            ("boottime           -1         0\n", Some(true)),
            ("monotonic           0         0\n", None),
            ("boottime            0         x\n", None),
            ("boottime\n", None),
            ("", None),
        ] {
            assert_eq!(timens_boottime_skewed(text), expected, "{text:?}");
        }
    }
}
