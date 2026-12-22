//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The bounded readers of a task's own words: `comm` and a `cmdline`
//! prefix. They only read; whether a process may be read at all, and what
//! is kept from the bytes, is the application's privacy decision.

use std::io::Read as _;

/// The longest `comm` text read; the kernel's own names are far shorter.
const COMM_LIMIT: u64 = 4096;

/// `comm` of `pid` without its trailing newline, if readable UTF-8.
pub fn read_comm(pid: u32) -> Option<String> {
    let mut text = String::new();
    std::fs::File::open(format!("/proc/{pid}/comm"))
        .ok()?
        .take(COMM_LIMIT)
        .read_to_string(&mut text)
        .ok()?;
    Some(text.trim_end_matches(['\n', '\0']).to_string())
}

/// The first `limit` bytes of `/proc/<pid>/cmdline`, sampled twice: the two
/// samples must agree byte for byte, else there is no usable sample. The
/// whole file is never loaded: argv can approach `ARG_MAX`.
pub fn read_cmdline_prefix(pid: u32, limit: usize) -> Option<Vec<u8>> {
    let sample = || {
        let file = std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?;
        read_prefix(file, limit)
    };
    stable_sample(sample(), sample())
}

/// At most `limit` bytes of `reader`.
fn read_prefix(reader: impl std::io::Read, limit: usize) -> Option<Vec<u8>> {
    let mut prefix = Vec::new();
    reader.take(limit as u64).read_to_end(&mut prefix).ok()?;
    Some(prefix)
}

/// An agreeing pair of reads, else nothing: one sample is several `read()`
/// calls, so a title rewrite landing mid-sample can tear original argv bytes
/// and title bytes into one token. Two byte-equal samples prove the title was
/// stable across the reads.
fn stable_sample(first: Option<Vec<u8>>, second: Option<Vec<u8>>) -> Option<Vec<u8>> {
    match (first, second) {
        (Some(first), Some(second)) if first == second => Some(first),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn torn_samples_are_refused() {
        let sample = b"perl\x00tool.pl\x00".to_vec();
        assert_eq!(
            stable_sample(Some(sample.clone()), Some(sample.clone())),
            Some(sample.clone()),
            "byte-equal samples are usable"
        );
        assert_eq!(
            stable_sample(
                Some(sample.clone()),
                Some(b"perl\x00toxic --pin 1\x00".to_vec()),
            ),
            None,
            "a title rewrite between the two reads tears the sample"
        );
        assert_eq!(stable_sample(None, Some(sample.clone())), None);
        assert_eq!(
            stable_sample(Some(sample), None),
            None,
            "a failed second read is no agreement"
        );
    }

    #[test]
    fn a_prefix_never_passes_its_limit() {
        assert_eq!(read_prefix(&b"abcdef"[..], 4), Some(b"abcd".to_vec()));
        assert_eq!(read_prefix(&b"ab"[..], 4), Some(b"ab".to_vec()));
    }

    #[test]
    fn readers_sample_the_test_process_itself() {
        let pid = std::process::id();
        assert!(!read_comm(pid).expect("own comm is readable").is_empty());
        let cmdline = read_cmdline_prefix(pid, 4096).expect("own cmdline is readable");
        assert!(cmdline.contains(&0));
        assert_eq!(
            read_cmdline_prefix(pid, 3).map(|bytes| bytes.len()),
            Some(3)
        );
    }
}
