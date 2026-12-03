//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Shared readers for the recorded parity corpora (`tests/data/*.txt`,
//! produced from current in-tree code by `scripts/record-parity.sh`).
//! Not a test target itself; included via `#[path]` from each
//! `differential_*.rs` binary.

// Each including binary uses a different subset of these helpers.
#![allow(dead_code)]

use std::path::PathBuf;

/// Absolute path of a recorded corpus file.
pub fn data_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name)
}

/// Corpus lines: skips `#` comments and blanks, asserts the file exists
/// and is non-empty past the header.
pub fn lines(name: &str) -> Vec<String> {
    let text = std::fs::read_to_string(data_path(name))
        .unwrap_or_else(|_| panic!("missing recorded corpus {name}; run scripts/record-parity.sh"));
    let lines: Vec<String> = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    assert!(!lines.is_empty(), "recorded corpus {name} is empty");
    lines
}

/// Assert the recording's pointer width matches this host (recorded
/// `usize` values are host-width).
pub fn check_width(line: &str) {
    let width: u32 = line
        .strip_prefix("WIDTH ")
        .expect("first corpus line must be WIDTH <bits>")
        .parse()
        .expect("WIDTH parses");
    assert_eq!(
        width as usize,
        std::mem::size_of::<usize>() * 8,
        "recorded corpus is {width}-bit; re-record on this platform"
    );
}

pub fn parse_u64(s: &str) -> u64 {
    s.parse().unwrap_or_else(|_| panic!("u64 parses: {s:?}"))
}

pub fn parse_i32(s: &str) -> i32 {
    s.parse().unwrap_or_else(|_| panic!("i32 parses: {s:?}"))
}

pub fn parse_u32(s: &str) -> u32 {
    s.parse().unwrap_or_else(|_| panic!("u32 parses: {s:?}"))
}

pub fn parse_usize(s: &str) -> usize {
    let value = parse_u64(s);
    usize::try_from(value).expect("recorded usize fits this host")
}

pub fn parse_bool01(s: &str) -> bool {
    match s {
        "0" => false,
        "1" => true,
        _ => panic!("0/1 parses: {s:?}"),
    }
}

/// Decimal byte list (`100,111,99`) back to bytes; `none` is handled by
/// the caller (see `parse_opt_bytes`).
pub fn parse_bytes(s: &str) -> Vec<u8> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split(',')
        .map(|b| {
            b.parse::<u8>()
                .unwrap_or_else(|_| panic!("byte parses: {b:?}"))
        })
        .collect()
}

pub fn parse_opt_bytes(s: &str) -> Option<Vec<u8>> {
    if s == "none" {
        None
    } else {
        Some(parse_bytes(s))
    }
}

pub fn bytes_to_string(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("recorded text is UTF-8")
}

/// Split a `TAG rest... => out...` line into (tag, input-part, output-part).
/// Input-less lines (`TAG => out...`) yield an empty input part.
pub fn split_case(line: &str) -> (&str, &str, &str) {
    let (left, out) = line.split_once(" => ").expect("case has => separator");
    match left.split_once(' ') {
        Some((tag, input)) => (tag, input, out),
        None => (left, "", out),
    }
}

/// Split `k=v` whitespace-separated fields into (key, value) pairs.
pub fn fields(part: &str) -> Vec<(&str, &str)> {
    part.split_whitespace()
        .map(|field| field.split_once('=').expect("field has k=v shape"))
        .collect()
}

pub fn field<'a>(fields: &[(&'a str, &'a str)], key: &str) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| *k == key)
        .unwrap_or_else(|| panic!("field {key} present"))
        .1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_round_trip_covers_hostile_text() {
        // The recording side formats strings as decimal byte lists; the
        // parse side must invert that exactly, including NUL, controls,
        // and non-UTF8-adjacent values (values, not validity: validity
        // is asserted separately by bytes_to_string).
        for bytes in [
            vec![],
            b"docker-default (enforce)\n".to_vec(),
            vec![0, 1, 2, 127, 128, 159, 200, 255],
            "é-profile (enforce)".as_bytes().to_vec(),
            "a\u{0}b c".as_bytes().to_vec(),
        ] {
            let rendered = bytes
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(parse_bytes(&rendered), bytes);
        }
        assert_eq!(parse_opt_bytes("none"), None);
        assert_eq!(parse_opt_bytes(""), Some(Vec::new()));
        assert_eq!(bytes_to_string(b"unconfined"), "unconfined");
    }

    #[test]
    fn split_case_accepts_input_less_lines() {
        assert_eq!(
            split_case("READ => eff=1 prm=1"),
            ("READ", "", "eff=1 prm=1")
        );
        assert_eq!(
            split_case("DROP keep=1 => end=2"),
            ("DROP", "keep=1", "end=2")
        );
    }
}
