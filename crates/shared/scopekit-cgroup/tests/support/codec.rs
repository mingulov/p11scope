//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Corpus codecs shared by every differential test.
//!
//! A second implementation of the oracle's codec (see `oracle/src/codec.rs`):
//! the `isha`/`treesh` pins inside every corpus vector prove both sides
//! expand the same input bytes before parsing, so the parse outcomes are
//! comparable.
//!
//! `esc` renders bytes corpus-safe: printable ASCII except backslash stays
//! raw, newline and backslash use short escapes, everything else (including
//! space, so values never contain raw whitespace) uses `\xNN`. `unesc` is
//! its strict inverse. `expand` additionally resolves `{{R:seg:count}}`
//! repeat blocks (no nesting; the segment must not contain `}`).

// Each including binary uses a different subset of these helpers.
#![allow(dead_code)]

pub fn esc(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        match byte {
            b'\n' => out.push_str("\\n"),
            b'\\' => out.push_str("\\\\"),
            0x21..=0x7e => out.push(*byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out
}

pub fn unesc(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            out.push(bytes[index]);
            index += 1;
            continue;
        }
        assert!(index + 1 < bytes.len(), "truncated escape in {text:?}");
        match bytes[index + 1] {
            b'n' => {
                out.push(b'\n');
                index += 2;
            }
            b'\\' => {
                out.push(b'\\');
                index += 2;
            }
            b'x' => {
                assert!(index + 3 < bytes.len(), "truncated hex escape in {text:?}");
                let hex = &text[index + 2..index + 4];
                let byte =
                    u8::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("bad hex {hex:?}"));
                out.push(byte);
                index += 4;
            }
            other => panic!("bad escape \\{}", other as char),
        }
    }
    out
}

/// Expand `{{R:seg:count}}` blocks, then unescape. The same expansion runs in
/// the crate's differential tests; `isha` pins that both sides expanded the
/// same bytes.
pub fn expand(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{R:") {
        out.extend(unesc(&rest[..start]));
        let tail = &rest[start + 4..];
        let end = tail
            .find("}}")
            .unwrap_or_else(|| panic!("unterminated {{{{R: in {text:?}"));
        let block = &tail[..end];
        let (seg, count) = block
            .rsplit_once(':')
            .unwrap_or_else(|| panic!("bad repeat block {block:?}"));
        assert!(!seg.contains('}'), "nested }} in repeat block");
        let count: usize = count.parse().expect("repeat count");
        let seg = unesc(seg);
        for _ in 0..count {
            out.extend(&seg);
        }
        rest = &tail[end + 2..];
    }
    out.extend(unesc(rest));
    out
}

/// FNV-1a/64 over bytes; the low 32 bits render as `isha`/`treesh`.
pub fn fnv(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub fn hash8(bytes: &[u8]) -> String {
    format!("{:08x}", fnv(bytes) as u32)
}

/// Split a corpus line into input and recorded outcome halves.
pub fn split_line(line: &str) -> (&str, &str) {
    line.split_once(" => ")
        .unwrap_or_else(|| panic!("corpus line without ' => ': {line:?}"))
}

/// `k=v` tokens of an input half into (case, pairs). The case is the token
/// after the area letter.
pub fn parse_input(half: &str, area: char) -> (String, Vec<(String, String)>) {
    let mut tokens = half.split_ascii_whitespace();
    let head = tokens.next().expect("empty input half");
    assert_eq!(
        head,
        area.to_string().as_str(),
        "area letter must be {area}"
    );
    let case = tokens.next().expect("missing case name").to_owned();
    let mut pairs = Vec::new();
    for token in tokens {
        let (key, value) = token
            .split_once('=')
            .unwrap_or_else(|| panic!("bad token {token:?}"));
        pairs.push((key.to_owned(), value.to_owned()));
    }
    (case, pairs)
}

pub fn get<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("missing key {key}"))
        .1
        .as_str()
}

pub fn get_or<'a>(pairs: &'a [(String, String)], key: &str, default: &'a str) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or(default)
}
