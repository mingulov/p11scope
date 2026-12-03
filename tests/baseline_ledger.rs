//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! B0 baseline ledger checks (v0.7.3 M0.1).
//!
//! `tests/baselines/b0/` records what "the same" means at the base commit:
//! the test-name ledger, the renderer-golden hashes, the embedded BPF object
//! hashes and the privacy-allowlist hash. Each test below re-derives one
//! record from the current tree or build and compares it byte for byte.
//! JSON is read by a minimal strict parser (no new dependencies).

use std::collections::{BTreeMap, BTreeSet};

/// Minimal JSON value for the ledger shape.
#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

/// Strict JSON parser: rejects trailing data, duplicate keys, bad escapes
/// and numbers (the ledger carries no numbers).
fn parse_json(text: &str, path: &str) -> Json {
    let bytes = text.as_bytes();
    let mut pos = 0;
    let value = parse_value(bytes, &mut pos, path);
    skip_ws(bytes, &mut pos);
    assert!(
        pos == bytes.len(),
        "{path}: trailing data after the top-level value"
    );
    value
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(bytes: &[u8], pos: &mut usize, path: &str) -> Json {
    skip_ws(bytes, pos);
    let byte = *bytes
        .get(*pos)
        .unwrap_or_else(|| panic!("{path}: truncated value at byte {pos}"));
    match byte {
        b'"' => Json::Str(parse_string(bytes, pos, path)),
        b'{' => {
            *pos += 1;
            let mut map = BTreeMap::new();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Json::Obj(map);
            }
            loop {
                skip_ws(bytes, pos);
                let key = parse_string(bytes, pos, path);
                skip_ws(bytes, pos);
                assert_eq!(
                    bytes.get(*pos),
                    Some(&b':'),
                    "{path}: expected ':' at byte {pos}"
                );
                *pos += 1;
                let value = parse_value(bytes, pos, path);
                assert!(
                    map.insert(key.clone(), value).is_none(),
                    "{path}: duplicate key {key:?}"
                );
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => {
                        *pos += 1;
                    }
                    Some(b'}') => {
                        *pos += 1;
                        return Json::Obj(map);
                    }
                    _ => panic!("{path}: expected ',' or '}}' at byte {pos}"),
                }
            }
        }
        b'[' => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b']') {
                *pos += 1;
                return Json::Arr(items);
            }
            loop {
                items.push(parse_value(bytes, pos, path));
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => {
                        *pos += 1;
                    }
                    Some(b']') => {
                        *pos += 1;
                        return Json::Arr(items);
                    }
                    _ => panic!("{path}: expected ',' or ']' at byte {pos}"),
                }
            }
        }
        b't' if bytes[*pos..].starts_with(b"true") => {
            *pos += 4;
            Json::Bool(true)
        }
        b'f' if bytes[*pos..].starts_with(b"false") => {
            *pos += 5;
            Json::Bool(false)
        }
        b'n' if bytes[*pos..].starts_with(b"null") => {
            *pos += 4;
            Json::Null
        }
        _ => panic!("{path}: unexpected value at byte {pos}"),
    }
}

fn parse_string(bytes: &[u8], pos: &mut usize, path: &str) -> String {
    assert_eq!(
        bytes.get(*pos),
        Some(&b'"'),
        "{path}: expected string at byte {pos}"
    );
    *pos += 1;
    let mut out = String::new();
    loop {
        let byte = *bytes
            .get(*pos)
            .unwrap_or_else(|| panic!("{path}: unterminated string"));
        *pos += 1;
        match byte {
            b'"' => break,
            b'\\' => {
                let esc = *bytes
                    .get(*pos)
                    .unwrap_or_else(|| panic!("{path}: truncated escape"));
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        assert!(*pos + 4 <= bytes.len(), "{path}: truncated \\u escape");
                        let digits = std::str::from_utf8(&bytes[*pos..*pos + 4])
                            .unwrap_or_else(|_| panic!("{path}: bad \\u escape"));
                        let code = u32::from_str_radix(digits, 16)
                            .unwrap_or_else(|_| panic!("{path}: bad \\u escape"));
                        out.push(
                            char::from_u32(code)
                                .unwrap_or_else(|| panic!("{path}: bad \\u escape")),
                        );
                        *pos += 4;
                    }
                    _ => panic!("{path}: bad escape"),
                }
            }
            0x20.. => out.push(byte as char),
            _ => panic!("{path}: control byte in string"),
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Strict `sha256sum` reader: "<64 hex><two spaces><name>" per line.
fn parse_sha256_file(path: &str) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let mut rows = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let lineno = lineno + 1;
        if line.is_empty() {
            continue;
        }
        let (hash, name) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("{path}:{lineno}: not a sha256sum line: {line:?}"));
        assert!(
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "{path}:{lineno}: bad sha256: {hash:?}"
        );
        assert!(!name.is_empty(), "{path}:{lineno}: empty file name");
        rows.push((hash.to_owned(), name.to_owned()));
    }
    assert!(!rows.is_empty(), "{path}: no hashes recorded");
    rows
}

#[test]
fn test_ledger_is_valid() {
    let path = "tests/baselines/b0/test-ledger.json";
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let ledger = parse_json(&text, path);
    let Json::Obj(root) = ledger else {
        panic!("{path}: top level must be an object")
    };
    let Json::Str(schema) = root
        .get("schema")
        .unwrap_or_else(|| panic!("{path}: missing schema"))
    else {
        panic!("{path}: schema must be a string")
    };
    assert_eq!(schema, "p11scope-test-ledger/1", "{path}: wrong schema");
    let Json::Obj(targets) = root
        .get("targets")
        .unwrap_or_else(|| panic!("{path}: missing targets"))
    else {
        panic!("{path}: targets must be an object")
    };
    assert!(!targets.is_empty(), "{path}: no targets recorded");
    let mut seen = BTreeSet::new();
    let mut total = 0;
    let mut ignored = 0;
    for (target, rows) in targets {
        let Json::Arr(rows) = rows else {
            panic!("{path}: target {target:?} must hold a list")
        };
        for row in rows {
            let Json::Obj(row) = row else {
                panic!("{path}: target {target:?} holds a non-object row")
            };
            let Json::Str(name) = row
                .get("name")
                .unwrap_or_else(|| panic!("{path}: target {target:?} holds a row without a name"))
            else {
                panic!("{path}: test name must be a string")
            };
            let Json::Bool(flag) = row
                .get("ignored")
                .unwrap_or_else(|| panic!("{path}: test {name:?} without an ignored flag"))
            else {
                panic!("{path}: ignored flag must be a boolean")
            };
            assert!(
                seen.insert((target.clone(), name.clone())),
                "{path}: duplicate test {target}::{name}"
            );
            total += 1;
            if *flag {
                ignored += 1;
            }
        }
    }
    assert!(total > 0, "{path}: no tests recorded");
    eprintln!(
        "ledger: {total} tests in {} targets ({ignored} ignored)",
        targets.len()
    );
}

#[test]
fn goldens_match_baseline() {
    for (want, name) in parse_sha256_file("tests/baselines/b0/goldens.sha256") {
        let bytes =
            std::fs::read(&name).unwrap_or_else(|error| panic!("read golden {name}: {error}"));
        let got = sha256_hex(&bytes);
        assert_eq!(got, want, "golden {name} changed");
    }
}

#[test]
fn privacy_allowlist_matches_baseline() {
    let rows = parse_sha256_file("tests/baselines/b0/privacy-allowlist.sha256");
    assert_eq!(rows.len(), 1, "privacy-allowlist.sha256 must hold one row");
    let (want, name) = &rows[0];
    assert_eq!(name, "docs/privacy/allowlist-v1.md");
    let bytes = std::fs::read(name).unwrap_or_else(|error| panic!("read {name}: {error}"));
    assert_eq!(&sha256_hex(&bytes), want, "{name} changed");
}

/// Embedded BPF objects covered by the baseline (OUT_DIR-relative name and
/// the public static holding its bytes). Member-stop and the pre-arm
/// witness are private statics with their own shape tests and are not
/// listed here.
fn baseline_bpf_objects() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("p11scope-ebpf", p11scope::EBPF_OBJECT),
        ("p11scope-ebpf-inventory", p11scope::EBPF_INVENTORY_OBJECT),
        (
            "p11scope-ebpf-inventory-callers",
            p11scope::EBPF_INVENTORY_CALLERS_OBJECT,
        ),
        (
            "counter-bank-growth-v2/p11scope-ebpf-counts-bank-growth-v2",
            p11scope::EBPF_COUNTER_COUNTS_OBJECT,
        ),
        (
            "counter-bank-growth-v2/p11scope-ebpf-timestamps-bank-growth-v2",
            p11scope::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        ),
        (
            "counter-bank-growth-v2/p11scope-ebpf-latency-bank-growth-v2",
            p11scope::EBPF_COUNTER_LATENCY_OBJECT,
        ),
        (
            "journal-v1/p11scope-ebpf-journal-v1",
            p11scope::EBPF_JOURNAL_OBJECT,
        ),
        (
            "p11scope-ebpf-identity",
            p11scope::attach::identity_iter::IDENTITY_OBJECT,
        ),
    ]
}

#[test]
fn bpf_objects_match_baseline() {
    let rows = parse_sha256_file("tests/baselines/b0/bpf-objects.sha256");
    let objects = baseline_bpf_objects();
    assert_eq!(
        rows.len(),
        objects.len(),
        "bpf-objects.sha256 must list exactly the {} baseline objects",
        objects.len()
    );
    for ((want, name), (known, bytes)) in rows.iter().zip(objects.iter()) {
        assert_eq!(name, known, "bpf-objects.sha256 row order drift");
        assert_eq!(&sha256_hex(bytes), want, "BPF object {name} changed");
    }
}
