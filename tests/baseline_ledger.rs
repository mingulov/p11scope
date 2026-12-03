//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Baseline ledger checks (v0.7.3 M0.1, fix1).
//!
//! `tests/baselines/` holds exactly one record set: a test-name ledger plus
//! golden, BPF-object and privacy-allowlist hashes, each file named by the
//! exact commit it was collected at (`test-ledger-<sha>.json` and siblings).
//! Until the controller names B0 the set lives under `candidates/`; the B0
//! retake moves it to `b0/` with no test change. Each test below re-derives
//! one record from the current tree or build and compares it byte for byte.
//!
//! BPF objects are compared by a normalized ELF projection, not raw bytes:
//! raw bytes embed absolute build paths (DWARF and BTF strings) and
//! path-dependent symbol hashes, so two clean builds of one tree differ.
//! The projection hashes, per kept section sorted by name, (name, type,
//! flags, size, bytes) plus the ELF type and machine. Dropped: `.debug*`,
//! `.BTF`, `.BTF.ext` (whose string offsets shift with path length),
//! symbol tables and their string stores (Rust symbol names embed a
//! crate hash of the source path; packing shifts the rest), `.note*`,
//! `.comment`, `.llvm_addrsig`, `.eh_frame*`, and any relocation section
//! whose target is dropped. A pure symbol rename is behavior-neutral, so
//! dropping names keeps the behavior pin without the path pin. Unknown
//! sections are kept, so a new path-carrying section fails loudly instead
//! of silently.
//!
//! Exception: the journal object. Its codegen varies with the source path
//! (one function's optimization choice differs across checkouts; proven by
//! rebuilding one tree at two paths), so no byte pin can hold across
//! checkouts. Its baseline row pins its exact inputs instead: the ebpf
//! and ebpf-common sources, manifests, toolchain pin, build script and
//! the active feature set. Same inputs pin same behavior; a toolchain
//! change is caught by the other nine byte rows. The journal bytes are
//! still parsed (structural validation) but their hash is not compared.
//! A build determinism fix would restore byte pinning; escalated.
//!
//! JSON and ELF are read by minimal strict parsers (no new dependencies).
//!
//! Record mode: with `P11SCOPE_RECORD_BPF_BASELINE=tests/baselines/<...>.sha256`
//! set, the BPF test writes fresh normalized hashes instead of asserting.
//! The operator reviews the diff before committing; anything else refuses.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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
fn parse_sha256_file(path: &Path) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let mut rows = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let lineno = lineno + 1;
        if line.is_empty() {
            continue;
        }
        let (hash, name) = line.split_once("  ").unwrap_or_else(|| {
            panic!(
                "{}:{lineno}: not a sha256sum line: {line:?}",
                path.display()
            )
        });
        assert!(
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "{}:{lineno}: bad sha256: {hash:?}",
            path.display()
        );
        assert!(
            !name.is_empty(),
            "{}:{lineno}: empty file name",
            path.display()
        );
        rows.push((hash.to_owned(), name.to_owned()));
    }
    assert!(!rows.is_empty(), "{}: no hashes recorded", path.display());
    rows
}

/// The single record set: exactly one `test-ledger-<sha>.json` under
/// `tests/baselines/b0/` or `tests/baselines/candidates/`.
fn discover_record_set() -> (PathBuf, String) {
    let mut found = Vec::new();
    for dir in ["tests/baselines/b0", "tests/baselines/candidates"] {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries {
            let entry = entry.unwrap_or_else(|error| panic!("read {dir}: {error}"));
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(sha) = name
                .strip_prefix("test-ledger-")
                .and_then(|rest| rest.strip_suffix(".json"))
            {
                assert!(
                    sha.len() == 40
                        && sha
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
                    "{dir}/{name}: not a full commit SHA"
                );
                found.push((entry.path(), sha.to_owned()));
            }
        }
    }
    assert_eq!(
        found.len(),
        1,
        "want exactly one test-ledger-<sha>.json under tests/baselines/, \
         found {}",
        found.len()
    );
    found.pop().expect("one record set")
}

fn sibling_of(ledger: &Path, sha: &str, kind: &str) -> PathBuf {
    let dir = ledger.parent().expect("record set directory");
    let path = dir.join(format!("{kind}-{sha}.sha256"));
    assert!(
        path.is_file(),
        "record set {} lacks {}",
        ledger.display(),
        path.display()
    );
    path
}

#[test]
fn test_ledger_is_valid() {
    let (ledger_path, sha) = discover_record_set();
    let path = ledger_path.to_string_lossy().into_owned();
    let text = std::fs::read_to_string(&ledger_path)
        .unwrap_or_else(|error| panic!("read {path}: {error}"));
    let ledger = parse_json(&text, &path);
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
    let Json::Str(commit) = root
        .get("commit")
        .unwrap_or_else(|| panic!("{path}: missing commit"))
    else {
        panic!("{path}: commit must be a string")
    };
    assert_eq!(
        commit, &sha,
        "{path}: filename SHA {sha} != ledger commit {commit}"
    );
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
    // Wave-0 golden scope (review #6): the five frozen contract fixtures.
    // Renderer goldens emitted from product test modules (11-24 M0.1 step 4)
    // need product-source edits and are out of this new-files-only lane;
    // the controller rules the full renderer scope separately.
    let (ledger_path, sha) = discover_record_set();
    let goldens = sibling_of(&ledger_path, &sha, "goldens");
    for (want, name) in parse_sha256_file(&goldens) {
        let bytes =
            std::fs::read(&name).unwrap_or_else(|error| panic!("read golden {name}: {error}"));
        let got = sha256_hex(&bytes);
        assert_eq!(got, want, "golden {name} changed");
    }
}

#[test]
fn privacy_allowlist_matches_baseline() {
    let (ledger_path, sha) = discover_record_set();
    let allowlist = sibling_of(&ledger_path, &sha, "privacy-allowlist");
    let rows = parse_sha256_file(&allowlist);
    assert_eq!(rows.len(), 1, "privacy record must hold one row");
    let (want, name) = &rows[0];
    assert_eq!(name, "docs/privacy/allowlist-v1.md");
    let bytes = std::fs::read(name).unwrap_or_else(|error| panic!("read {name}: {error}"));
    assert_eq!(&sha256_hex(&bytes), want, "{name} changed");
}

/// One parsed ELF64 section header (little-endian BPF objects only).
struct Section {
    name: String,
    sh_type: u32,
    flags: u64,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
}

fn read_u16(bytes: &[u8], at: usize, what: &str) -> u16 {
    u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .unwrap_or_else(|| panic!("ELF truncated: {what}"))
            .try_into()
            .expect("u16 slice"),
    )
}

fn read_u32(bytes: &[u8], at: usize, what: &str) -> u32 {
    u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .unwrap_or_else(|| panic!("ELF truncated: {what}"))
            .try_into()
            .expect("u32 slice"),
    )
}

fn read_u64(bytes: &[u8], at: usize, what: &str) -> u64 {
    u64::from_le_bytes(
        bytes
            .get(at..at + 8)
            .unwrap_or_else(|| panic!("ELF truncated: {what}"))
            .try_into()
            .expect("u64 slice"),
    )
}

/// Normalized projection of one BPF ELF object. See the module docs for
/// the kept/dropped rules. Fails closed on anything unmodelled.
fn normalize_bpf_object(bytes: &[u8], name: &str) -> Vec<u8> {
    assert!(
        bytes.len() >= 64 && bytes.starts_with(b"\x7fELF"),
        "{name}: not an ELF object"
    );
    assert_eq!(bytes[4], 2, "{name}: not ELF64");
    assert_eq!(bytes[5], 1, "{name}: not little-endian");
    let e_type = read_u16(bytes, 0x10, "e_type");
    let e_machine = read_u16(bytes, 0x12, "e_machine");
    assert_eq!(e_machine, 247, "{name}: not a BPF object");
    let e_shoff = read_u64(bytes, 0x28, "e_shoff") as usize;
    let e_shentsize = read_u16(bytes, 0x3A, "e_shentsize") as usize;
    let e_shnum = read_u16(bytes, 0x3C, "e_shnum") as usize;
    let e_shstrndx = read_u16(bytes, 0x3E, "e_shstrndx") as usize;
    assert_ne!(e_shnum, 0, "{name}: extended section numbering refused");
    assert_eq!(e_shentsize, 64, "{name}: bad section entry size");
    let mut raw = Vec::with_capacity(e_shnum);
    for index in 0..e_shnum {
        let at = e_shoff
            .checked_add(index.checked_mul(64).expect("shoff"))
            .expect("shoff");
        raw.push((
            read_u32(bytes, at, "sh_name"),
            read_u32(bytes, at + 4, "sh_type"),
            read_u64(bytes, at + 8, "sh_flags"),
            read_u64(bytes, at + 24, "sh_offset") as usize,
            read_u64(bytes, at + 32, "sh_size") as usize,
            read_u32(bytes, at + 40, "sh_link"),
            read_u32(bytes, at + 44, "sh_info"),
        ));
    }
    assert!(e_shstrndx < raw.len(), "{name}: bad string table index");
    let (_, _, _, str_off, str_size, _, _) = raw[e_shstrndx];
    let str_end = str_off.checked_add(str_size).expect("strtab end");
    assert!(
        str_end <= bytes.len(),
        "{name}: string table runs past the file"
    );
    let mut sections = Vec::with_capacity(e_shnum);
    for (sh_name, sh_type, flags, offset, size, link, info) in &raw {
        let start = str_off.checked_add(*sh_name as usize).expect("name off");
        let mut end = start;
        while bytes.get(end) != Some(&0) {
            assert!(
                end < str_end,
                "{name}: section name runs past the string table"
            );
            end += 1;
        }
        let section_name = std::str::from_utf8(&bytes[start..end])
            .unwrap_or_else(|_| panic!("{name}: bad section name"))
            .to_owned();
        let data_end = offset.checked_add(*size).expect("section end");
        assert!(
            data_end <= bytes.len(),
            "{name}: section {section_name} runs past the file"
        );
        sections.push(Section {
            name: section_name,
            sh_type: *sh_type,
            flags: *flags,
            offset: *offset,
            size: *size,
            link: *link,
            info: *info,
        });
    }
    // Pass 1: drop the NULL section, the section-name store, symbol
    // tables (names embed path-dependent compiler hashes; packing shifts
    // offsets) and their linked string stores, plus the name denylist.
    let mut dropped = vec![false; sections.len()];
    let symtab_links: Vec<u32> = sections
        .iter()
        .filter(|section| section.sh_type == 2)
        .map(|section| section.link)
        .collect();
    for (index, section) in sections.iter().enumerate() {
        if index == 0
            || index == e_shstrndx
            || section.sh_type == 2
            || symtab_links.contains(&(index as u32))
            || section_excluded(&section.name)
        {
            dropped[index] = true;
        }
    }
    // Pass 2: a relocation section is kept iff its target is kept.
    for (index, section) in sections.iter().enumerate() {
        if (section.sh_type == 9 || section.sh_type == 4) && !dropped[index] {
            let target = section.info as usize;
            assert!(
                target < sections.len(),
                "{name}: reloc {} points past the table",
                section.name
            );
            dropped[index] = dropped[target];
        }
    }
    // (name, type, flags, size, bytes) per kept section, sorted by name.
    let mut kept: Vec<(&Section, &[u8])> = Vec::new();
    for (index, section) in sections.iter().enumerate() {
        if dropped[index] {
            continue;
        }
        let body = bytes
            .get(section.offset..section.offset + section.size)
            .unwrap_or_else(|| panic!("{name}: section {}", section.name));
        kept.push((section, body));
    }
    kept.sort_by(|left, right| left.0.name.cmp(&right.0.name));
    let mut projection = Vec::new();
    projection.extend_from_slice(&e_type.to_le_bytes());
    projection.extend_from_slice(&e_machine.to_le_bytes());
    for (section, body) in &kept {
        projection.extend_from_slice(section.name.as_bytes());
        projection.push(0);
        projection.extend_from_slice(&section.sh_type.to_le_bytes());
        projection.extend_from_slice(&section.flags.to_le_bytes());
        projection.extend_from_slice(&(section.size as u64).to_le_bytes());
        projection.extend_from_slice(body);
    }
    projection
}

/// Section names dropped from the BPF projection: debug data, BTF (whose
/// strings and string offsets embed absolute build paths), notes,
/// toolchain stamps and unwinding data. Anything else is kept.
fn section_excluded(name: &str) -> bool {
    name.starts_with(".debug")
        || name == ".BTF"
        || name == ".BTF.ext"
        || name.starts_with(".note")
        || name == ".comment"
        || name == ".llvm_addrsig"
        || name.starts_with(".eh_frame")
}

/// The two private BPF objects, embedded at compile time from this
/// package's OUT_DIR (the same files the library embeds; precedent:
/// tests/identity_iter_standalone.rs). This also works for test binaries
/// built remotely and run locally, where no OUT_DIR exists at runtime.
static MEMBER_STOP_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-member-stop"));
static PREARM_WITNESS_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-prearm-witness"));

/// Every embedded BPF object: the eight public statics plus the two
/// private ones above. Names are OUT_DIR-relative paths in record order.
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
        ("p11scope-ebpf-member-stop", MEMBER_STOP_OBJECT),
        ("p11scope-ebpf-prearm-witness", PREARM_WITNESS_OBJECT),
    ]
}

/// Record mode: `P11SCOPE_RECORD_BPF_BASELINE=tests/baselines/<...>.sha256`
/// writes fresh hashes instead of asserting. Anything else is checked,
/// never written.
const RECORD_ENV: &str = "P11SCOPE_RECORD_BPF_BASELINE";

/// OUT_DIR-relative name of the journal object (input-pinned, see docs).
const JOURNAL_NAME: &str = "journal-v1/p11scope-ebpf-journal-v1";

/// Features pinned into the journal input hash (cross-checked against
/// the root manifest by `journal_pin_feature_list_matches_manifest`).
const JOURNAL_FEATURES: &[&str] = &[
    "h6-reexec-diagnostic",
    "skip-attribution",
    "stub-object-attributes",
    "unsafe-unvalidated-metadata",
    "wide-detailed-2112",
];

fn journal_feature_enabled(feature: &str) -> bool {
    match feature {
        "h6-reexec-diagnostic" => cfg!(feature = "h6-reexec-diagnostic"),
        "skip-attribution" => cfg!(feature = "skip-attribution"),
        "stub-object-attributes" => cfg!(feature = "stub-object-attributes"),
        "unsafe-unvalidated-metadata" => {
            cfg!(feature = "unsafe-unvalidated-metadata")
        }
        "wide-detailed-2112" => cfg!(feature = "wide-detailed-2112"),
        other => panic!("journal pin lists an unknown feature: {other:?}"),
    }
}

/// Hash one file (workspace-relative path plus bytes) into the pin.
fn hash_pinned_file(hasher: &mut sha2::Sha256, path: &Path) {
    use sha2::Digest as _;
    let bytes = std::fs::read(path)
        .unwrap_or_else(|error| panic!("read pin input {}: {error}", path.display()));
    hasher.update(path.to_string_lossy().as_bytes());
    hasher.update([0]);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);
}

/// Hash a source tree (sorted, no symlinks) into the pin. Fails closed
/// on anything unexpected so new files are pinned, never skipped.
fn hash_pinned_tree(hasher: &mut sha2::Sha256, root: &Path) {
    let mut entries: Vec<_> = std::fs::read_dir(root)
        .unwrap_or_else(|error| panic!("read pin tree {}: {error}", root.display()))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|error| panic!("read pin tree {}: {error}", root.display()));
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_type = entry
            .file_type()
            .unwrap_or_else(|error| panic!("stat {}: {error}", entry.path().display()));
        assert!(
            !file_type.is_symlink(),
            "pin tree holds a symlink: {}",
            entry.path().display()
        );
        if file_type.is_dir() {
            hash_pinned_tree(hasher, &entry.path());
        } else if file_type.is_file() {
            hash_pinned_file(hasher, &entry.path());
        } else {
            panic!("pin tree holds a special file: {}", entry.path().display());
        }
    }
}

/// The journal input pin: active features plus every byte that feeds the
/// journal build (sources, manifests, toolchain pin, build script).
fn journal_input_pin() -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for feature in JOURNAL_FEATURES {
        hasher.update(feature.as_bytes());
        hasher.update([u8::from(journal_feature_enabled(feature))]);
    }
    for tree in [
        "crates/ebpf/src",
        "crates/ebpf/native",
        "crates/ebpf-common/src",
    ] {
        hash_pinned_tree(&mut hasher, Path::new(tree));
    }
    for file in [
        "crates/ebpf/Cargo.toml",
        "crates/ebpf/Cargo.lock",
        "crates/ebpf/rust-toolchain.toml",
        "crates/ebpf-common/Cargo.toml",
        "build.rs",
    ] {
        hash_pinned_file(&mut hasher, Path::new(file));
    }
    sha256_hex(&hasher.finalize())
}

/// Feature names under `[features]` in the root manifest (keys only).
fn manifest_features() -> BTreeSet<String> {
    let text = std::fs::read_to_string("Cargo.toml").expect("read Cargo.toml");
    let mut features = BTreeSet::new();
    let mut in_features = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_features = trimmed == "[features]";
            continue;
        }
        if !in_features || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, _)) = trimmed.split_once('=') {
            features.insert(key.trim().to_owned());
        }
    }
    features
}

#[test]
fn journal_pin_feature_list_matches_manifest() {
    let mut manifest = manifest_features();
    manifest.remove("default");
    let pinned: BTreeSet<String> = JOURNAL_FEATURES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        pinned, manifest,
        "journal pin feature list drifted from Cargo.toml [features]"
    );
}

#[test]
fn bpf_objects_match_baseline() {
    let objects = baseline_bpf_objects();
    let mut rows = Vec::with_capacity(objects.len());
    for (name, bytes) in &objects {
        // Structural validation for every object, including journal.
        let normalized = normalize_bpf_object(bytes, name);
        let hash = if *name == JOURNAL_NAME {
            journal_input_pin()
        } else {
            sha256_hex(&normalized)
        };
        rows.push((hash, (*name).to_owned()));
    }
    if let Ok(path) = std::env::var(RECORD_ENV) {
        assert!(
            path.starts_with("tests/baselines/") && path.ends_with(".sha256"),
            "record path must be tests/baselines/*.sha256, got {path:?}"
        );
        let mut text = String::new();
        for (hash, name) in &rows {
            text.push_str(&format!("{hash}  {name}\n"));
        }
        std::fs::write(&path, &text).unwrap_or_else(|error| panic!("write {path}: {error}"));
        eprintln!("RECORDING {} normalized BPF hashes to {path}", rows.len());
        return;
    }
    let (ledger_path, sha) = discover_record_set();
    let baseline = sibling_of(&ledger_path, &sha, "bpf-objects");
    let expected = parse_sha256_file(&baseline);
    assert_eq!(
        expected.len(),
        rows.len(),
        "{} must list exactly the {} baseline objects",
        baseline.display(),
        rows.len()
    );
    for ((want, name), (got, known)) in expected.iter().zip(rows.iter()) {
        assert_eq!(name, known, "bpf baseline row order drift");
        assert_eq!(got, want, "BPF object {name} changed");
    }
}
