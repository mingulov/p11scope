//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Baseline ledger checks (v0.7.3 M0.1, fix2).
//!
//! `tests/baselines/` holds exactly one record set: a test-name ledger plus
//! golden, BPF-object and privacy-allowlist hashes, each file named by the
//! exact commit it was collected at (`test-ledger-<sha>.json` and siblings).
//! Until the controller names B0 the set lives under `candidates/`; the B0
//! retake moves it to `b0/` with no test change.
//!
//! BPF objects compare by semantic content through well-known parsers, never
//! hand-rolled ones. Per object the canonical bytes feed one SHA-256:
//! - ELF sections via the `object` crate, sorted by name: (name, kind,
//!   address, size, align, bytes), except `.debug*`, `.BTF`, `.BTF.ext`,
//!   symbol tables and string stores (see below), plus relocation sections
//!   whose target is dropped. The full section-name list is pinned too, so
//!   an added or removed section reds.
//! - Symbols via `object`, sorted: (name, address, size, kind, scope,
//!   weak, section, flags). v0 crate-hash substrings (`Cs<11>_`) are
//!   redacted: they embed the source path (proven across checkouts),
//!   while real identifiers compare exactly, so renames still red.
//! - BTF types via `bpftool -j btf dump` canonical multiset (the
//!   check-gate0-identity algorithm: drop ids, resolve type refs,
//!   sort). Any absolute path inside BTF types fails closed: current
//!   objects carry paths only in line-info strings, never in types.
//! - `.BTF.ext` is not compared: line info holds debug file paths and
//!   func info is derived from the pinned functions and types.
//!
//! Exception: the journal object, whose codegen varies with the source
//! path (proven: one function's optimization choice differs across
//! checkouts while same-tree rebuilds are byte-identical). Its rows pin
//! its complete inputs instead (sources, config, toolchains); its bytes
//! are still parsed for structural validation. A build determinism fix
//! would restore byte pinning; escalated.
//!
//! Record mode: with `P11SCOPE_RECORD_BPF_BASELINE=tests/baselines/<...>.sha256`
//! set, the BPF test writes fresh hashes instead of asserting. Anything
//! else is checked, never written.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use object::{Object, ObjectSection, ObjectSymbol};

/// A JSON object that refuses duplicate keys (serde_json::Value would
/// silently keep the last). Used for every dynamic map this file reads.
struct StrictMap<V>(BTreeMap<String, V>);

impl<'de, V: serde::Deserialize<'de>> serde::Deserialize<'de> for StrictMap<V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor<V>(std::marker::PhantomData<V>);
        impl<'de, V: serde::Deserialize<'de>> serde::de::Visitor<'de> for StrictVisitor<V> {
            type Value = BTreeMap<String, V>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object with unique keys")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<BTreeMap<String, V>, A::Error> {
                let mut map = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, V>()? {
                    if map.insert(key.clone(), value).is_some() {
                        return Err(serde::de::Error::custom(format!("duplicate key {key:?}")));
                    }
                }
                Ok(map)
            }
        }
        deserializer
            .deserialize_map(StrictVisitor(std::marker::PhantomData))
            .map(StrictMap)
    }
}

/// One test row of the ledger.
#[derive(serde::Deserialize)]
struct TestRow {
    name: String,
    ignored: bool,
}

/// The test-name ledger (unknown keys allowed for forward compatibility;
/// every known key is required).
#[derive(serde::Deserialize)]
struct LedgerDoc {
    schema: String,
    commit: String,
    dirty: bool,
    dirty_files: Vec<String>,
    collected_at: String,
    targets: StrictMap<Vec<TestRow>>,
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
    discover_record_set_in(Path::new("tests/baselines"))
}

fn discover_record_set_in(root: &Path) -> (PathBuf, String) {
    let mut found = Vec::new();
    for dir in ["b0", "candidates"] {
        let entries = match std::fs::read_dir(root.join(dir)) {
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
        "want exactly one test-ledger-<sha>.json under {}, found {}",
        root.display(),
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

fn validate_ledger_file(path: &Path, sha: &str) -> (usize, usize, usize) {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let ledger: LedgerDoc = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{}: invalid ledger JSON: {error}", path.display()));
    assert_eq!(
        ledger.schema,
        "p11scope-test-ledger/1",
        "{}: wrong schema",
        path.display()
    );
    assert_eq!(
        ledger.commit,
        sha,
        "{}: filename SHA {sha} != ledger commit {}",
        path.display(),
        ledger.commit
    );
    assert!(
        !ledger.collected_at.is_empty(),
        "{}: missing collection timestamp",
        path.display()
    );
    assert!(
        !ledger.dirty,
        "{}: committed record must be clean, but dirty_files lists {:?}",
        path.display(),
        ledger.dirty_files
    );
    assert!(
        !ledger.targets.0.is_empty(),
        "{}: no targets",
        path.display()
    );
    let mut seen = BTreeSet::new();
    let mut total = 0;
    let mut ignored = 0;
    for (target, rows) in &ledger.targets.0 {
        for row in rows {
            assert!(
                !row.name.is_empty(),
                "{}: target {target:?} holds an empty name",
                path.display()
            );
            assert!(
                seen.insert((target.clone(), row.name.clone())),
                "{}: duplicate test {target}::{}",
                path.display(),
                row.name
            );
            total += 1;
            ignored += usize::from(row.ignored);
        }
    }
    assert!(total > 0, "{}: no tests recorded", path.display());
    (total, ledger.targets.0.len(), ignored)
}

#[test]
fn test_ledger_is_valid() {
    let (ledger_path, sha) = discover_record_set();
    let (total, targets, ignored) = validate_ledger_file(&ledger_path, &sha);
    eprintln!("ledger: {total} tests in {targets} targets ({ignored} ignored)");
}

#[test]
fn goldens_match_baseline() {
    // Wave-0 golden scope: the five frozen contract fixtures. Renderer
    // goldens need product test edits and are OUT OF THIS LANE (fix2
    // ruling #5); the controller lists them separately.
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

/// Section names dropped from the byte projection (proven to carry
/// build paths or path-derived hashes on our objects; anything else is
/// kept so new path-carrying sections fail loudly).
fn section_excluded(name: &str) -> bool {
    name.starts_with(".debug")
        || name == ".BTF"
        || name == ".BTF.ext"
        || name == ".symtab"
        || name == ".strtab"
}

/// Redact v0 crate-hash substrings (`Cs<11>_`) from a Rust symbol name.
/// Proven complete on all 106 mangled names in the 10 objects (zero
/// legacy symbols observed); real identifiers compare exactly, so a
/// rename still reds. Non-mangled names pass through untouched.
fn redact_symbol_hash(name: &str) -> String {
    if !name.starts_with("_R") {
        return name.to_owned();
    }
    let bytes = name.as_bytes();
    let mut out = String::with_capacity(name.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'C'
            && bytes.get(i + 1) == Some(&b's')
            && i + 14 <= bytes.len()
            && bytes[i + 2..i + 13]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            && bytes[i + 13] == b'_'
        {
            out.push_str("Cs<HASH>_");
            i += 14;
        } else {
            let ch = name[i..].chars().next().expect("char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Canonical ELF envelope of one object via the `object` crate: full
/// section list plus (name, kind, address, size, align, bytes) per kept
/// section and (name, address, size, kind, scope, weak, section, flags)
/// per symbol. Relocation sections compare as bytes; their targets are
/// pinned by the symbol table.
fn canonical_elf(object_name: &str, bytes: &[u8]) -> Vec<u8> {
    let file = object::File::parse(bytes)
        .unwrap_or_else(|error| panic!("{object_name}: object crate refuses to parse: {error}"));
    assert_eq!(
        file.architecture(),
        object::Architecture::Bpf,
        "{object_name}: not a BPF object"
    );
    let mut section_names = BTreeMap::new();
    for section in file.sections() {
        let name = section
            .name()
            .unwrap_or_else(|error| panic!("{object_name}: bad section name: {error}"));
        section_names.insert(section.index().0, name.to_owned());
    }
    let mut out = Vec::new();
    let mut sorted_names: Vec<&String> = section_names.values().collect();
    sorted_names.sort();
    for name in &sorted_names {
        out.extend_from_slice(b"SEC:");
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    for section in file.sections() {
        let name = section.name().expect("section name");
        if section_excluded(name) {
            continue;
        }
        if name.starts_with(".rel") {
            let target = name
                .strip_prefix(".rela")
                .or_else(|| name.strip_prefix(".rel"))
                .unwrap_or(name);
            let target_dropped = !section_names.values().any(|candidate| candidate == target)
                || section_excluded(target);
            if target_dropped {
                continue;
            }
        }
        let data = section
            .data()
            .unwrap_or_else(|error| panic!("{object_name}: cannot read section {name}: {error}"));
        out.extend_from_slice(b"SECBYTES:");
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(format!("{:?}", section.kind()).as_bytes());
        out.push(0);
        out.extend_from_slice(&section.address().to_le_bytes());
        out.extend_from_slice(&section.size().to_le_bytes());
        out.extend_from_slice(&section.align().to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(data);
    }
    let mut symbols = Vec::new();
    for symbol in file.symbols() {
        let raw = symbol
            .name_bytes()
            .unwrap_or_else(|error| panic!("{object_name}: bad symbol name bytes: {error}"));
        let name = std::str::from_utf8(raw)
            .unwrap_or_else(|_| panic!("{object_name}: non-UTF8 symbol name: {raw:?}"));
        let section = match symbol.section() {
            object::SymbolSection::Unknown => "unknown".to_owned(),
            object::SymbolSection::None => "none".to_owned(),
            object::SymbolSection::Undefined => "undef".to_owned(),
            object::SymbolSection::Absolute => "abs".to_owned(),
            object::SymbolSection::Common => "common".to_owned(),
            object::SymbolSection::Section(index) => section_names
                .get(&index.0)
                .cloned()
                .unwrap_or_else(|| panic!("{object_name}: symbol {name:?} past sections")),
            _ => panic!("{object_name}: unknown symbol section kind"),
        };
        symbols.push((
            redact_symbol_hash(name),
            symbol.address(),
            symbol.size(),
            format!("{:?}", symbol.kind()),
            format!("{:?}", symbol.scope()),
            symbol.is_weak(),
            section,
            format!("{:?}", symbol.flags()),
        ));
    }
    symbols.sort();
    for (name, address, size, kind, scope, weak, section, flags) in &symbols {
        out.extend_from_slice(b"SYM:");
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(&address.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(kind.as_bytes());
        out.push(0);
        out.extend_from_slice(scope.as_bytes());
        out.push(0);
        out.push(u8::from(*weak));
        out.extend_from_slice(section.as_bytes());
        out.push(0);
        out.extend_from_slice(flags.as_bytes());
        out.push(0);
    }
    out
}

/// Locate a runnable bpftool: PATH first, then the CI (/usr/local/bin)
/// and Debian (/usr/sbin) install sites. Fails closed when absent.
fn locate_bpftool() -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(path) = which_bpftool() {
        candidates.push(path);
    }
    candidates.push(PathBuf::from("/usr/sbin/bpftool"));
    candidates.push(PathBuf::from("/usr/local/bin/bpftool"));
    for candidate in &candidates {
        if let Ok(output) = std::process::Command::new(candidate)
            .arg("version")
            .output()
            && output.status.success()
        {
            let version = String::from_utf8_lossy(&output.stdout).into_owned();
            eprintln!(
                "bpftool: {} ({})",
                candidate.display(),
                version.lines().next().unwrap_or("?")
            );
            return candidate.clone();
        }
    }
    panic!(
        "bpftool not found; tried PATH and {} (required for BTF comparison)",
        candidates
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

fn which_bpftool() -> Result<PathBuf, ()> {
    let path = std::env::var_os("PATH").ok_or(())?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("bpftool");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(())
}

/// Raw `bpftool -j btf dump` JSON for one object's bytes (via a temp
/// file; bpftool takes paths, not stdin).
fn bpftool_raw_types(
    bpftool: &Path,
    object_name: &str,
    bytes: &[u8],
    dir: &Path,
) -> Vec<serde_json::Value> {
    let path = dir.join(format!("{}.o", object_name.replace(['/', '-'], "_")));
    std::fs::write(&path, bytes).unwrap_or_else(|error| {
        panic!("{}: cannot stage object for bpftool: {error}", object_name)
    });
    let output = std::process::Command::new(bpftool)
        .args(["-j", "btf", "dump", "file"])
        .arg(&path)
        .args(["format", "raw"])
        .output()
        .unwrap_or_else(|error| panic!("{object_name}: cannot run bpftool: {error}"));
    assert!(
        output.status.success(),
        "{object_name}: bpftool BTF dump failed: {}",
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(300)
            .collect::<String>()
    );
    let text = String::from_utf8(output.stdout)
        .unwrap_or_else(|_| panic!("{object_name}: bpftool emitted non-UTF8 JSON"));
    let doc: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{object_name}: bpftool JSON unparseable: {error}"));
    let top = doc
        .as_object()
        .unwrap_or_else(|| panic!("{object_name}: bpftool top level is not an object"));
    let top_keys: Vec<&str> = top.keys().map(String::as_str).collect();
    assert!(
        top_keys == vec!["types"],
        "{object_name}: bpftool top level holds unexpected keys (extend normalizer)"
    );
    top["types"]
        .as_array()
        .unwrap_or_else(|| panic!("{object_name}: bpftool types is not a list"))
        .clone()
}

/// Fail closed if any string anywhere in the BTF JSON is absolute.
/// Current objects carry paths only in line-info strings (never in
/// types); a path here means the normalizer must grow, loudly.
fn reject_absolute_btf_strings(object_name: &str, value: &serde_json::Value) {
    match value {
        serde_json::Value::String(text) => assert!(
            !text.starts_with('/'),
            "{object_name}: absolute path inside BTF types: {text:?}"
        ),
        serde_json::Value::Array(items) => {
            for item in items {
                reject_absolute_btf_strings(object_name, item);
            }
        }
        serde_json::Value::Object(map) => {
            for value in map.values() {
                reject_absolute_btf_strings(object_name, value);
            }
        }
        _ => {}
    }
}

/// BTF type-reference keys resolved to canonical forms (gate0's set).
fn is_btf_ref_key(key: &str) -> bool {
    matches!(key, "type_id" | "ret_type_id" | "index_type_id")
}

fn canonical_btf_value(
    object_name: &str,
    value: &serde_json::Value,
    by_id: &BTreeMap<u64, &serde_json::Value>,
    stack: &mut BTreeSet<u64>,
    memo: &mut BTreeMap<u64, String>,
) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, item) in map {
                if key == "id" {
                    continue;
                }
                if is_btf_ref_key(key)
                    && let Some(id) = item.as_u64()
                {
                    out.insert(
                        key.clone(),
                        serde_json::Value::String(canonical_btf_type(
                            object_name,
                            id,
                            by_id,
                            stack,
                            memo,
                        )),
                    );
                    continue;
                }
                out.insert(
                    key.clone(),
                    canonical_btf_value(object_name, item, by_id, stack, memo),
                );
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| canonical_btf_value(object_name, item, by_id, stack, memo))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn canonical_btf_type(
    object_name: &str,
    id: u64,
    by_id: &BTreeMap<u64, &serde_json::Value>,
    stack: &mut BTreeSet<u64>,
    memo: &mut BTreeMap<u64, String>,
) -> String {
    if id == 0 {
        return "void".to_owned();
    }
    if let Some(form) = memo.get(&id) {
        return form.clone();
    }
    let entry = by_id
        .get(&id)
        .unwrap_or_else(|| panic!("{object_name}: BTF references unknown type {id}"));
    if stack.contains(&id) {
        let kind = entry.get("kind").and_then(|kind| kind.as_str());
        let name = entry.get("name").and_then(|name| name.as_str());
        return format!("{:?}:{:?}", kind, name);
    }
    stack.insert(id);
    let form = canonical_btf_value(object_name, entry, by_id, stack, memo);
    stack.remove(&id);
    let text = serde_json::to_string(&form).expect("canonical BTF form");
    memo.insert(id, text.clone());
    text
}

/// Sorted canonical BTF type multiset, one string per type. Shared memo
/// like gate0 (deterministic: BTreeMap traversal order is fixed).
fn btf_canonical_multiset(object_name: &str, types: &[serde_json::Value]) -> Vec<String> {
    let mut by_id = BTreeMap::new();
    for entry in types {
        let id = entry
            .get("id")
            .and_then(|id| id.as_u64())
            .unwrap_or_else(|| panic!("{object_name}: BTF type without an id: {entry}"));
        assert!(
            by_id.insert(id, entry).is_none(),
            "{object_name}: duplicate BTF type id {id}"
        );
    }
    let mut memo = BTreeMap::new();
    let mut forms = Vec::with_capacity(by_id.len());
    for id in by_id.keys() {
        let mut stack = BTreeSet::new();
        forms.push(canonical_btf_type(
            object_name,
            *id,
            &by_id,
            &mut stack,
            &mut memo,
        ));
    }
    forms.sort();
    forms
}

/// The two private BPF objects, embedded at compile time from this
/// package's OUT_DIR (the same files the library embeds; precedent:
/// tests/identity_iter_standalone.rs).
static MEMBER_STOP_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-member-stop"));
static PREARM_WITNESS_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-prearm-witness"));

/// Every embedded BPF object. Names are OUT_DIR-relative paths.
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

/// Canonical content hash of one object: ELF envelope (via `object`)
/// plus BTF type multiset (via bpftool). Needs a scratch dir for the
/// bpftool input file.
fn canonical_object_hash(bpftool: &Path, object_name: &str, bytes: &[u8], dir: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(canonical_elf(object_name, bytes));
    let types = bpftool_raw_types(bpftool, object_name, bytes, dir);
    reject_absolute_btf_strings(object_name, &serde_json::Value::Array(types.clone()));
    let multiset = btf_canonical_multiset(object_name, &types);
    if let Ok(dump) = std::env::var(DUMP_ENV) {
        let path = Path::new(&dump).join(format!(
            "{}.multiset.json",
            object_name.replace(['/', '-'], "_")
        ));
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&multiset).expect("dump"),
        )
        .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
    }
    for form in &multiset {
        hasher.update(b"BTF:");
        hasher.update((form.len() as u64).to_le_bytes());
        hasher.update(form.as_bytes());
    }
    sha256_hex(&hasher.finalize())
}

/// OUT_DIR-relative name of the journal object (input-pinned).
const JOURNAL_NAME: &str = "journal-v1/p11scope-ebpf-journal-v1";

/// Features pinned into the journal config row (cross-checked against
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

/// Names pinned into the journal config row (single source of truth
/// for the cross-check test).
fn pinned_env_names() -> Vec<&'static str> {
    vec![
        "P11SCOPE_BIRTH_MARKER",
        "P11SCOPE_COUNTER_ARTIFACTS",
        "P11SCOPE_COUNTER_OBJECTS",
        "P11SCOPE_IMAGE_BANK_PROOF",
        "P11SCOPE_JOURNAL",
        "P11SCOPE_JOURNAL_PROOF",
        "P11SCOPE_LOADER_GATE",
        "P11SCOPE_PREPARED_BPF_CARGO",
        "P11SCOPE_PREPARED_BPF_RUSTC",
        "P11SCOPE_SMALL_DISCOVERY_RING",
        "P11SCOPE_SMALL_RING",
        "P11SCOPE_SMALL_STATE_MAPS",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
    ]
}

/// Build-input env vars pinned into the journal config row, read at
/// compile time (the values that fed this build). Must exactly cover
/// build.rs's env reads; the cross-check test below enforces both
/// directions. Build outputs (*_ENABLED and friends) are deliberately
/// absent: they differ between direct and cargo-spawned runs.
fn pinned_build_env() -> Vec<(&'static str, Option<&'static str>)> {
    vec![
        (
            "P11SCOPE_BIRTH_MARKER",
            option_env!("P11SCOPE_BIRTH_MARKER"),
        ),
        (
            "P11SCOPE_COUNTER_ARTIFACTS",
            option_env!("P11SCOPE_COUNTER_ARTIFACTS"),
        ),
        (
            "P11SCOPE_COUNTER_OBJECTS",
            option_env!("P11SCOPE_COUNTER_OBJECTS"),
        ),
        (
            "P11SCOPE_IMAGE_BANK_PROOF",
            option_env!("P11SCOPE_IMAGE_BANK_PROOF"),
        ),
        ("P11SCOPE_JOURNAL", option_env!("P11SCOPE_JOURNAL")),
        (
            "P11SCOPE_JOURNAL_PROOF",
            option_env!("P11SCOPE_JOURNAL_PROOF"),
        ),
        ("P11SCOPE_LOADER_GATE", option_env!("P11SCOPE_LOADER_GATE")),
        (
            "P11SCOPE_PREPARED_BPF_CARGO",
            option_env!("P11SCOPE_PREPARED_BPF_CARGO"),
        ),
        (
            "P11SCOPE_PREPARED_BPF_RUSTC",
            option_env!("P11SCOPE_PREPARED_BPF_RUSTC"),
        ),
        (
            "P11SCOPE_SMALL_DISCOVERY_RING",
            option_env!("P11SCOPE_SMALL_DISCOVERY_RING"),
        ),
        ("P11SCOPE_SMALL_RING", option_env!("P11SCOPE_SMALL_RING")),
        (
            "P11SCOPE_SMALL_STATE_MAPS",
            option_env!("P11SCOPE_SMALL_STATE_MAPS"),
        ),
        ("RUSTFLAGS", option_env!("RUSTFLAGS")),
        (
            "CARGO_ENCODED_RUSTFLAGS",
            option_env!("CARGO_ENCODED_RUSTFLAGS"),
        ),
    ]
}

/// Journal input rows: sources, config, toolchains. Every input that
/// feeds the journal build lands in exactly one row.
fn journal_input_rows() -> Vec<(String, String)> {
    use sha2::Digest as _;
    let mut sources = sha2::Sha256::new();
    for tree in [
        "crates/ebpf/src",
        "crates/ebpf/native",
        "crates/ebpf-common/src",
        "build_support",
    ] {
        hash_pinned_tree(&mut sources, Path::new(tree));
    }
    for file in [
        "crates/ebpf/Cargo.toml",
        "crates/ebpf/Cargo.lock",
        "crates/ebpf/rust-toolchain.toml",
        "crates/ebpf-common/Cargo.toml",
        "build.rs",
        ".release-rust-version",
    ] {
        hash_pinned_file(&mut sources, Path::new(file));
    }
    let mut config = sha2::Sha256::new();
    for feature in JOURNAL_FEATURES {
        config.update(feature.as_bytes());
        config.update([u8::from(journal_feature_enabled(feature))]);
    }
    // Build inputs via option_env! (compile time): the values that fed
    // this build, identical whether the test runs directly or under
    // cargo. Runtime env is NOT used: cargo injects build outputs
    // (*_ENABLED and friends) that direct runs lack. The list must
    // exactly cover build.rs's env reads (see the cross-check test).
    for (key, value) in pinned_build_env() {
        config.update(key.as_bytes());
        config.update([0]);
        match value {
            Some(text) => {
                config.update([1]);
                config.update(text.as_bytes());
            }
            None => config.update([0]),
        }
    }
    let mut toolchains = sha2::Sha256::new();
    toolchains.update(b"clang-18:");
    toolchains.update(clang_major_minor().as_bytes());
    toolchains.update(b"bpf-linker:");
    toolchains.update(bpf_linker_version().as_bytes());
    vec![
        (
            sha256_hex(&sources.finalize()),
            "journal-inputs/sources".to_owned(),
        ),
        (
            sha256_hex(&config.finalize()),
            "journal-inputs/config".to_owned(),
        ),
        (
            sha256_hex(&toolchains.finalize()),
            "journal-inputs/toolchains".to_owned(),
        ),
    ]
}

/// First "major.minor" of `clang-18 --version` (the builder resolves the
/// same name on PATH; patch drift is caught by the clang objects' byte
/// rows instead of here).
fn clang_major_minor() -> String {
    let output = std::process::Command::new("clang-18")
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("cannot run clang-18: {error}"));
    assert!(
        output.status.success(),
        "clang-18 --version failed (required for the journal pin)"
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let mut digits = text.split(|char: char| !char.is_ascii_digit());
    let major = digits
        .find(|part| !part.is_empty())
        .unwrap_or_else(|| panic!("clang-18 --version has no version: {text:?}"));
    let minor = digits
        .find(|part| !part.is_empty())
        .unwrap_or_else(|| panic!("clang-18 --version has no minor version: {text:?}"));
    format!("{major}.{minor}")
}

/// Full first line of `bpf-linker --version` (project-pinned exactly,
/// so any skew is a real environment difference).
fn bpf_linker_version() -> String {
    let output = bpf_linker_command()
        .arg("--version")
        .output()
        .unwrap_or_else(|error| panic!("cannot run bpf-linker: {error}"));
    assert!(
        output.status.success(),
        "bpf-linker --version failed (required for the journal pin)"
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn bpf_linker_command() -> std::process::Command {
    let mut candidates = vec![PathBuf::from("bpf-linker")];
    if let Some(home) = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cargo")))
    {
        candidates.push(home.join("bin/bpf-linker"));
    }
    for candidate in &candidates {
        let probe = std::process::Command::new(candidate)
            .arg("--version")
            .output();
        if matches!(probe, Ok(output) if output.status.success()) {
            return std::process::Command::new(candidate);
        }
    }
    panic!("bpf-linker not found on PATH or in cargo bin/ (required)");
}

/// Feature names under `[features]` in the root manifest (keys only).
fn manifest_features() -> BTreeSet<String> {
    let text = std::fs::read_to_string("Cargo.toml").expect("read Cargo.toml");
    let parsed: toml::Table = text.parse().expect("parse Cargo.toml");
    parsed
        .get("features")
        .and_then(|features| features.as_table())
        .unwrap_or_else(|| panic!("Cargo.toml has no [features] table"))
        .keys()
        .cloned()
        .collect()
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

/// Every build-input env var must be pinned, and every pinned var must
/// be a build input: three-way consistency between build.rs reads,
/// the pinned list, and the option_env! calls below it.
#[test]
fn journal_pin_env_list_matches_build_reads() {
    let mut sources = vec![PathBuf::from("build.rs")];
    let mut support: Vec<PathBuf> = std::fs::read_dir("build_support")
        .expect("read build_support")
        .map(|entry| entry.expect("build_support entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    support.sort();
    sources.extend(support);
    let mut read = BTreeSet::new();
    for path in &sources {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        read.extend(env_literal_reads(&text));
        read.extend(prepared_env_consts(&text));
    }
    read.remove("RUSTC");
    let pinned: BTreeSet<String> = pinned_env_names()
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        pinned, read,
        "journal pin env list drifted from build.rs env reads"
    );
    let own = std::fs::read_to_string("tests/baseline_ledger.rs").expect("read self");
    let mut calls = BTreeSet::new();
    for (index, _) in own.match_indices("option_env!(\"") {
        let rest = &own[index + "option_env!(\"".len()..];
        let end = rest.find('"').expect("option_env! name end");
        calls.insert(rest[..end].to_owned());
    }
    assert_eq!(
        pinned, calls,
        "pinned env list drifted from option_env! calls"
    );
}

/// Literal `env::var("NAME")` reads for pin-worthy names (P11SCOPE_*,
/// RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS). Structural cargo vars and the
/// toolchain resolvers (PATH, RUSTC, OUT_DIR, manifests) are excluded:
/// PATH/RUSTC effects surface in the version rows, the rest are paths.
fn env_literal_reads(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for marker in ["env::var(\"", "env::var_os(\""] {
        for (index, _) in text.match_indices(marker) {
            let rest = &text[index + marker.len()..];
            let end = rest.find('"').unwrap_or(0);
            let name = &rest[..end];
            if name.starts_with("P11SCOPE_")
                || name == "RUSTFLAGS"
                || name == "CARGO_ENCODED_RUSTFLAGS"
            {
                found.insert(name.to_owned());
            }
        }
    }
    found
}

/// `const X: &str = "P11SCOPE_*"` definitions consumed via env reads
/// through the constant (the prepared-toolchain pattern).
fn prepared_env_consts(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (index, _) in text.match_indices("= \"P11SCOPE_") {
        let rest = &text[index + 3..];
        let end = rest.find('"').unwrap_or(0);
        found.insert(rest[..end].to_owned());
    }
    found
}

/// Record mode: `P11SCOPE_RECORD_BPF_BASELINE=tests/baselines/<...>.sha256`
/// writes fresh hashes instead of asserting. Anything else is checked,
/// never written.
const RECORD_ENV: &str = "P11SCOPE_RECORD_BPF_BASELINE";

/// Debug dump mode: `P11SCOPE_DUMP_BTF_MULTSETS=<dir>` writes each
/// object's canonical BTF multiset as JSON (for cross-checking the
/// port against check-gate0-identity). Off unless set.
const DUMP_ENV: &str = "P11SCOPE_DUMP_BTF_MULTSETS";

/// Expected baseline rows in record order: the 9 byte-pinned objects
/// plus the 3 journal input rows (journal's bytes are also parsed for
/// structural validation, but their hash is not compared).
fn expected_row_names() -> Vec<String> {
    let mut names: Vec<String> = baseline_bpf_objects()
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .filter(|name| name.as_str() != JOURNAL_NAME)
        .collect();
    names.push("journal-inputs/sources".to_owned());
    names.push("journal-inputs/config".to_owned());
    names.push("journal-inputs/toolchains".to_owned());
    names
}

#[test]
fn bpf_objects_match_baseline() {
    let bpftool = locate_bpftool();
    let scratch = tempfile::tempdir().expect("scratch dir for bpftool input");
    let mut rows = Vec::new();
    for (name, bytes) in &baseline_bpf_objects() {
        if *name == JOURNAL_NAME {
            // Structural validation only: the object must parse.
            let file = object::File::parse(*bytes)
                .unwrap_or_else(|error| panic!("{name}: object crate refuses to parse: {error}"));
            assert!(file.sections().count() > 0, "{name}: no sections");
            let types = bpftool_raw_types(&bpftool, name, bytes, scratch.path());
            assert!(!types.is_empty(), "{name}: bpftool found no BTF types");
            continue;
        }
        rows.push((
            canonical_object_hash(&bpftool, name, bytes, scratch.path()),
            (*name).to_owned(),
        ));
    }
    rows.extend(journal_input_rows());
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
        eprintln!("RECORDING {} BPF baseline rows to {path}", rows.len());
        return;
    }
    let (ledger_path, sha) = discover_record_set();
    let baseline = sibling_of(&ledger_path, &sha, "bpf-objects");
    let expected = parse_sha256_file(&baseline);
    let want_names = expected_row_names();
    assert_eq!(
        expected.len(),
        want_names.len(),
        "{} must list exactly {} rows",
        baseline.display(),
        want_names.len()
    );
    for ((want, name), (got, known)) in expected.iter().zip(rows.iter()) {
        assert_eq!(name, known, "bpf baseline row order drift");
        assert_eq!(got, want, "BPF baseline row {name} changed");
    }
}

/// File offset of embedded bytes inside the test binary, by exact
/// content search (ASLR-independent, unlike address mapping). Exactly
/// one occurrence must exist.
fn file_offset_of(exe_bytes: &[u8], blob: &[u8]) -> usize {
    assert!(blob.len() >= 32, "embedded object implausibly small");
    let needle = &blob[..32];
    let mut found = None;
    for (at, window) in exe_bytes.windows(needle.len()).enumerate() {
        if window == needle
            && exe_bytes.len() >= at + blob.len()
            && exe_bytes[at..at + blob.len()] == *blob
        {
            assert!(
                found.is_none(),
                "embedded object occurs twice in the test binary"
            );
            found = Some(at);
        }
    }
    found.expect("embedded object not found in the test binary")
}

/// One embedded-object byte mutation: (description, blob-relative flip).
/// Offsets derive from `object` section data (plus ELF64/BTF fixed
/// layouts, asserted where read).
fn bpf_mutations(object_name: &str, blob: &[u8]) -> Vec<(String, usize)> {
    use object::{Object, ObjectSection};
    let file = object::File::parse(blob).expect("parse embedded object");
    let range_of = |want: &str| {
        file.sections()
            .find(|section| section.name().is_ok_and(|name| name == want))
            .unwrap_or_else(|| panic!("{object_name}: no {want} section"))
            .file_range()
    };
    let mut mutations = Vec::new();
    if let Some((off, _)) = range_of(".BTF") {
        let base = off as usize;
        let hdr_len =
            u32::from_le_bytes(blob[base + 4..base + 8].try_into().expect("BTF hdr")) as usize;
        assert_eq!(hdr_len, 24, "{object_name}: unexpected BTF header len");
        mutations.push(("BTF type byte".to_owned(), base + hdr_len + 8));
    }
    if let Some((off, size)) = range_of(".symtab") {
        assert_eq!(size % 24, 0, "{object_name}: odd symtab size");
        let base = off as usize;
        mutations.push(("st_info".to_owned(), base + 24 + 4));
        mutations.push(("st_shndx".to_owned(), base + 24 + 14));
        mutations.push(("st_value".to_owned(), base + 24 + 8));
    }
    if let Some((off, _)) = range_of(".rel.text") {
        mutations.push(("reloc target".to_owned(), off as usize + 8));
    }
    if let Some((off, size)) = range_of(".text") {
        mutations.push(("text byte".to_owned(), off as usize + size as usize / 2));
    }
    if let Some((off, _)) = range_of("maps") {
        mutations.push(("map spec byte".to_owned(), off as usize + 1));
    }
    assert!(
        mutations.len() >= 7,
        "{object_name}: only {} mutation sites (need 7)",
        mutations.len()
    );
    mutations
}

#[test]
fn bpf_mutated_embedded_objects_red() {
    let objects = baseline_bpf_objects();
    let mut ptrs = BTreeSet::new();
    for (_, bytes) in &objects {
        assert!(
            ptrs.insert(bytes.as_ptr() as usize),
            "two embedded objects share an address (unexpected merge)"
        );
    }
    let exe = std::env::current_exe().expect("current test binary");
    let exe_bytes = std::fs::read(&exe).expect("read test binary");
    let scratch = tempfile::tempdir().expect("mutation scratch dir");
    let (name, bytes) = objects
        .iter()
        .find(|(name, _)| *name == "p11scope-ebpf")
        .expect("p11scope-ebpf embedded");
    let blob_off = file_offset_of(&exe_bytes, bytes);
    for (label, rel) in bpf_mutations(name, bytes) {
        let mut mutant = exe_bytes.clone();
        mutant[blob_off + rel] ^= 0xFF;
        let path = scratch
            .path()
            .join(format!("mutant-{}", label.replace([' ', '/'], "_")));
        std::fs::write(&path, &mutant).expect("write mutant binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod mutant binary");
        }
        let output = std::process::Command::new(&path)
            .args(["--exact", "bpf_objects_match_baseline", "--nocapture"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap_or_else(|error| panic!("run mutant {label}: {error}"));
        assert!(
            !output.status.success(),
            "mutant {label} unexpectedly passed"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            combined.contains(name),
            "mutant {label} red names no object: {combined:.500}"
        );
        eprintln!("mutant {label}: red as required");
    }
}

fn write_ledger(dir: &Path, sha: &str, commit: &str, dirty: bool) -> PathBuf {
    let path = dir.join(format!("test-ledger-{sha}.json"));
    let dirty_files: Vec<String> = if dirty {
        vec![" M x.rs".to_owned()]
    } else {
        vec![]
    };
    let doc = serde_json::json!({
        "schema": "p11scope-test-ledger/1",
        "commit": commit,
        "dirty": dirty,
        "dirty_files": dirty_files,
        "collected_at": "t",
        "targets": {"t": [{"name": "a::t1", "ignored": false}]},
    });
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&doc).expect("fixture JSON"),
    )
    .expect("write fixture ledger");
    path
}

#[test]
fn discovery_requires_exactly_one_set() {
    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("baselines");
    std::fs::create_dir_all(root.join("candidates")).expect("mkdir");
    let sha = "0".repeat(40);
    write_ledger(&root.join("candidates"), &sha, &sha, false);
    let (found, got) = discover_record_set_in(&root);
    assert_eq!(got, sha);
    assert!(found.ends_with(format!("test-ledger-{sha}.json")));
}

#[test]
#[should_panic(expected = "exactly one")]
fn discovery_rejects_two_sets() {
    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("baselines");
    std::fs::create_dir_all(root.join("candidates")).expect("mkdir");
    std::fs::create_dir_all(root.join("b0")).expect("mkdir");
    write_ledger(
        &root.join("candidates"),
        &"0".repeat(40),
        &"0".repeat(40),
        false,
    );
    write_ledger(&root.join("b0"), &"1".repeat(40), &"1".repeat(40), false);
    discover_record_set_in(&root);
}

#[test]
#[should_panic(expected = "exactly one")]
fn discovery_rejects_no_set() {
    let scratch = tempfile::tempdir().expect("scratch");
    let root = scratch.path().join("baselines");
    std::fs::create_dir_all(root.join("candidates")).expect("mkdir");
    discover_record_set_in(&root);
}

#[test]
#[should_panic(expected = "filename SHA")]
fn ledger_filename_commit_mismatch_reds() {
    let scratch = tempfile::tempdir().expect("scratch");
    let path = write_ledger(scratch.path(), &"0".repeat(40), &"1".repeat(40), false);
    validate_ledger_file(&path, &"0".repeat(40));
}

#[test]
#[should_panic(expected = "must be clean")]
fn dirty_committed_record_reds() {
    let scratch = tempfile::tempdir().expect("scratch");
    let sha = "0".repeat(40);
    let path = write_ledger(scratch.path(), &sha, &sha, true);
    validate_ledger_file(&path, &sha);
}

#[test]
#[should_panic(expected = "duplicate key")]
fn ledger_duplicate_target_reds() {
    let scratch = tempfile::tempdir().expect("scratch");
    let path = scratch.path().join("dup.json");
    std::fs::write(
        &path,
        r#"{"schema": "p11scope-test-ledger/1", "commit": "x", "dirty": false,
            "dirty_files": [], "collected_at": "t",
            "targets": {"t": [], "t": []}}"#,
    )
    .expect("write fixture");
    validate_ledger_file(&path, "x");
}

#[test]
fn symbol_hash_redaction() {
    assert_eq!(
        redact_symbol_hash("_RNvCs1kkHgBUPtzW_13p11scope_ebpf10scope_auth"),
        "_RNvCs<HASH>_13p11scope_ebpf10scope_auth"
    );
    assert_eq!(redact_symbol_hash("WATCHED_FILES"), "WATCHED_FILES");
    assert_eq!(redact_symbol_hash(".text"), ".text");
    // A real identifier change survives redaction.
    assert_ne!(
        redact_symbol_hash("_RNvCs1kkHgBUPtzW_13p11scope_ebpf10scope_auth"),
        redact_symbol_hash("_RNvCs1kkHgBUPtzW_13p11scope_ebpf10scope_desc")
    );
}

#[test]
fn btf_multiset_resolves_refs_and_sorts() {
    let types: Vec<serde_json::Value> = serde_json::from_str(
        r#"[{"id": 2, "kind": "PTR", "name": "", "type_id": 1},
            {"id": 1, "kind": "INT", "name": "int", "size": 4}]"#,
    )
    .expect("fixture");
    let forms = btf_canonical_multiset("fixture", &types);
    assert_eq!(forms.len(), 2);
    assert!(forms[0] != forms[1]);
    assert!(forms[1].contains("int"), "ref not resolved: {}", forms[1]);
    assert!(!forms[1].contains("\"id\""), "id leaked: {}", forms[1]);
}

#[test]
#[should_panic(expected = "absolute path")]
fn btf_absolute_path_fails_closed() {
    let value: serde_json::Value =
        serde_json::from_str(r#"[{"id": 1, "kind": "FUNC", "name": "/build/main.rs"}]"#)
            .expect("fixture");
    reject_absolute_btf_strings("fixture", &value);
}
