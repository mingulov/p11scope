//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Baseline ledger checks (v0.7.3 M0.1, fix5).
//!
//! `tests/baselines/` holds exactly one record set: a test-name ledger plus
//! golden, BPF-object and privacy-allowlist hashes, each file named by the
//! exact commit it was collected at (`test-ledger-<sha>.json` and siblings).
//! Until the controller names B0 the set lives under `candidates/`; the B0
//! retake moves it to `b0/` with no test change.
//!
//! BPF objects compare by semantic content through well-known parsers, never
//! hand-rolled ones. Per object the canonical bytes feed one SHA-256:
//! - ELF header identity: full ident plus type, machine, version, entry
//!   and flags. Program headers must be absent (relocatable input);
//!   section-table geometry is layout (sections pin by name instead).
//! - ELF section records via a fail-closed field registry: all ten
//!   ELF64 fields classified per section (exhaustive destructuring
//!   plus a per-field liveness test, so read-but-unhashed fields are
//!   a compile error or a red test). Hashed: name, type, flags,
//!   address, align, entry size, linked section name, and the
//!   relocation target name (`sh_info` resolved) or raw info;
//!   normalized with reason: strtab/file offsets (layout) and sizes
//!   of path-sized excluded sections. Records serialize sorted by
//!   section name (file order is layout); duplicate names fail
//!   closed. Kept sections add (kind, bytes);
//!   `.debug*`/`.symtab`/`.strtab` pin headers only;
//!   `.BTF`/`.BTF.ext` route to dedicated comparisons; `license`
//!   sections (plus legacy `.license`) compare as an explicit
//!   present/absent+bytes record.
//! - Relocation entries for every `SHT_REL` section: sorted (offset,
//!   raw type, symtab-resolved target) with section symbols rendered
//!   as their section; only relocs onto dropped debug/symbol sections
//!   are skipped with their target. Raw entry access is forced:
//!   `object` 0.39.1 decodes BPF r_types 2/3/4 as `Unknown`.
//! - Symbols via `object`, sorted: (name, address, size, kind, scope,
//!   weak, section, flags). v0 crate-hash substrings (`Cs<11>_`) are
//!   redacted: they embed the source path (proven across checkouts),
//!   while real identifiers compare exactly, so renames still red.
//! - BTF types via `bpftool -j btf dump` canonical multiset (the
//!   check-gate0-identity algorithm: drop ids, resolve type refs,
//!   sort). Any absolute path inside BTF types fails closed: current
//!   objects carry paths only in line-info strings, never in types.
//! - `.BTF.ext` func-info as sorted (section, insn_off, type_id)
//!   triples and core-relos as sorted (section, insn_off, type_id,
//!   spec, spec_len) rows; section names and CO-RE spec offsets both
//!   resolve through `.BTF` strings (raw offsets shift with path
//!   lengths — proven across checkouts), so no BTF-strings offset is
//!   ever hashed. Relocation bindings pin through the relocation
//!   entries above. Line info is excluded: debug file/line strings
//!   (proven path-bearing) the loader ignores.
//!
//! Exception: the journal object, whose codegen varies with the source
//! path (proven: one function's optimization choice differs across
//! checkouts while same-tree rebuilds are byte-identical). Its rows pin
//! its complete inputs instead (sources, config, toolchains); its bytes
//! are still parsed for structural validation. The toolchain row reads
//! the build-time receipt embedded from `OUT_DIR` (resolved path,
//! realpath, content digest, complete version output per tool) — never
//! the test runtime `PATH`, which measures the wrong tools when the
//! build ran remotely. A build determinism fix would restore byte
//! pinning; escalated.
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

/// License-section names compared through the explicit `LICENSE:`
/// record instead of generic section bytes. Real objects use
/// `license` (eight of ten; two carry none); `.license` is accepted
/// the same way so a dot-prefixed license routes identically.
fn is_license_section(name: &str) -> bool {
    name == "license" || name == ".license"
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

/// Fixed-offset little-endian readers for validated object bytes
/// (endianness pinned 64-bit LE by the header record).
fn u16le(object_name: &str, bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(
        bytes
            .get(off..off + 2)
            .unwrap_or_else(|| panic!("{object_name}: read past end at {off}"))
            .try_into()
            .expect("u16 width"),
    )
}

fn u32le(object_name: &str, bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(
        bytes
            .get(off..off + 4)
            .unwrap_or_else(|| panic!("{object_name}: read past end at {off}"))
            .try_into()
            .expect("u32 width"),
    )
}

fn u64le(object_name: &str, bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(
        bytes
            .get(off..off + 8)
            .unwrap_or_else(|| panic!("{object_name}: read past end at {off}"))
            .try_into()
            .expect("u64 width"),
    )
}

/// Canonical ELF header identity: full ident plus type, machine,
/// version, entry and flags. Program headers must be absent
/// (relocatable input; anything else fails closed awaiting a handler).
/// Section-table geometry is layout and normalized: sections pin by
/// name below instead of by file position.
fn canonical_elf_header(object_name: &str, bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() >= 64, "{object_name}: truncated ELF header");
    let ident = &bytes[..16];
    assert_eq!(&ident[..4], b"\x7fELF", "{object_name}: bad ELF magic");
    assert_eq!(ident[4], 2, "{object_name}: not ELFCLASS64");
    assert_eq!(ident[5], 1, "{object_name}: not little-endian");
    let e_type = u16le(object_name, bytes, 16);
    let e_machine = u16le(object_name, bytes, 18);
    let e_version = u32le(object_name, bytes, 20);
    let e_entry = u64le(object_name, bytes, 24);
    let e_phoff = u64le(object_name, bytes, 32);
    let e_flags = u32le(object_name, bytes, 48);
    let e_phentsize = u16le(object_name, bytes, 54);
    let e_phnum = u16le(object_name, bytes, 56);
    assert_eq!(
        e_phnum, 0,
        "{object_name}: program headers present (extend handler)"
    );
    assert_eq!(e_phoff, 0, "{object_name}: phoff without program headers");
    assert_eq!(
        e_phentsize, 0,
        "{object_name}: phentsize without program headers"
    );
    let mut out = Vec::new();
    out.extend_from_slice(b"EHDR:");
    out.extend_from_slice(ident);
    out.extend_from_slice(&e_type.to_le_bytes());
    out.extend_from_slice(&e_machine.to_le_bytes());
    out.extend_from_slice(&e_version.to_le_bytes());
    out.extend_from_slice(&e_entry.to_le_bytes());
    out.extend_from_slice(&e_flags.to_le_bytes());
    out
}

/// All ten ELF64 section-header fields, read at fixed offsets. The
/// generic `object::Section` API exposes only the interpreted kind (a
/// `SHF_WRITE` text section still reads as text), and relocation
/// targets resolve authoritatively through `sh_info`, not name-prefix
/// heuristics.
#[derive(Clone, Copy)]
struct ShdrFields {
    name_off: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

/// Validated section-table geometry: (table offset, entry stride,
/// section count), with extended numbering resolved. Shared by the
/// header reader and the order-permutation control so both derive
/// offsets from one validated source.
fn section_table_geometry(object_name: &str, bytes: &[u8]) -> (usize, usize, usize) {
    let shoff = usize::try_from(u64le(object_name, bytes, 40))
        .unwrap_or_else(|_| panic!("{object_name}: section table past address space"));
    let entsize = u16le(object_name, bytes, 58) as usize;
    let mut shnum = u16le(object_name, bytes, 60) as usize;
    assert_ne!(shoff, 0, "{object_name}: section table missing");
    assert!(entsize >= 64, "{object_name}: short section entries");
    assert!(
        shoff.checked_add(64).is_some_and(|end| end <= bytes.len()),
        "{object_name}: section table past end"
    );
    if shnum == 0 {
        // Extended numbering: the real count lives in shdr0.sh_size.
        shnum = usize::try_from(u64le(object_name, bytes, shoff + 32))
            .unwrap_or_else(|_| panic!("{object_name}: section count past address space"));
    }
    (shoff, entsize, shnum)
}

fn section_shdr(object_name: &str, bytes: &[u8], index: usize) -> ShdrFields {
    let (shoff, entsize, shnum) = section_table_geometry(object_name, bytes);
    assert!(
        index < shnum,
        "{object_name}: section {index} past count {shnum}"
    );
    let at = shoff
        .checked_add(
            index
                .checked_mul(entsize)
                .unwrap_or_else(|| panic!("{object_name}: section {index} offset overflows")),
        )
        .unwrap_or_else(|| panic!("{object_name}: section {index} offset overflows"));
    assert!(
        at.checked_add(64).is_some_and(|end| end <= bytes.len()),
        "{object_name}: section {index} header past end"
    );
    ShdrFields {
        name_off: u32le(object_name, bytes, at),
        sh_type: u32le(object_name, bytes, at + 4),
        flags: u64le(object_name, bytes, at + 8),
        addr: u64le(object_name, bytes, at + 16),
        offset: u64le(object_name, bytes, at + 24),
        size: u64le(object_name, bytes, at + 32),
        link: u32le(object_name, bytes, at + 40),
        info: u32le(object_name, bytes, at + 44),
        addralign: u64le(object_name, bytes, at + 48),
        entsize: u64le(object_name, bytes, at + 56),
    }
}

/// Sections whose byte size follows uncompared path-bearing content
/// (.BTF strings, `.BTF.ext` line info, debug info): the one shdr
/// field value that is normalized rather than hashed, with reason.
/// Every other section (kept content, symtab/strtab counts, relocation
/// entry counts) has a deterministic size that is hashed.
fn shdr_size_normalized(name: &str) -> bool {
    name == ".BTF" || name == ".BTF.ext" || name.starts_with(".debug")
}

/// Canonical section-header record with fail-closed field coverage:
/// the destructuring below names every `ShdrFields` field explicitly
/// (no `..`), so a field can never be read-but-unhashed again without
/// a compile error, and `shdr_classification_covers_every_field`
/// proves each one's record effect behaviorally. Hash-by-default;
/// normalized only: strtab/file offsets (layout), the raw relocation
/// target index (section order is layout; the resolved name hashes),
/// and sizes of path-sized excluded sections (see above).
fn canonical_shdr(
    object_name: &str,
    name: &str,
    fields: &ShdrFields,
    section_names: &BTreeMap<usize, String>,
) -> (Vec<u8>, Option<String>) {
    let ShdrFields {
        name_off: _name_off,
        sh_type,
        flags,
        addr,
        offset: _offset,
        size,
        link,
        info,
        addralign,
        entsize,
    } = *fields;
    let link_name = if link == 0 {
        None
    } else {
        Some(
            section_names
                .get(&(link as usize))
                .unwrap_or_else(|| panic!("{object_name}: {name} links missing section {link}"))
                .clone(),
        )
    };
    let rel_target = if sh_type == object::elf::SHT_REL {
        assert_ne!(
            info, 0,
            "{object_name}: {name} is a relocation section without a target"
        );
        Some(
            section_names
                .get(&(info as usize))
                .unwrap_or_else(|| panic!("{object_name}: {name} relocates missing section {info}"))
                .clone(),
        )
    } else {
        None
    };
    let mut out = Vec::new();
    out.extend_from_slice(b"SECHDR:");
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&addralign.to_le_bytes());
    out.extend_from_slice(&entsize.to_le_bytes());
    match &link_name {
        None => out.push(0),
        Some(linked) => {
            out.push(1);
            out.extend_from_slice(linked.as_bytes());
            out.push(0);
        }
    }
    match &rel_target {
        None => {
            out.push(0);
            out.extend_from_slice(&info.to_le_bytes());
        }
        Some(target) => {
            out.push(1);
            out.extend_from_slice(target.as_bytes());
            out.push(0);
        }
    }
    if shdr_size_normalized(name) {
        out.push(0);
    } else {
        out.push(1);
        out.extend_from_slice(&size.to_le_bytes());
    }
    (out, rel_target)
}

/// Whether a relocation section's entries compare: false only for
/// relocs onto dropped debug/symbol sections (BTF/BTF.ext relocs
/// compare despite their targets' dedicated routing). Shared by the
/// hasher and the JSON dump so they cannot disagree on routing.
fn reloc_entries_compared(target: &str) -> bool {
    !(section_excluded(target) && target != ".BTF" && target != ".BTF.ext")
}

/// File range of the single section called `want` (`None` when absent;
/// duplicates fail closed).
fn section_file_range(
    object_name: &str,
    file: &object::File<'_>,
    want: &str,
) -> Option<(usize, usize)> {
    let mut found = None;
    for section in file.sections() {
        let name = section
            .name()
            .unwrap_or_else(|error| panic!("{object_name}: bad section name: {error}"));
        if name == want {
            let (off, size) = section
                .file_range()
                .unwrap_or_else(|| panic!("{object_name}: {want} has no file range"));
            assert!(found.is_none(), "{object_name}: duplicate {want} sections");
            let off = usize::try_from(off)
                .unwrap_or_else(|_| panic!("{object_name}: {want} past address space"));
            let size = usize::try_from(size)
                .unwrap_or_else(|_| panic!("{object_name}: {want} past address space"));
            found = Some((off, size));
        }
    }
    found
}

/// Canonical entries of one `SHT_REL` section: sorted (offset, raw
/// type, resolved target) triples. Raw entry access is forced:
/// `object` 0.39.1 decodes BPF r_types 2/3/4 (97% of our relocations)
/// as `Unknown`, dropping the type
/// (`src/read/elf/relocation.rs:290,335-339`). Targets resolve through
/// the symtab (section symbols render as their section); v0 crate
/// hashes redact exactly like symbols.
fn canonical_reloc_entries(
    object_name: &str,
    section_name: &str,
    data: &[u8],
    symbol_targets: &BTreeMap<usize, String>,
) -> Vec<u8> {
    let (chunks, rest) = data.as_chunks::<16>();
    assert!(
        rest.is_empty(),
        "{object_name}: {section_name} holds a truncated entry"
    );
    let mut rows: Vec<(u64, u32, &str)> = Vec::new();
    for chunk in chunks {
        let r_offset = u64::from_le_bytes(chunk[..8].try_into().expect("r_offset"));
        let r_info = u64::from_le_bytes(chunk[8..16].try_into().expect("r_info"));
        let r_type = (r_info & 0xffff_ffff) as u32;
        let r_sym = (r_info >> 32) as usize;
        let target = symbol_targets.get(&r_sym).unwrap_or_else(|| {
            panic!("{object_name}: {section_name} references missing symbol {r_sym}")
        });
        rows.push((r_offset, r_type, target.as_str()));
    }
    rows.sort();
    let mut out = Vec::new();
    for (r_offset, r_type, target) in &rows {
        out.extend_from_slice(b"RELOC:");
        out.extend_from_slice(section_name.as_bytes());
        out.push(0);
        out.extend_from_slice(&r_offset.to_le_bytes());
        out.extend_from_slice(&r_type.to_le_bytes());
        out.extend_from_slice(target.as_bytes());
        out.push(0);
    }
    out
}

/// One NUL-terminated `.BTF` string's bytes (fail closed on bounds
/// or a missing terminator). Byte comparison, no UTF-8 requirement:
/// CO-RE spec strings are text today but the format does not promise
/// it, and the oracle must not depend on the charset.
fn btf_string_bytes_at<'a>(object_name: &str, strings: &'a [u8], off: usize) -> &'a [u8] {
    let tail = strings.get(off..).unwrap_or_else(|| {
        panic!(
            "{object_name}: BTF string offset {off} past end {}",
            strings.len()
        )
    });
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or_else(|| panic!("{object_name}: BTF string offset {off} unterminated"));
    &tail[..end]
}

/// One NUL-terminated `.BTF` string (fail closed on bounds or bad UTF-8).
fn btf_string_at<'a>(object_name: &str, strings: &'a [u8], off: usize) -> &'a str {
    let tail = strings.get(off..).unwrap_or_else(|| {
        panic!(
            "{object_name}: BTF string offset {off} past end {}",
            strings.len()
        )
    });
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or_else(|| panic!("{object_name}: BTF string offset {off} unterminated"));
    std::str::from_utf8(&tail[..end])
        .unwrap_or_else(|_| panic!("{object_name}: BTF string offset {off} not UTF-8"))
}

/// The `.BTF` strings sub-slice from a validated header, with its
/// file offset (bounds-checked; the types region belongs to the
/// bpftool multiset, strings only resolve names).
fn btf_strings_from_range<'a>(
    object_name: &str,
    bytes: &'a [u8],
    range: (usize, usize),
) -> (usize, &'a [u8]) {
    let (off, size) = range;
    let btf = bytes
        .get(off..off + size)
        .unwrap_or_else(|| panic!("{object_name}: .BTF past end"));
    assert!(btf.len() >= 24, "{object_name}: truncated BTF header");
    assert_eq!(
        u16le(object_name, btf, 0),
        0xeb9f,
        "{object_name}: bad BTF magic"
    );
    assert_eq!(btf[2], 1, "{object_name}: unexpected BTF version");
    let hdr_len = u32le(object_name, btf, 4) as usize;
    let str_off = u32le(object_name, btf, 16) as usize;
    let str_len = u32le(object_name, btf, 20) as usize;
    let base = hdr_len
        .checked_add(str_off)
        .unwrap_or_else(|| panic!("{object_name}: BTF strings offset overflows"));
    let end = base
        .checked_add(str_len)
        .unwrap_or_else(|| panic!("{object_name}: BTF strings length overflows"));
    assert!(end <= btf.len(), "{object_name}: BTF strings past end");
    (off + base, &btf[base..end])
}

/// Canonical func-info rows: sorted (section, insn_off, type_id)
/// triples. Neither field is a string offset (proven: symbol-matched
/// byte offsets and stable type ids across checkouts).
fn canonical_func_rows(
    object_name: &str,
    section_name: &str,
    data: &[u8],
    strings: &[u8],
) -> Vec<(String, u32, u32)> {
    let mut rows = Vec::new();
    for (section, record) in parse_btfx_region(object_name, section_name, "func", data, strings, 8)
    {
        let insn = u32::from_le_bytes(record[..4].try_into().expect("insn_off"));
        let type_id = u32::from_le_bytes(record[4..8].try_into().expect("type_id"));
        rows.push((section, insn, type_id));
    }
    rows.sort();
    rows
}

/// Canonical core-relocation rows: sorted (section, insn_off,
/// type_id, spec bytes, spec_len). The spec offset resolves through
/// `.BTF` strings (raw offsets shift with path lengths — proven
/// across checkouts); nothing else in a core record is an offset.
fn canonical_core_rows(
    object_name: &str,
    section_name: &str,
    data: &[u8],
    strings: &[u8],
) -> Vec<(String, u32, u32, Vec<u8>, u32)> {
    let mut rows = Vec::new();
    for (section, record) in parse_btfx_region(object_name, section_name, "core", data, strings, 16)
    {
        let insn = u32::from_le_bytes(record[..4].try_into().expect("insn_off"));
        let type_id = u32::from_le_bytes(record[4..8].try_into().expect("type_id"));
        let spec_off = u32::from_le_bytes(record[8..12].try_into().expect("spec_off")) as usize;
        let spec_len = u32::from_le_bytes(record[12..16].try_into().expect("spec_len"));
        let spec = btf_string_bytes_at(object_name, strings, spec_off).to_vec();
        rows.push((section, insn, type_id, spec, spec_len));
    }
    rows.sort();
    rows
}

/// Parse one `.BTF.ext` data region into (section, record-bytes) rows:
/// one region-level record size plus 8-byte section framings
/// {sec_name_off, num_info}, each followed by num_info fixed-size
/// records, consumed exactly (trailing bytes fail closed). Section
/// names resolve through `.BTF` strings.
fn parse_btfx_region(
    object_name: &str,
    section_name: &str,
    region: &str,
    data: &[u8],
    strings: &[u8],
    want_size: usize,
) -> Vec<(String, Vec<u8>)> {
    assert!(
        data.len() >= 4,
        "{object_name}: {section_name} {region} truncated record size"
    );
    let rec_size = u32::from_le_bytes(data[..4].try_into().expect("rec_size")) as usize;
    assert_eq!(
        rec_size, want_size,
        "{object_name}: {section_name} {region} record size {rec_size} (extend handler)"
    );
    let mut rows = Vec::new();
    let mut pos = 4;
    while pos < data.len() {
        assert!(
            data.len() - pos >= 8,
            "{object_name}: {section_name} {region} truncated framing"
        );
        let sec_off = u32::from_le_bytes(data[pos..pos + 4].try_into().expect("sec_off")) as usize;
        let num = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().expect("num")) as usize;
        let section = btf_string_at(object_name, strings, sec_off).to_owned();
        pos += 8;
        let need = num.checked_mul(rec_size).unwrap_or_else(|| {
            panic!("{object_name}: {section_name} {region} record count overflows")
        });
        assert!(
            data.len() - pos >= need,
            "{object_name}: {section_name} {region} truncated records"
        );
        for chunk in data[pos..pos + need].chunks_exact(rec_size) {
            rows.push((section.clone(), chunk.to_vec()));
        }
        pos += need;
    }
    rows
}

/// Validated `.BTF.ext` header plus func/core data regions (the line
/// region is located for the no-unaccounted-bytes check but not
/// returned: excluded content). Shared by the hasher and the JSON
/// dump so they cannot disagree on region bounds.
struct BtfxRegions<'a> {
    flags: u8,
    hdr_len: usize,
    hdr_extra: &'a [u8],
    func: &'a [u8],
    core: &'a [u8],
}

fn btfx_data_regions<'a>(object_name: &str, section_name: &str, ext: &'a [u8]) -> BtfxRegions<'a> {
    assert!(
        ext.len() >= 32,
        "{object_name}: {section_name} truncated header"
    );
    assert_eq!(
        u16le(object_name, ext, 0),
        0xeb9f,
        "{object_name}: bad BTF.ext magic"
    );
    assert_eq!(ext[2], 1, "{object_name}: unexpected BTF.ext version");
    let hdr_len = u32le(object_name, ext, 4) as usize;
    assert!(
        hdr_len >= 32,
        "{object_name}: short BTF.ext header ({hdr_len})"
    );
    assert!(
        hdr_len <= ext.len(),
        "{object_name}: BTF.ext header past end"
    );
    let regions = [
        (
            "func",
            u32le(object_name, ext, 8),
            u32le(object_name, ext, 12),
        ),
        (
            "line",
            u32le(object_name, ext, 16),
            u32le(object_name, ext, 20),
        ),
        (
            "core",
            u32le(object_name, ext, 24),
            u32le(object_name, ext, 28),
        ),
    ];
    let mut ranges = Vec::new();
    for (label, off, len) in &regions {
        let end = (*off as usize)
            .checked_add(*len as usize)
            .unwrap_or_else(|| panic!("{object_name}: {section_name} {label} region overflows"));
        let abs = hdr_len
            .checked_add(end)
            .unwrap_or_else(|| panic!("{object_name}: {section_name} {label} region overflows"));
        assert!(
            abs <= ext.len(),
            "{object_name}: {section_name} {label} region past end"
        );
        ranges.push((*label, *off as usize, *len as usize));
    }
    // No unaccounted bytes: every byte past the header must sit in at
    // least one region (line bytes excluded-with-reason, the rest
    // compared). Region offsets themselves are layout and normalized.
    let mut covered = vec![false; ext.len() - hdr_len];
    for (_, off, len) in &ranges {
        for slot in &mut covered[*off..*off + *len] {
            *slot = true;
        }
    }
    assert!(
        covered.iter().all(|slot| *slot),
        "{object_name}: {section_name} has unaccounted bytes"
    );
    let region_bytes = |label: &str| {
        let (_, off, len) = ranges
            .iter()
            .find(|(name, _, _)| *name == label)
            .expect("known region");
        &ext[hdr_len + off..hdr_len + off + len]
    };
    BtfxRegions {
        flags: ext[3],
        hdr_len,
        hdr_extra: &ext[32..hdr_len],
        func: region_bytes("func"),
        core: region_bytes("core"),
    }
}

/// Canonical `.BTF.ext` func-info and core-relocation records (line info
/// excluded: debug file/line strings, proven path-bearing, which the
/// loader ignores for load/verify). Func records compare as sorted
/// (section, insn_off, type_id) triples; core records as sorted
/// (section, record-bytes) pairs (16-byte field order unproven, so no
/// field claims). Sorting normalizes array order only: records key by
/// (section, insn_off) at load. Type ids compare raw (same-source
/// emission is deterministic; green-twice proves it); relocation
/// bindings pin through the relocation entries.
fn canonical_btf_ext(object_name: &str, section_name: &str, ext: &[u8], strings: &[u8]) -> Vec<u8> {
    let regions = btfx_data_regions(object_name, section_name, ext);
    let mut out = Vec::new();
    out.extend_from_slice(b"BTEXTHDR:");
    out.push(regions.flags);
    out.extend_from_slice(&(regions.hdr_len as u64).to_le_bytes());
    out.extend_from_slice(regions.hdr_extra);
    for (section, insn, type_id) in
        &canonical_func_rows(object_name, section_name, regions.func, strings)
    {
        out.extend_from_slice(b"BTEXTFUNC:");
        out.extend_from_slice(section.as_bytes());
        out.push(0);
        out.extend_from_slice(&insn.to_le_bytes());
        out.extend_from_slice(&type_id.to_le_bytes());
    }
    for (section, insn, type_id, spec, spec_len) in
        &canonical_core_rows(object_name, section_name, regions.core, strings)
    {
        out.extend_from_slice(b"BTEXTCORE:");
        out.extend_from_slice(section.as_bytes());
        out.push(0);
        out.extend_from_slice(&insn.to_le_bytes());
        out.extend_from_slice(&type_id.to_le_bytes());
        out.extend_from_slice(&(spec.len() as u64).to_le_bytes());
        out.extend_from_slice(spec);
        out.extend_from_slice(&spec_len.to_le_bytes());
    }
    out
}

/// Render one symbol index as a relocation target: section symbols
/// carry the section (their names are usually empty), every other
/// symbol carries its redacted name.
fn render_reloc_target(
    object_name: &str,
    symbol: &object::Symbol<'_, '_>,
    name: &str,
    section_names: &BTreeMap<usize, String>,
) -> String {
    if symbol.kind() == object::SymbolKind::Section {
        match symbol.section() {
            object::SymbolSection::Section(index) => format!(
                "section:{}",
                section_names.get(&index.0).unwrap_or_else(|| panic!(
                    "{object_name}: section symbol {name:?} past sections"
                ))
            ),
            other => panic!("{object_name}: section symbol {name:?} has no section ({other:?})"),
        }
    } else {
        format!("symbol:{}", redact_symbol_hash(name))
    }
}

/// Canonical ELF envelope of one object via the `object` crate: header
/// identity, full section list, raw type/flags per section, (name,
/// kind, address, size, align, bytes) per kept section, relocation
/// entries, license record, symbols and `.BTF.ext` func/core records.
fn canonical_elf(object_name: &str, bytes: &[u8]) -> Vec<u8> {
    let file = object::File::parse(bytes)
        .unwrap_or_else(|error| panic!("{object_name}: object crate refuses to parse: {error}"));
    assert_eq!(
        file.architecture(),
        object::Architecture::Bpf,
        "{object_name}: not a BPF object"
    );
    let mut out = canonical_elf_header(object_name, bytes);
    let mut section_names = BTreeMap::new();
    for section in file.sections() {
        let name = section
            .name()
            .unwrap_or_else(|error| panic!("{object_name}: bad section name: {error}"));
        section_names.insert(section.index().0, name.to_owned());
    }
    let mut sorted_names: Vec<&String> = section_names.values().collect();
    sorted_names.sort();
    for name in &sorted_names {
        out.extend_from_slice(b"SEC:");
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    let mut symbols = Vec::new();
    let mut symbol_targets: BTreeMap<usize, String> = BTreeMap::new();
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
        let target = render_reloc_target(object_name, &symbol, name, &section_names);
        assert!(
            symbol_targets.insert(symbol.index().0, target).is_none(),
            "{object_name}: duplicate symbol index {}",
            symbol.index().0
        );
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
    let mut section_records: Vec<(String, Vec<u8>)> = Vec::new();
    for section in file.sections() {
        let name = section.name().expect("section name");
        let index = section.index().0;
        let fields = section_shdr(object_name, bytes, index);
        let (header, rel_target) = canonical_shdr(object_name, name, &fields, &section_names);
        let mut record = header;
        if !is_license_section(name) {
            if fields.sh_type == object::elf::SHT_REL {
                let target = rel_target.as_ref().expect("reloc target resolved");
                if reloc_entries_compared(target) {
                    let data = section.data().unwrap_or_else(|error| {
                        panic!("{object_name}: cannot read {name}: {error}")
                    });
                    record.extend_from_slice(&canonical_reloc_entries(
                        object_name,
                        name,
                        data,
                        &symbol_targets,
                    ));
                }
            } else if fields.sh_type == object::elf::SHT_RELA {
                panic!("{object_name}: {name} uses RELA relocations (extend handler)");
            } else if !section_excluded(name) {
                let data = section.data().unwrap_or_else(|error| {
                    panic!("{object_name}: cannot read section {name}: {error}")
                });
                record.extend_from_slice(b"SECBYTES:");
                record.extend_from_slice(name.as_bytes());
                record.push(0);
                record.extend_from_slice(format!("{:?}", section.kind()).as_bytes());
                record.push(0);
                record.extend_from_slice(&(data.len() as u64).to_le_bytes());
                record.extend_from_slice(data);
            }
        }
        section_records.push((name.to_owned(), record));
    }
    // Declared canonical order: records sort by section name, because
    // file order is layout. Duplicate names would make the keyed
    // record ambiguous, so they fail closed instead of concatenating
    // twice under one key.
    section_records.sort_by(|a, b| a.0.cmp(&b.0));
    for pair in section_records.windows(2) {
        assert_ne!(
            pair[0].0, pair[1].0,
            "{object_name}: duplicate section name {:?}",
            pair[1].0
        );
    }
    for (_, record) in &section_records {
        out.extend_from_slice(record);
    }
    out.extend_from_slice(b"LICENSE:");
    let mut licenses: Vec<(&str, &[u8])> = Vec::new();
    for section in file.sections() {
        let name = section.name().expect("section name");
        if is_license_section(name) {
            let data = section
                .data()
                .unwrap_or_else(|error| panic!("{object_name}: cannot read {name}: {error}"));
            licenses.push((name, data));
        }
    }
    licenses.sort();
    if licenses.is_empty() {
        out.push(0);
    } else {
        out.push(1);
        out.extend_from_slice(&(licenses.len() as u64).to_le_bytes());
        for (name, data) in &licenses {
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(data);
        }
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
    out.extend_from_slice(b"BTEXT:");
    match section_file_range(object_name, &file, ".BTF.ext") {
        None => out.push(0),
        Some((off, size)) => {
            out.push(1);
            let btf = section_file_range(object_name, &file, ".BTF")
                .unwrap_or_else(|| panic!("{object_name}: .BTF.ext without .BTF"));
            let (_, strings) = btf_strings_from_range(object_name, bytes, btf);
            let ext = bytes
                .get(off..off + size)
                .unwrap_or_else(|| panic!("{object_name}: .BTF.ext past end"));
            out.extend_from_slice(&canonical_btf_ext(object_name, ".BTF.ext", ext, strings));
        }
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

/// Debug dump mode: `P11SCOPE_DUMP_CANONICAL_JSON=<dir>` writes each
/// object's typed canonical record as JSON (field-level drift
/// debugging with explicit normalization annotations; off unless
/// set). Values come from the same helpers as the hash; the hash
/// stays the gate.
const CANON_DUMP_ENV: &str = "P11SCOPE_DUMP_CANONICAL_JSON";

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Typed canonical record of one object as JSON, mirroring the hash
/// field for field (same helpers, same values) plus raw values for
/// normalized fields so drift location is exact.
fn dump_canonical_json(object_name: &str, bytes: &[u8], dir: &Path) {
    use object::{Object, ObjectSection};
    let file = object::File::parse(bytes).expect("parse object for dump");
    let mut section_names = BTreeMap::new();
    for section in file.sections() {
        section_names.insert(section.index().0, section.name().expect("name").to_owned());
    }
    let ident = &bytes[..16];
    let ehdr = serde_json::json!({
        "ident": hex_bytes(ident),
        "type": u16le(object_name, bytes, 16),
        "machine": u16le(object_name, bytes, 18),
        "version": u32le(object_name, bytes, 20),
        "entry": u64le(object_name, bytes, 24),
        "flags": u32le(object_name, bytes, 48),
    });
    let mut sections = Vec::new();
    for section in file.sections() {
        let name = section.name().expect("name");
        let index = section.index().0;
        let f = section_shdr(object_name, bytes, index);
        let link = if f.link == 0 {
            serde_json::Value::Null
        } else {
            serde_json::Value::String(
                section_names
                    .get(&(f.link as usize))
                    .expect("link target")
                    .clone(),
            )
        };
        let (info_index, info_target) = if f.sh_type == object::elf::SHT_REL {
            let target = section_names
                .get(&(f.info as usize))
                .expect("reloc target")
                .clone();
            (serde_json::json!(f.info), serde_json::Value::String(target))
        } else {
            (serde_json::json!(f.info), serde_json::Value::Null)
        };
        let mut entry = serde_json::json!({
            "name": name,
            "order": index,
            "type": f.sh_type,
            "flags": f.flags,
            "addr": f.addr,
            "align": f.addralign,
            "entsize": f.entsize,
            "link_index": f.link,
            "link": link,
            "info_index": info_index,
            "info_target": info_target,
            "name_off_raw": f.name_off,
            "offset_raw": f.offset,
            "size": f.size,
            "size_hashed": !shdr_size_normalized(name),
        });
        if f.sh_type == object::elf::SHT_RELA {
            panic!("{object_name}: {name} uses RELA relocations (extend handler)");
        }
        let kept =
            !section_excluded(name) && name != ".license" && f.sh_type != object::elf::SHT_REL;
        let compared_reloc = f.sh_type == object::elf::SHT_REL
            && info_target.as_str().is_some_and(reloc_entries_compared);
        if kept {
            let data = section.data().expect("section data");
            entry["kind"] = serde_json::Value::String(format!("{:?}", section.kind()));
            entry["data_len"] = serde_json::json!(data.len());
            entry["data_sha256"] = serde_json::Value::String(sha256_hex(data));
        } else {
            entry["kind"] = serde_json::Value::Null;
            entry["data_len"] = serde_json::Value::Null;
            entry["data_sha256"] = serde_json::Value::Null;
        }
        entry["reloc_compared"] = serde_json::json!(compared_reloc);
        sections.push(entry);
    }
    sections.sort_by(|a: &serde_json::Value, b: &serde_json::Value| {
        a["name"].as_str().cmp(&b["name"].as_str())
    });
    let mut symbols = Vec::new();
    for symbol in file.symbols() {
        let raw = symbol.name_bytes().expect("symbol name");
        let name = std::str::from_utf8(raw).expect("UTF-8 symbol name");
        let section = match symbol.section() {
            object::SymbolSection::Unknown => "unknown".to_owned(),
            object::SymbolSection::None => "none".to_owned(),
            object::SymbolSection::Undefined => "undef".to_owned(),
            object::SymbolSection::Absolute => "abs".to_owned(),
            object::SymbolSection::Common => "common".to_owned(),
            object::SymbolSection::Section(index) => {
                section_names.get(&index.0).expect("symbol section").clone()
            }
            _ => panic!("unknown symbol section kind"),
        };
        symbols.push(serde_json::json!({
            "index": symbol.index().0,
            "name": redact_symbol_hash(name),
            "name_raw": name,
            "address": symbol.address(),
            "size": symbol.size(),
            "kind": format!("{:?}", symbol.kind()),
            "scope": format!("{:?}", symbol.scope()),
            "weak": symbol.is_weak(),
            "section": section,
            "flags": format!("{:?}", symbol.flags()),
        }));
    }
    symbols.sort_by(|a: &serde_json::Value, b: &serde_json::Value| {
        (a["name"].as_str(), a["address"].as_u64())
            .cmp(&(b["name"].as_str(), b["address"].as_u64()))
    });
    let mut relocs = Vec::new();
    for section in file.sections() {
        let name = section.name().expect("name");
        let f = section_shdr(object_name, bytes, section.index().0);
        if f.sh_type != object::elf::SHT_REL {
            continue;
        }
        let target = section_names
            .get(&(f.info as usize))
            .expect("reloc target")
            .clone();
        if !reloc_entries_compared(&target) {
            continue;
        }
        let data = section.data().expect("reloc data");
        let (chunks, rest) = data.as_chunks::<16>();
        assert!(rest.is_empty(), "truncated reloc entry");
        for chunk in chunks {
            let r_offset = u64::from_le_bytes(chunk[..8].try_into().expect("r_offset"));
            let r_info = u64::from_le_bytes(chunk[8..16].try_into().expect("r_info"));
            relocs.push(serde_json::json!({
                "section": name,
                "offset": r_offset,
                "type": (r_info & 0xffff_ffff) as u32,
                "sym": (r_info >> 32) as u32,
            }));
        }
    }
    relocs.sort_by(|a: &serde_json::Value, b: &serde_json::Value| {
        (
            a["section"].as_str(),
            a["offset"].as_u64(),
            a["type"].as_u64(),
            a["sym"].as_u64(),
        )
            .cmp(&(
                b["section"].as_str(),
                b["offset"].as_u64(),
                b["type"].as_u64(),
                b["sym"].as_u64(),
            ))
    });
    let license = match section_file_range(object_name, &file, ".license") {
        Some((off, size)) => {
            let data = &bytes[off..off + size];
            serde_json::json!({"len": data.len(), "sha256": sha256_hex(data)})
        }
        None => serde_json::Value::Null,
    };
    let (btfunc, btcore) = match section_file_range(object_name, &file, ".BTF.ext") {
        None => (vec![], vec![]),
        Some((off, size)) => {
            let btf = section_file_range(object_name, &file, ".BTF").expect(".BTF");
            let (_, strings) = btf_strings_from_range(object_name, bytes, btf);
            let ext = &bytes[off..off + size];
            let regions = btfx_data_regions(object_name, ".BTF.ext", ext);
            let btfunc: Vec<serde_json::Value> =
                canonical_func_rows(object_name, ".BTF.ext", regions.func, strings)
                    .iter()
                    .map(|(section, insn, type_id)| {
                        serde_json::json!({"section": section, "insn": insn, "type": type_id})
                    })
                    .collect();
            let btcore: Vec<serde_json::Value> =
                canonical_core_rows(object_name, ".BTF.ext", regions.core, strings)
                    .iter()
                    .map(|(section, insn, type_id, spec, spec_len)| {
                        serde_json::json!({
                            "section": section,
                            "insn": insn,
                            "type": type_id,
                            "spec": hex_bytes(spec),
                            "spec_len": spec_len,
                        })
                    })
                    .collect();
            (btfunc, btcore)
        }
    };
    let doc = serde_json::json!({
        "object": object_name,
        "ehdr": ehdr,
        "sections": sections,
        "symbols": symbols,
        "relocs": relocs,
        "license": license,
        "btfunc": btfunc,
        "btcore": btcore,
    });
    let path = dir.join(format!(
        "{}.canon.json",
        object_name.replace(['/', '-'], "_")
    ));
    std::fs::write(&path, serde_json::to_string_pretty(&doc).expect("dump"))
        .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
}

/// Canonical content hash of one object: ELF envelope (via `object`)
/// plus BTF type multiset (via bpftool). Needs a scratch dir for the
/// bpftool input file.
fn canonical_object_hash(bpftool: &Path, object_name: &str, bytes: &[u8], dir: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    if let Ok(dump) = std::env::var(CANON_DUMP_ENV) {
        dump_canonical_json(object_name, bytes, Path::new(&dump));
    }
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
            {
                let (clang, linker) = parse_toolchain_manifest(JOURNAL_TOOLCHAIN_MANIFEST);
                toolchain_row(&clang, &linker)
            },
            "journal-inputs/toolchains".to_owned(),
        ),
    ]
}

/// Journal toolchain receipt, captured by build.rs in the build
/// environment and embedded here. Never re-resolved from the test
/// runtime: the prescribed route builds remotely and runs locally,
/// so a runtime `PATH` lookup measures the wrong tools.
static JOURNAL_TOOLCHAIN_MANIFEST: &str =
    include_str!(concat!(env!("OUT_DIR"), "/journal-toolchain.json"));

/// One captured toolchain executable: resolved path, realpath,
/// content digest and complete `--version` output.
#[derive(serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct ManifestTool {
    path: String,
    realpath: String,
    sha256: String,
    version: String,
}

/// Parsed toolchain receipt. `built: false` (journal object not
/// built in this configuration) fails closed: the baseline requires
/// a journal-enabled build, same precondition the empty embedded
/// object already enforced, now explicit and typed.
#[derive(serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct ToolchainManifest {
    schema: String,
    built: bool,
    #[serde(default)]
    clang: Option<ManifestTool>,
    #[serde(default)]
    linker: Option<ManifestTool>,
}

fn parse_toolchain_manifest(text: &str) -> (ManifestTool, ManifestTool) {
    let manifest: ToolchainManifest = serde_json::from_str(text)
        .unwrap_or_else(|error| panic!("journal toolchain manifest unparseable: {error}"));
    assert_eq!(
        manifest.schema, "p11scope-journal-toolchain/1",
        "journal toolchain manifest schema drift"
    );
    assert!(
        manifest.built,
        "journal object was not built in this configuration (baseline requires a journal-enabled build)"
    );
    let clang = manifest.clang.expect("built manifest lacks clang identity");
    let linker = manifest
        .linker
        .expect("built manifest lacks linker identity");
    for (label, tool) in [("clang", &clang), ("linker", &linker)] {
        assert!(
            !tool.path.is_empty() && !tool.realpath.is_empty() && !tool.version.is_empty(),
            "journal toolchain manifest holds an empty {label} field"
        );
        assert!(
            tool.sha256.len() == 64
                && tool
                    .sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "journal toolchain manifest holds a bad {label} digest"
        );
    }
    (clang, linker)
}

/// Write an executable `--version` shim reporting one line.
fn write_version_shim(dir: &Path, name: &str, version_line: &str) {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\necho \"{version_line}\"\n"))
        .expect("write version shim");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod version shim");
    }
}

/// Synthetic receipt with overridable clang fields (linker fixed).
fn synthetic_manifest(clang_version: &str, clang_path: &str, clang_sha: &str) -> String {
    format!(
        "{{\"schema\":\"p11scope-journal-toolchain/1\",\"built\":true,\
         \"clang\":{{\"path\":\"{clang_path}\",\"realpath\":\"{clang_path}\",\
         \"sha256\":\"{clang_sha}\",\"version\":\"{clang_version}\"}},\
         \"linker\":{{\"path\":\"/bin/bpf-linker\",\"realpath\":\"/bin/bpf-linker\",\
         \"sha256\":\"{}\",\"version\":\"bpf-linker 1.0.0\"}}}}",
        "b".repeat(64),
    )
}

/// Embedded-identity sensitivity: version text (multiline full
/// output, including the 18.1.8-vs-18.1.9 patch case), resolved
/// path and content digest each change the row; identical
/// receipts hash identically (control).
#[test]
fn toolchain_embedded_identity_reds() {
    let base_version = "Ubuntu clang version 18.1.8\\nTarget: x86_64\\n";
    let base = synthetic_manifest(base_version, "/usr/bin/clang-18", &"a".repeat(64));
    let (clang, linker) = parse_toolchain_manifest(&base);
    let control = toolchain_row(&clang, &linker);
    assert_eq!(
        control,
        toolchain_row(
            &parse_toolchain_manifest(&base).0,
            &parse_toolchain_manifest(&base).1
        ),
        "same receipt must hash identically"
    );
    let patched = synthetic_manifest(
        "Ubuntu clang version 18.1.9\\nTarget: x86_64\\n",
        "/usr/bin/clang-18",
        &"a".repeat(64),
    );
    let (clang_patched, _) = parse_toolchain_manifest(&patched);
    assert_ne!(
        control,
        toolchain_row(&clang_patched, &linker),
        "clang patch drift invisible"
    );
    let moved = synthetic_manifest(base_version, "/opt/clang-18", &"a".repeat(64));
    let (clang_moved, _) = parse_toolchain_manifest(&moved);
    assert_ne!(
        control,
        toolchain_row(&clang_moved, &linker),
        "clang path change invisible"
    );
    let rebuilt = synthetic_manifest(base_version, "/usr/bin/clang-18", &"c".repeat(64));
    let (clang_rebuilt, _) = parse_toolchain_manifest(&rebuilt);
    assert_ne!(
        control,
        toolchain_row(&clang_rebuilt, &linker),
        "clang content drift invisible"
    );
}

#[test]
#[should_panic(expected = "schema drift")]
fn toolchain_manifest_rejects_unknown_schema() {
    parse_toolchain_manifest("{\"schema\":\"p11scope-journal-toolchain/9\",\"built\":false}");
}

#[test]
#[should_panic(expected = "was not built")]
fn toolchain_unbuilt_manifest_refuses() {
    parse_toolchain_manifest("{\"schema\":\"p11scope-journal-toolchain/1\",\"built\":false}");
}

/// Runtime-`PATH` independence: radical shims shadowing `PATH` must
/// not move the row, because it reads embedded build provenance.
/// (Under the old runtime lookup these versions red the row, so this
/// subprocess run discriminates the fix.)
#[test]
fn toolchain_ignores_runtime_path() {
    let scratch = tempfile::tempdir().expect("shim dir");
    write_version_shim(scratch.path(), "clang-18", "clang version 99.99-shim");
    write_version_shim(scratch.path(), "bpf-linker", "bpf-linker 9.9.9-shim");
    let exe = std::env::current_exe().expect("current test binary");
    let mut paths = vec![scratch.path().to_path_buf()];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let path = std::env::join_paths(paths).expect("join PATH");
    let output = std::process::Command::new(&exe)
        .args(["--exact", "bpf_objects_match_baseline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .output()
        .expect("run baseline under shimmed PATH");
    assert!(
        output.status.success(),
        "baseline red under shimmed PATH (row measures runtime): {}",
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(400)
            .collect::<String>()
    );
}

/// Pure toolchain-row hash over embedded build-time identities.
/// Production feeds the build receipt; tests feed synthetic ones.
/// Row-level reds prove the pin.
fn toolchain_row(clang: &ManifestTool, linker: &ManifestTool) -> String {
    use sha2::Digest as _;
    let mut toolchains = sha2::Sha256::new();
    toolchains.update(b"schema:p11scope-journal-toolchain/1");
    for (label, tool) in [("clang-18", clang), ("bpf-linker", linker)] {
        toolchains.update(label.as_bytes());
        toolchains.update(b":path:");
        toolchains.update(tool.path.as_bytes());
        toolchains.update(b":realpath:");
        toolchains.update(tool.realpath.as_bytes());
        toolchains.update(b":sha256:");
        toolchains.update(tool.sha256.as_bytes());
        toolchains.update(b":version:");
        toolchains.update(tool.version.as_bytes());
    }
    sha256_hex(&toolchains.finalize())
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

/// Swap two section-header entries and remap every index reference
/// (relocation `sh_info`/`sh_link`, symbol `st_shndx`), yielding a
/// semantically identical object with different header order. Only
/// exact index hits remap; special `st_shndx` values, zero links and
/// unrelated indices pass through untouched.
fn permute_section_headers(object_name: &str, blob: &[u8], a: usize, b: usize) -> Vec<u8> {
    assert_ne!(a, b, "permutation needs two sections");
    let (shoff, entsize, shnum) = section_table_geometry(object_name, blob);
    assert_eq!(
        entsize, 64,
        "{object_name}: extended shdr entries (extend helper)"
    );
    assert!(a < shnum && b < shnum, "{object_name}: swap past sections");
    let mut out = blob.to_vec();
    let swap = |index: usize| {
        if index == a {
            b
        } else if index == b {
            a
        } else {
            index
        }
    };
    let a_at = shoff + a * 64;
    let b_at = shoff + b * 64;
    let a_bytes = out[a_at..a_at + 64].to_vec();
    let b_bytes = out[b_at..b_at + 64].to_vec();
    out[a_at..a_at + 64].copy_from_slice(&b_bytes);
    out[b_at..b_at + 64].copy_from_slice(&a_bytes);
    for index in 0..shnum {
        let at = shoff + index * 64;
        if u32le(object_name, &out, at + 4) == object::elf::SHT_REL {
            let info = u32le(object_name, &out, at + 44);
            let link = u32le(object_name, &out, at + 40);
            out[at + 44..at + 48].copy_from_slice(&(swap(info as usize) as u32).to_le_bytes());
            if link != 0 {
                out[at + 40..at + 44].copy_from_slice(&(swap(link as usize) as u32).to_le_bytes());
            }
        }
    }
    let file = object::File::parse(&out[..]).expect("parse permuted object");
    let symtab = file
        .sections()
        .find(|section| section.name().is_ok_and(|name| name == ".symtab"))
        .expect("permuted symtab");
    let (sym_off, sym_size) = symtab.file_range().expect("symtab range");
    let sym_off = sym_off as usize;
    assert_eq!(sym_size % 24, 0, "{object_name}: odd symtab size");
    for n in 0..sym_size / 24 {
        let at = sym_off + n as usize * 24 + 6;
        let shndx = u16::from_le_bytes(out[at..at + 2].try_into().expect("st_shndx"));
        if shndx as usize == a || shndx as usize == b {
            let new = swap(shndx as usize) as u16;
            out[at..at + 2].copy_from_slice(&new.to_le_bytes());
        }
    }
    out
}

/// Section-order permutation stays green: swapping two section
/// headers with fully remapped references is layout-only, so both
/// the envelope and the full hash must be unchanged (while the raw
/// bytes differ, proving the control is non-vacuous). The permuted
/// object must still parse and feed bpftool, like the review's
/// mutant; the semantic mutants stay red alongside.
#[test]
fn section_order_permutation_stays_green() {
    let objects = baseline_bpf_objects();
    let &(name, bytes) = objects
        .iter()
        .find(|(candidate, _)| *candidate == "p11scope-ebpf")
        .expect("p11scope-ebpf embedded");
    let file = object::File::parse(bytes).expect("parse embedded object");
    let index_of = |want: &str| {
        file.sections()
            .find(|section| {
                section
                    .name()
                    .is_ok_and(|section_name| section_name == want)
            })
            .unwrap_or_else(|| panic!("{name}: no {want} section"))
            .index()
            .0
    };
    let permuted = permute_section_headers(name, bytes, index_of(".text"), index_of("uprobe"));
    assert_ne!(permuted, bytes.to_vec(), "permutation is vacuous");
    let parsed = object::File::parse(&permuted[..]).expect("permuted object parses");
    assert!(
        parsed.sections().count() > 0,
        "permuted object holds sections"
    );
    let bpftool = locate_bpftool();
    let scratch = tempfile::tempdir().expect("permutation scratch dir");
    let types = bpftool_raw_types(&bpftool, name, &permuted, scratch.path());
    assert!(!types.is_empty(), "bpftool reads permuted object");
    assert_eq!(
        canonical_elf(name, bytes),
        canonical_elf(name, &permuted),
        "permutation changed the envelope"
    );
    assert_eq!(
        canonical_object_hash(&bpftool, name, bytes, scratch.path()),
        canonical_object_hash(&bpftool, name, &permuted, scratch.path()),
        "permutation changed the hash"
    );
}

/// One embedded-object mutation: (description, blob-relative byte
/// writes). Offsets derive from `object` section data (plus ELF64, BTF
/// and `.BTF.ext` fixed layouts, asserted where read). Every write
/// keeps the object parseable, so each kill is a semantic hash
/// mismatch: the test asserts the failure names the changed row, and a
/// parse panic fails the suite instead of masquerading as a kill.
fn bpf_mutations(object_name: &str, blob: &[u8]) -> Vec<(String, Vec<(usize, u8)>)> {
    use object::{Object, ObjectSection};
    let file = object::File::parse(blob).expect("parse embedded object");
    let range_of = |want: &str| {
        file.sections()
            .find(|section| section.name().is_ok_and(|name| name == want))
            .unwrap_or_else(|| panic!("{object_name}: no {want} section"))
            .file_range()
    };
    let mut mutations: Vec<(String, Vec<(usize, u8)>)> = Vec::new();
    let push_flip = |mutations: &mut Vec<(String, Vec<(usize, u8)>)>, label: &str, rel: usize| {
        mutations.push((label.to_owned(), vec![(rel, blob[rel] ^ 0xFF)]));
    };
    let push_u16 =
        |mutations: &mut Vec<(String, Vec<(usize, u8)>)>, label: &str, rel: usize, value: u16| {
            let bytes = value.to_le_bytes();
            mutations.push((label.to_owned(), vec![(rel, bytes[0]), (rel + 1, bytes[1])]));
        };
    let push_u32 =
        |mutations: &mut Vec<(String, Vec<(usize, u8)>)>, label: &str, rel: usize, value: u32| {
            let bytes = value.to_le_bytes();
            mutations.push((
                label.to_owned(),
                vec![
                    (rel, bytes[0]),
                    (rel + 1, bytes[1]),
                    (rel + 2, bytes[2]),
                    (rel + 3, bytes[3]),
                ],
            ));
        };
    if let Some((off, _)) = range_of(".BTF") {
        let base = off as usize;
        let hdr_len =
            u32::from_le_bytes(blob[base + 4..base + 8].try_into().expect("BTF hdr")) as usize;
        assert_eq!(hdr_len, 24, "{object_name}: unexpected BTF header len");
        push_flip(&mut mutations, "BTF type byte", base + hdr_len + 8);
    }
    if let Some((off, size)) = range_of(".symtab") {
        assert_eq!(size % 24, 0, "{object_name}: odd symtab size");
        let base = off as usize;
        push_flip(&mut mutations, "st_info", base + 24 + 4);
        push_flip(&mut mutations, "st_value", base + 24 + 8);
        // Elf64_Sym.st_shndx is at symbol-relative offset 6 (u16), not
        // 14 (which is st_value byte 6). The first entry with a normal
        // section index moves to a neighboring valid index, so the kill
        // is the moved symbol, not a parse failure. (Entry 1 is the
        // FILE symbol with SHN_ABS, unusable here.)
        let nsec = u16::try_from(file.sections().count()).expect("section count");
        let count = usize::try_from(size / 24).expect("symbol count");
        let entry = (1..count)
            .find(|index| {
                let at = base + index * 24 + 6;
                let shndx = u16::from_le_bytes(blob[at..at + 2].try_into().expect("st_shndx"));
                shndx != 0 && shndx < nsec
            })
            .unwrap_or_else(|| panic!("{object_name}: symtab holds no normal entry"));
        let shndx_at = base + entry * 24 + 6;
        let old = u16::from_le_bytes(blob[shndx_at..shndx_at + 2].try_into().expect("st_shndx"));
        push_u16(&mut mutations, "st_shndx", shndx_at, (old + 1) % nsec);
    }
    let nsyms = u32::try_from(file.symbols().count()).expect("symbol count");
    // Elf64_Rel holds r_offset (0:8) then r_info (8:8) with the symbol
    // index in the high 4 bytes: the target low byte is at entry
    // offset + 12, while + 8 is the relocation type low byte.
    if let Some((off, _)) = range_of(".rel.text") {
        let base = off as usize;
        let old = u32::from_le_bytes(blob[base + 12..base + 16].try_into().expect("sym"));
        assert!(old < nsyms, "{object_name}: .rel.text entry 0 past symbols");
        push_u32(
            &mut mutations,
            "reloc target",
            base + 12,
            (old + nsyms - 1) % nsyms,
        );
        push_flip(&mut mutations, "reloc type", base + 8);
    }
    if let Some((off, size)) = range_of(".text") {
        push_flip(
            &mut mutations,
            "text byte",
            off as usize + size as usize / 2,
        );
    }
    if let Some((off, _)) = range_of("maps") {
        push_flip(&mut mutations, "map spec byte", off as usize + 1);
    }
    // Review-exact mutants (values pinned, offsets derived per
    // build: absolute offsets shift with path lengths across
    // checkouts, so only semantic values pin; a real value shift
    // still fails loudly here).
    let old_type = u16::from_le_bytes(blob[0x10..0x12].try_into().expect("e_type"));
    assert_eq!(old_type, 1, "{object_name}: e_type no longer ET_REL");
    push_u16(&mut mutations, "elf-header-type", 0x10, 2);
    let text_index = file
        .sections()
        .find(|section| section.name().is_ok_and(|name| name == ".text"))
        .expect("text section")
        .index()
        .0;
    let text_flags = section_shdr(object_name, blob, text_index).flags;
    assert_eq!(text_flags, 0x6, "{object_name}: .text flags no longer 0x6");
    let shoff = u64le(object_name, blob, 40) as usize;
    let entsize = u16le(object_name, blob, 58) as usize;
    let flags_at = shoff + text_index * entsize + 8;
    assert_eq!(blob[flags_at], 0x6, "{object_name}: .text flags byte moved");
    mutations.push(("text-section-write-flag".to_owned(), vec![(flags_at, 0x7)]));
    let (ext_off, _) =
        section_file_range(object_name, &file, ".BTF.ext").expect(".BTF.ext section");
    let ext = &blob[ext_off..];
    let ext_hdr = u32le(object_name, ext, 4) as usize;
    let func_off = u32le(object_name, ext, 8) as usize;
    let func_len = u32le(object_name, ext, 12) as usize;
    assert!(
        func_len >= 20,
        "{object_name}: .BTF.ext func region holds no record"
    );
    // First record's type-id low byte: region record size (4) plus
    // first section framing (8) plus insn_off (4).
    let type_at = ext_off + ext_hdr + func_off + 12 + 4;
    assert_eq!(
        blob[type_at], 0x87,
        "{object_name}: func type-id value moved"
    );
    push_flip(&mut mutations, "btf-ext-func-info", type_at);
    let (rel_off, _) =
        section_file_range(object_name, &file, ".rel.BTF").expect(".rel.BTF section");
    let sym_at = rel_off + 12;
    let old_sym = u32::from_le_bytes(blob[sym_at..sym_at + 4].try_into().expect("sym"));
    assert_eq!(old_sym, 85, "{object_name}: .rel.BTF sym value moved");
    push_u32(&mut mutations, "rel-btf-symbol-target", sym_at, 84);
    // Relocation cross-reference mutants (one per relocation-section
    // shape, plus the kept->debug routing-boundary flip): sh_info and
    // sh_link retarget to different valid sections, so the object
    // still parses and each kill is the changed binding, never a
    // parse failure. Old bindings assert by resolved name (robust to
    // index layout); new bindings derive (first differing index).
    let mut section_names = BTreeMap::new();
    for section in file.sections() {
        section_names.insert(
            section.index().0,
            section.name().expect("section name").to_owned(),
        );
    }
    let index_of = |want: &str| {
        file.sections()
            .find(|section| section.name().is_ok_and(|name| name == want))
            .unwrap_or_else(|| panic!("{object_name}: no {want} section"))
            .index()
            .0
    };
    let shdr_at = |index: usize| shoff + index * entsize;
    let resolve = |index: u32| {
        section_names
            .get(&(index as usize))
            .unwrap_or_else(|| panic!("{object_name}: dangles at section {index}"))
            .clone()
    };
    for (label, reloc, expect_target, new_target) in [
        ("reloc-sh-info-text", ".rel.text", ".text", "uprobe"),
        (
            "reloc-sh-info-text-debug",
            ".rel.text",
            ".text",
            ".debug_info",
        ),
        ("reloc-sh-info-btf", ".rel.BTF", ".BTF", ".text"),
        ("reloc-sh-info-btf-ext", ".rel.BTF.ext", ".BTF.ext", ".BTF"),
        (
            "reloc-sh-info-debug",
            ".rel.debug_info",
            ".debug_info",
            ".text",
        ),
    ] {
        let ridx = index_of(reloc);
        let fields = section_shdr(object_name, blob, ridx);
        assert_eq!(
            fields.sh_type,
            object::elf::SHT_REL,
            "{object_name}: {reloc} no longer REL"
        );
        assert_eq!(
            resolve(fields.info),
            expect_target,
            "{object_name}: {reloc} target moved"
        );
        push_u32(
            &mut mutations,
            label,
            shdr_at(ridx) + 44,
            index_of(new_target) as u32,
        );
    }
    for reloc in [".rel.text", ".rel.BTF", ".rel.BTF.ext", ".rel.debug_info"] {
        let ridx = index_of(reloc);
        let fields = section_shdr(object_name, blob, ridx);
        assert_eq!(
            resolve(fields.link),
            ".symtab",
            "{object_name}: {reloc} link moved"
        );
        let nsec = file.sections().count();
        let new_link = (1..nsec)
            .find(|index| {
                section_names
                    .get(index)
                    .is_some_and(|name| name != ".symtab")
            })
            .unwrap_or_else(|| panic!("{object_name}: no differing link target"));
        push_u32(
            &mut mutations,
            &format!("reloc-sh-link-{reloc}"),
            shdr_at(ridx) + 40,
            new_link as u32,
        );
    }
    // sh_entsize is live in the header record (see the coverage test);
    // flipping the relocation entry stride must red the same way.
    let rel_text = index_of(".rel.text");
    let rel_entsize = section_shdr(object_name, blob, rel_text).entsize;
    assert_eq!(rel_entsize, 16, "{object_name}: .rel.text entsize moved");
    let stride_at = shdr_at(rel_text) + 56;
    let stride = 8u64.to_le_bytes();
    mutations.push((
        "reloc-sh-entsize".to_owned(),
        stride
            .iter()
            .enumerate()
            .map(|(i, byte)| (stride_at + i, *byte))
            .collect(),
    ));
    // First core record's spec string bytes (resolved through .BTF
    // strings, never the raw offset): flip the first spec byte.
    let core_off = u32le(object_name, ext, 24) as usize;
    let core_len = u32le(object_name, ext, 28) as usize;
    assert!(
        core_len >= 28,
        "{object_name}: .BTF.ext core region holds no record"
    );
    let core = &ext[ext_hdr + core_off..ext_hdr + core_off + core_len];
    assert_eq!(
        u32::from_le_bytes(core[..4].try_into().expect("core rec_size")),
        16,
        "{object_name}: core record size moved"
    );
    let spec_off = u32::from_le_bytes(core[12 + 8..12 + 12].try_into().expect("spec")) as usize;
    let btf_range = section_file_range(object_name, &file, ".BTF").expect(".BTF section");
    let (strings_start, strings) = btf_strings_from_range(object_name, blob, btf_range);
    let spec = btf_string_bytes_at(object_name, strings, spec_off);
    assert!(!spec.is_empty(), "{object_name}: first core spec is empty");
    push_flip(
        &mut mutations,
        "btf-ext-core-spec",
        strings_start + spec_off,
    );
    // License bytes through the explicit record (real `license`
    // section name; the legacy `.license` spelling routes the same
    // way but appears on no current object).
    if let Some((off, size)) = range_of("license") {
        assert!(size > 0, "{object_name}: empty license section");
        push_flip(&mut mutations, "license-byte", off as usize);
    }
    assert_eq!(
        mutations.len(),
        24,
        "{object_name}: {} mutation sites (need exactly 24)",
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
    for (label, writes) in bpf_mutations(name, bytes) {
        let mut mutant = exe_bytes.clone();
        for (rel, value) in &writes {
            mutant[blob_off + rel] = *value;
        }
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
            .env_remove(CANON_DUMP_ENV)
            .env_remove(DUMP_ENV)
            .env_remove(RECORD_ENV)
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
            combined.contains(&format!("BPF baseline row {name} changed")),
            "mutant {label} red is not the row-mismatch kill: {combined:.800}"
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

/// Fail-closed section-header coverage: flipping any hashed shdr
/// field changes the record; flipping a normalized field does not.
/// Together with the exhaustive destructuring in `canonical_shdr`,
/// no field can be read-but-unhashed again without a compile error
/// or a red test.
#[test]
fn shdr_classification_covers_every_field() {
    let names: BTreeMap<usize, String> = [
        (0, String::new()),
        (1, ".text".to_owned()),
        (2, ".symtab".to_owned()),
    ]
    .into_iter()
    .collect();
    let base = ShdrFields {
        name_off: 11,
        sh_type: object::elf::SHT_PROGBITS,
        flags: 6,
        addr: 0,
        offset: 4096,
        size: 120,
        link: 0,
        info: 0,
        addralign: 8,
        entsize: 0,
    };
    let record =
        |name: &str, fields: &ShdrFields| canonical_shdr("fixture", name, fields, &names).0;
    let base_record = record(".text", &base);
    // Every hashed field is live.
    for (label, fields) in [
        (
            "type",
            ShdrFields {
                sh_type: object::elf::SHT_NOBITS,
                ..base
            },
        ),
        ("flags", ShdrFields { flags: 7, ..base }),
        ("addr", ShdrFields { addr: 16, ..base }),
        (
            "align",
            ShdrFields {
                addralign: 16,
                ..base
            },
        ),
        (
            "entsize",
            ShdrFields {
                entsize: 24,
                ..base
            },
        ),
        ("size", ShdrFields { size: 121, ..base }),
        ("link", ShdrFields { link: 2, ..base }),
        ("info", ShdrFields { info: 3, ..base }),
    ] {
        assert_ne!(
            record(".text", &fields),
            base_record,
            "{label} flip invisible"
        );
    }
    // Relocation target index resolves to the target name.
    let reloc = ShdrFields {
        sh_type: object::elf::SHT_REL,
        info: 1,
        link: 2,
        ..base
    };
    let reloc_record = record(".rel.text", &reloc);
    assert_ne!(reloc_record, base_record, "reloc shape invisible");
    let retargeted = ShdrFields { info: 2, ..reloc };
    assert_ne!(
        record(".rel.text", &retargeted),
        reloc_record,
        "sh_info retarget invisible"
    );
    // Documented normalizations stay silent, each with its reason.
    let renamed_off = ShdrFields {
        name_off: 99,
        ..base
    };
    assert_eq!(
        record(".text", &renamed_off),
        base_record,
        "strtab offset leaks (layout)"
    );
    let moved = ShdrFields {
        offset: 8192,
        ..base
    };
    assert_eq!(
        record(".text", &moved),
        base_record,
        "file offset leaks (layout)"
    );
    let resized_btf = ShdrFields { size: 9999, ..base };
    assert_eq!(
        record(".BTF", &resized_btf),
        record(".BTF", &base),
        "path-sized size leaks"
    );
}

/// Core spec offsets resolve through strings: the same logical
/// record with strings placed differently (simulating a path-length
/// shift across checkouts) canonicalizes identically, while different
/// spec text reds. Guards the string-offset leakage class without a
/// second checkout.
#[test]
fn btfx_core_spec_offset_normalized() {
    fn region(spec_off: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&16u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&5u32.to_le_bytes());
        bytes.extend_from_slice(&spec_off.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes
    }
    let strings_a = b"\x00AAA\x000:1\x00";
    let strings_b = b"\x00AAA\x00ZZZZZZZZ\x000:1\x00";
    let rows_a = canonical_core_rows("fixture", ".BTF.ext", &region(5), strings_a);
    let rows_b = canonical_core_rows("fixture", ".BTF.ext", &region(14), strings_b);
    assert_eq!(rows_a.len(), 1);
    assert_eq!(rows_a, rows_b, "strings shift leaks into core rows");
    let strings_c = b"\x00AAA\x000:2\x00";
    let rows_c = canonical_core_rows("fixture", ".BTF.ext", &region(5), strings_c);
    assert_ne!(rows_a, rows_c, "spec text change invisible");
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
