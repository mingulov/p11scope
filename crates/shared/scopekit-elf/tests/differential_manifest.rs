//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live differential tests: the ported crate against the current in-tree
//! `p11scope-manifest` implementation on the same inputs. Every case
//! asserts identical success values AND identical refusal texts
//! (`ElfError::reason()` against the in-tree `String`).
//!
//! The `C_*` / `NSC_*` names below are opaque test-data strings (the
//! symbol vocabulary the observer passes as `wanted`/`presence`); the
//! crate under test names none of them (see `scopekit_elf` docs).
//! The `GETTERS` pair is the observer's presence vocabulary from the
//! in-tree exports walk.

use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;

#[path = "support/fixture.rs"]
mod fixture;

use fixture as fx;

const WANTED: &[&str] = &[
    "C_GetFunctionList",
    "C_GetInterfaceList",
    "C_GetInterface",
    "NSC_GetFunctionList",
    "FC_GetFunctionList",
    "C_NotThere",
];
const GETTERS: &[&str] = &["C_GetInterface", "C_GetInterfaceList"];

fn abi_tag(abi: scopekit_elf::ElfAbi) -> u8 {
    match abi {
        scopekit_elf::ElfAbi::Lp64 => 64,
        scopekit_elf::ElfAbi::Ilp32 => 32,
    }
}

fn in_tree_abi_tag(abi: p11scope_manifest::elf::ElfAbi) -> u8 {
    match abi {
        p11scope_manifest::elf::ElfAbi::Lp64 => 64,
        p11scope_manifest::elf::ElfAbi::Ilp32 => 32,
    }
}

/// Assert the refusal predicates agree between the in-tree prefix
/// matches (over the legacy text) and the typed predicates.
fn assert_predicates_agree(reason: &str, mine: &scopekit_elf::ElfError) {
    assert_eq!(
        p11scope_manifest::elf::is_table_cap_reason(reason),
        mine.is_table_cap(),
        "is_table_cap for {reason:?}"
    );
    assert_eq!(
        p11scope_manifest::elf::is_format_refusal_reason(reason),
        mine.is_format_refusal(),
        "is_format_refusal for {reason:?}"
    );
    assert_eq!(
        p11scope_manifest::elf::is_gate_refusal_reason(reason),
        mine.is_gate_refusal(),
        "is_gate_refusal for {reason:?}"
    );
}

struct Corpus {
    dir: PathBuf,
    provider: Vec<u8>,
    getters: Vec<u8>,
    exe: Vec<u8>,
    libc_user: Vec<u8>,
    rdebug: Vec<u8>,
    provider32: Vec<u8>,
    static_exe: Vec<u8>,
    system: Vec<(String, Vec<u8>)>,
}

impl Corpus {
    fn build(tag: &str) -> Self {
        let dir = fx::unique_dir(&format!("diff-manifest-{tag}"));
        let read = |path: PathBuf| std::fs::read(&path).unwrap();
        let provider = read(fx::gcc_provider(&dir, "provider"));
        let getters = read(fx::gcc_getter_provider(&dir, "getters"));
        let exe = read(fx::gcc_exe(&dir, "exe"));
        let libc_user = read(fx::gcc_libc_provider(&dir, "libcuser"));
        let rdebug = read(fx::gcc_rdebug_provider(&dir, "rdebug", 64));
        let provider32 = read(fx::gcc32_provider(&dir, "provider32"));
        let static_exe = read(fx::gcc(
            &dir,
            "static",
            "void entry_point(void) {}\n",
            &["-nostdlib", "-e", "entry_point"],
        ));
        let mut system = Vec::new();
        // Required residents (mirrors the manifest suite's stance).
        let mut saw_sh = false;
        let mut saw_libc = false;
        for candidate in ["/bin/sh", "/bin/true"] {
            if let Ok(bytes) = std::fs::read(candidate) {
                saw_sh = true;
                system.push((candidate.to_string(), bytes));
            }
        }
        assert!(
            saw_sh,
            "the test environment must provide /bin/sh or /bin/true"
        );
        for candidate in [
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/libc.so.6",
            "/usr/lib/libc.so.6",
        ] {
            if let Ok(bytes) = std::fs::read(candidate) {
                saw_libc = true;
                system.push((candidate.to_string(), bytes));
                break;
            }
        }
        assert!(saw_libc, "the test environment must provide a libc");
        for candidate in [
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/lib/ld-linux.so.2",
        ] {
            if let Ok(bytes) = std::fs::read(candidate) {
                system.push((candidate.to_string(), bytes));
                break;
            }
        }
        // Optional installed providers: exercised when present, skipped
        // with a note when absent (same stance as the manifest suite).
        for optional in [
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
        ] {
            if let Ok(bytes) = std::fs::read(optional) {
                system.push((optional.to_string(), bytes));
            } else {
                eprintln!("SKIP: {optional} not installed");
            }
        }
        Self {
            dir,
            provider,
            getters,
            exe,
            libc_user,
            rdebug,
            provider32,
            static_exe,
            system,
        }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> std::fs::File {
        let path = fx::write_file(&self.dir, name, bytes);
        std::fs::File::open(&path).unwrap()
    }

    /// Every whole input: gcc fixtures plus system objects.
    fn all(&self) -> Vec<(&str, &[u8])> {
        let mut inputs: Vec<(&str, &[u8])> = vec![
            ("provider", &self.provider),
            ("getters", &self.getters),
            ("exe", &self.exe),
            ("libc-user", &self.libc_user),
            ("rdebug", &self.rdebug),
            ("provider32", &self.provider32),
            ("static-exe", &self.static_exe),
        ];
        for (name, bytes) in &self.system {
            inputs.push((name.as_str(), bytes.as_slice()));
        }
        inputs
    }
}

/// D1: the table gate over headers, mutants and crafted tables.
#[test]
fn d1_table_bounds_from_header_agrees() {
    let corpus = Corpus::build("d1");
    let mut headers: Vec<(&str, Vec<u8>)> = Vec::new();
    for (name, bytes) in corpus.all() {
        headers.push((name, bytes[..bytes.len().min(64)].to_vec()));
    }
    // Crafted mutants over the provider header.
    let base = &corpus.provider[..64];
    let mut over_phdr = base.to_vec();
    fx::put_u16(&mut over_phdr, 56, 1171);
    let mut at_phdr = base.to_vec();
    fx::put_u16(&mut at_phdr, 56, 1170);
    let mut over_shdr = base.to_vec();
    fx::put_u16(&mut over_shdr, 60, 16385);
    let mut big_endian = base.to_vec();
    big_endian[5] = 2;
    let mut bad_class = base.to_vec();
    bad_class[4] = 9;
    headers.extend([
        ("over-phdr", over_phdr),
        ("at-phdr", at_phdr),
        ("over-shdr", over_shdr),
        ("big-endian", big_endian),
        ("bad-class", bad_class),
        ("empty", Vec::new()),
        ("short", base[..32].to_vec()),
        ("text", b"#!/bin/sh\necho hi\n".to_vec()),
        ("mz", b"MZ stub".to_vec()),
    ]);
    for (name, header) in &headers {
        let old = p11scope_manifest::elf::table_bounds_from_header(header, None);
        let new = scopekit_elf::table_bounds_from_header(header, None);
        match (old, new) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.header_bytes, b.header_bytes, "{name}");
                assert_eq!(a.program_table_bytes, b.program_table_bytes, "{name}");
                assert_eq!(a.section_table_bytes, b.section_table_bytes, "{name}");
                assert_eq!(a.program_entries, b.program_entries, "{name}");
                assert_eq!(a.section_entries, b.section_entries, "{name}");
                assert_eq!(a.table_bytes(), b.table_bytes(), "{name}");
                assert_eq!(a.table_entries(), b.table_entries(), "{name}");
                for window in [0, 1, 4096, 1 << 26, u64::MAX] {
                    assert_eq!(
                        a.span_refusal(window),
                        b.span_refusal(window).map(|e| e.reason()),
                        "{name} window {window}"
                    );
                }
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b.reason(), "{name}");
                assert_predicates_agree(&a, &b);
            }
            (a, b) => panic!("{name}: verdict split: {a:?} vs {b:?}"),
        }
    }
}

/// D2: the file probe over whole inputs plus mutants, incl. moved bytes.
#[test]
fn d2_read_table_bounds_agrees() {
    let corpus = Corpus::build("d2");
    let mut inputs = corpus.all();
    let mut truncated = corpus.provider.clone();
    truncated.truncate(100);
    inputs.push(("truncated-100", &truncated));
    for (index, (name, bytes)) in inputs.iter().enumerate() {
        let file = corpus.file(&format!("d2-{index}"), bytes);
        let (old, old_moved) = p11scope_manifest::elf::read_table_bounds(&file);
        let (new, new_moved) = scopekit_elf::read_table_bounds(&file);
        assert_eq!(old_moved, new_moved, "{name}: probe bytes");
        match (old, new) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.header_bytes, b.header_bytes, "{name}");
                assert_eq!(a.program_table_bytes, b.program_table_bytes, "{name}");
                assert_eq!(a.section_table_bytes, b.section_table_bytes, "{name}");
                assert_eq!(a.dynsym_bytes, b.dynsym_bytes, "{name}");
                assert_eq!(a.dynstr_bytes, b.dynstr_bytes, "{name}");
                assert_eq!(a.dynamic_bytes, b.dynamic_bytes, "{name}");
                assert_eq!(a.program_entries, b.program_entries, "{name}");
                assert_eq!(a.section_entries, b.section_entries, "{name}");
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b.reason(), "{name}");
                assert_predicates_agree(&a, &b);
            }
            (a, b) => panic!("{name}: verdict split: {a:?} vs {b:?}"),
        }
    }
    // The injectable reader twin, over one input with a counting reader.
    let file = corpus.file("d2-reader", &corpus.provider);
    let mut reader = |buf: &mut [u8], offset: u64| file.read_at(buf, offset);
    let (old, old_moved) =
        p11scope_manifest::elf::read_table_bounds_with(&mut reader, corpus.provider.len() as u64);
    let (new, new_moved) =
        scopekit_elf::read_table_bounds_with(&mut reader, corpus.provider.len() as u64);
    assert_eq!(old_moved, new_moved);
    match (old, new) {
        (Ok(a), Ok(b)) => assert_eq!(a.dynsym_bytes, b.dynsym_bytes),
        (Err(a), Err(b)) => assert_eq!(a, b.reason()),
        (a, b) => panic!("reader twin split: {a:?} vs {b:?}"),
    }
}

/// D3: snapshots and every snapshot query over whole inputs.
#[test]
fn d3_snapshot_queries_agree() {
    let corpus = Corpus::build("d3");
    let names = [
        "C_GetFunctionList",
        "NSC_GetFunctionList",
        "C_NotThere",
        "_r_debug",
        "pad",
    ];
    for (index, (name, bytes)) in corpus.all().iter().enumerate() {
        let file = corpus.file(&format!("d3-{index}"), bytes);
        let old = p11scope_manifest::elf::ElfSnapshot::read(&file);
        let new = scopekit_elf::ElfSnapshot::from_vec(bytes.to_vec());
        match (old, new) {
            (Ok(a), Ok(b)) => {
                assert_eq!(in_tree_abi_tag(a.abi()), abi_tag(b.abi()), "{name}: abi");
                assert_eq!(a.interpreter(), b.interpreter(), "{name}: interpreter");
                assert_eq!(
                    a.table_bounds().table_entries(),
                    b.table_bounds().table_entries(),
                    "{name}: entries"
                );
                assert_eq!(
                    a.table_bounds().table_bytes(),
                    b.table_bounds().table_bytes(),
                    "{name}: bytes"
                );
                for symbol in names {
                    match (a.defined_symbol(symbol), b.defined_symbol(symbol)) {
                        (Ok(x), Ok(y)) => assert_eq!(
                            x.map(|f| (f.virtual_address, f.file_offset)),
                            y.map(|f| (f.virtual_address, f.file_offset)),
                            "{name}: defined_symbol({symbol})"
                        ),
                        (Err(x), Err(y)) => assert_eq!(x, y.reason(), "{name}: {symbol}"),
                        (x, y) => panic!("{name}: defined_symbol({symbol}) split: {x:?} vs {y:?}"),
                    }
                    for size in [1usize, 28, 4096] {
                        match (
                            a.defined_symbol_virtual_address(symbol, size),
                            b.defined_symbol_virtual_address(symbol, size),
                        ) {
                            (Ok(x), Ok(y)) => assert_eq!(x, y, "{name}: vaddr({symbol},{size})"),
                            (Err(x), Err(y)) => assert_eq!(x, y.reason(), "{name}: {symbol}"),
                            (x, y) => {
                                panic!("{name}: vaddr({symbol},{size}) split: {x:?} vs {y:?}")
                            }
                        }
                    }
                }
                for offset in [0u64, 1, 0x1000, u64::MAX] {
                    assert_eq!(
                        a.is_executable_offset(offset),
                        b.is_executable_offset(offset),
                        "{name}: executable({offset:#x})"
                    );
                }
                match (a.exports_matching(WANTED), b.exports_matching(WANTED)) {
                    (Ok(x), Ok(y)) => assert_eq!(x, y, "{name}: exports"),
                    (Err(x), Err(y)) => assert_eq!(x, y.reason(), "{name}: exports"),
                    (x, y) => panic!("{name}: exports split: {x:?} vs {y:?}"),
                }
                match (
                    p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                        a.raw_scan_facts(WANTED, meter)
                    })
                    .0,
                    scopekit_elf::ProofMeter::tallied(|meter| {
                        b.raw_scan_facts(WANTED, GETTERS, meter)
                    })
                    .0,
                ) {
                    (Ok(x), Ok(y)) => {
                        assert_eq!(in_tree_abi_tag(x.abi), abi_tag(y.abi), "{name}: raw abi");
                        assert_eq!(x.exports, y.exports, "{name}: raw exports");
                        assert_eq!(x.getter_present, y.presence_present, "{name}: presence");
                        assert_eq!(x.witness_fault, y.witness_fault, "{name}: fault");
                        assert_eq!(
                            x.excluded_anchor_ranges, y.excluded_anchor_ranges,
                            "{name}: ranges"
                        );
                        assert_eq!(x.structural_bytes, y.structural_bytes, "{name}: bytes");
                        assert_eq!(x.work_units, y.work_units, "{name}: work");
                    }
                    (Err(x), Err(y)) => assert_eq!(x, y.reason(), "{name}: raw_scan"),
                    (x, y) => panic!("{name}: raw_scan split: {x:?} vs {y:?}"),
                }
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b.reason(), "{name}: constructor");
                assert_predicates_agree(&a, &b);
            }
            (a, b) => panic!("{name}: constructor split: {a:?} vs {b:?}"),
        }
    }
}

/// D4: the demand-paged entries over whole inputs.
#[test]
fn d4_mapped_entries_agree() {
    let corpus = Corpus::build("d4");
    for (index, (name, bytes)) in corpus.all().iter().enumerate() {
        let file = corpus.file(&format!("d4-{index}"), bytes);
        let len = file.metadata().unwrap().len();
        match (
            p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                p11scope_manifest::elf::read_export_facts(&file, WANTED, meter)
            })
            .0,
            scopekit_elf::ProofMeter::tallied(|meter| {
                scopekit_elf::read_export_facts(&file, WANTED, meter)
            })
            .0,
        ) {
            (Ok(a), Ok(b)) => {
                assert_eq!(in_tree_abi_tag(a.0), abi_tag(b.0), "{name}: abi");
                assert_eq!(a.1, b.1, "{name}: exports");
                assert_eq!(a.2, b.2, "{name}: charged");
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b.reason(), "{name}");
                assert_predicates_agree(&a, &b);
            }
            (a, b) => panic!("{name}: export_facts split: {a:?} vs {b:?}"),
        }
        for max in [len, len.saturating_sub(1), 0, u64::MAX] {
            match (
                p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                    p11scope_manifest::elf::read_export_facts_bounded(&file, WANTED, max, meter)
                })
                .0,
                scopekit_elf::ProofMeter::tallied(|meter| {
                    scopekit_elf::read_export_facts_bounded(&file, WANTED, max, meter)
                })
                .0,
            ) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(in_tree_abi_tag(a.0), abi_tag(b.0), "{name}: bounded {max}");
                    assert_eq!((a.1, a.2), (b.1, b.2), "{name}: bounded {max}");
                }
                (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{name}: bounded {max}"),
                (a, b) => panic!("{name}: bounded {max} split: {a:?} vs {b:?}"),
            }
            match (
                p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                    p11scope_manifest::elf::read_raw_scan_facts_bounded(&file, WANTED, max, meter)
                })
                .0,
                scopekit_elf::ProofMeter::tallied(|meter| {
                    scopekit_elf::read_raw_scan_facts_bounded(&file, WANTED, GETTERS, max, meter)
                })
                .0,
            ) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(a.exports, b.exports, "{name}: raw {max}");
                    assert_eq!(a.getter_present, b.presence_present, "{name}: raw {max}");
                    assert_eq!(a.witness_fault, b.witness_fault, "{name}: raw {max}");
                    assert_eq!(
                        a.excluded_anchor_ranges, b.excluded_anchor_ranges,
                        "{name}: raw {max}"
                    );
                    assert_eq!(a.structural_bytes, b.structural_bytes, "{name}: raw {max}");
                    assert_eq!(a.work_units, b.work_units, "{name}: raw {max}");
                }
                (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{name}: raw {max}"),
                (a, b) => panic!("{name}: raw {max} split: {a:?} vs {b:?}"),
            }
        }
    }
}

/// D5: whole-file conveniences — in-tree file readers against the
/// documented heldfile+parse composition (`from_vec` + query).
#[test]
fn d5_file_conveniences_match_the_composition() {
    use std::io::Read as _;
    let corpus = Corpus::build("d5");
    for (index, (name, bytes)) in corpus.all().iter().enumerate() {
        let file = corpus.file(&format!("d5-{index}"), bytes);
        let mut held = Vec::new();
        (&file).read_to_end(&mut held).expect("fixture reads");
        // `exports_matching(file, wanted)`.
        match (
            p11scope_manifest::elf::exports_matching(&file, WANTED),
            scopekit_elf::ElfSnapshot::from_vec(held.clone())
                .map_err(|e| e.reason())
                .and_then(|s| s.exports_matching(WANTED).map_err(|e| e.reason())),
        ) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{name}: exports_matching"),
            (Err(a), Err(b)) => assert_eq!(a, b, "{name}: exports_matching"),
            (a, b) => panic!("{name}: exports_matching split: {a:?} vs {b:?}"),
        }
        // `symbol_file_offset(file, name)` for two names.
        for symbol in ["C_GetFunctionList", "C_NotThere"] {
            match (
                p11scope_manifest::elf::symbol_file_offset(&file, symbol),
                scopekit_elf::ElfSnapshot::from_vec(held.clone())
                    .map_err(|e| e.reason())
                    .and_then(|s| {
                        s.defined_symbol(symbol)
                            .map(|o| o.map(|f| f.file_offset))
                            .map_err(|e| e.reason())
                    }),
            ) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{name}: symbol({symbol})"),
                (Err(a), Err(b)) => assert_eq!(a, b, "{name}: symbol({symbol})"),
                (a, b) => panic!("{name}: symbol({symbol}) split: {a:?} vs {b:?}"),
            }
        }
        // `needed_libraries(file)`.
        match (
            p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                p11scope_manifest::elf::needed_libraries(&file, meter)
            })
            .0,
            scopekit_elf::ProofMeter::tallied(|meter| scopekit_elf::needed_libraries(&file, meter))
                .0,
        ) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{name}: needed"),
            (Err(a), Err(b)) => {
                assert_eq!(a, b.reason(), "{name}: needed");
                assert_predicates_agree(&a, &b);
            }
            (a, b) => panic!("{name}: needed split: {a:?} vs {b:?}"),
        }
        // `entry_file_offset(file)` against `from_vec` + query.
        match (
            p11scope_manifest::elf::entry_file_offset(&file),
            scopekit_elf::ElfSnapshot::from_vec(held.clone())
                .map_err(|e| e.reason())
                .and_then(|s| s.entry_file_offset().map_err(|e| e.reason())),
        ) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{name}: entry"),
            (Err(a), Err(b)) => assert_eq!(a, b, "{name}: entry"),
            (a, b) => panic!("{name}: entry split: {a:?} vs {b:?}"),
        }
    }
}

/// D7: generated inputs — deterministic byte flips and truncations of
/// the provider, through the gate, the snapshot and the mapped entry.
#[test]
fn d7_generated_inputs_agree() {
    let corpus = Corpus::build("d7");
    let base = &corpus.provider;
    // xorshift64 with a fixed seed: deterministic across runs.
    let mut state: u64 = 0x243f_6a88_85a3_08d3;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut inputs: Vec<(&str, Vec<u8>)> = Vec::new();
    for i in 0..240 {
        let mut bytes = base.clone();
        let at = (next() % bytes.len() as u64) as usize;
        bytes[at] ^= (next() % 255 + 1) as u8;
        let _ = i;
        inputs.push(("flip", bytes));
    }
    for i in 0..32 {
        let len = base.len() * (i + 1) / 33;
        inputs.push(("trunc", base[..len].to_vec()));
    }
    for (i, (kind, bytes)) in inputs.iter().enumerate() {
        let header = &bytes[..bytes.len().min(64)];
        match (
            p11scope_manifest::elf::table_bounds_from_header(header, None),
            scopekit_elf::table_bounds_from_header(header, None),
        ) {
            (Ok(a), Ok(b)) => assert_eq!(
                (
                    a.program_table_bytes,
                    a.section_table_bytes,
                    a.program_entries,
                    a.section_entries
                ),
                (
                    b.program_table_bytes,
                    b.section_table_bytes,
                    b.program_entries,
                    b.section_entries
                ),
                "{kind}#{i}: gate"
            ),
            (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{kind}#{i}: gate"),
            (a, b) => panic!(
                "{kind}#{i}: gate split: {a:?} vs {:?}",
                b.map(|_| ()).map_err(|e| e.reason())
            ),
        }
        let file = corpus.file(&format!("d7-{i}"), bytes);
        match (
            p11scope_manifest::elf::ElfSnapshot::read(&file),
            scopekit_elf::ElfSnapshot::from_vec(bytes.clone()),
        ) {
            (Ok(a), Ok(b)) => {
                assert_eq!(
                    in_tree_abi_tag(a.abi()),
                    abi_tag(b.abi()),
                    "{kind}#{i}: abi"
                );
                assert_eq!(a.interpreter(), b.interpreter(), "{kind}#{i}: interp");
            }
            (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{kind}#{i}: snapshot"),
            (a, b) => panic!(
                "{kind}#{i}: snapshot split: {a:?} vs {:?}",
                b.map(|_| ()).map_err(|e| e.reason())
            ),
        }
        // Full mapped comparison on a throttled subset (every 8th) to
        // bound the mapping churn.
        if i % 8 != 0 {
            continue;
        }
        match (
            p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                p11scope_manifest::elf::read_export_facts(&file, WANTED, meter)
            })
            .0,
            scopekit_elf::ProofMeter::tallied(|meter| {
                scopekit_elf::read_export_facts(&file, WANTED, meter)
            })
            .0,
        ) {
            (Ok(a), Ok(b)) => assert_eq!((a.1, a.2), (b.1, b.2), "{kind}#{i}: mapped"),
            (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{kind}#{i}: mapped"),
            (a, b) => panic!("{kind}#{i}: mapped split: {a:?} vs {b:?}"),
        }
    }
}

/// Many-program-header ELF64: `phnum` null entries at 64.
fn many_phdr_elf(phnum: u16) -> Vec<u8> {
    let mut file = vec![0u8; 64 + phnum as usize * 56];
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    fx::put_u64(&mut file, 0x20, 64);
    fx::put_u16(&mut file, 0x36, 56);
    fx::put_u16(&mut file, 0x38, phnum);
    file
}

/// Many-section-header ELF64: `shnum` null entries at 0x1000.
fn many_shdr_elf(shnum: u16) -> Vec<u8> {
    let mut file = vec![0u8; 0x1000 + shnum as usize * 64];
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    fx::put_u64(&mut file, 40, 0x1000);
    fx::put_u16(&mut file, 54, 56);
    fx::put_u16(&mut file, 56, 1);
    fx::put_u16(&mut file, 58, 64);
    fx::put_u16(&mut file, 60, shnum);
    file
}

/// D8: crafted table caps, extended counts, foreign magic and lying
/// spans — through the gate, the probe, the snapshot and the mapped
/// entries, mirroring the in-tree table-cap corpus.
#[test]
fn d8_table_caps_agree_on_every_entry_point() {
    let corpus = Corpus::build("d8");
    // Extended program count via section 0.
    let mut xnum_small = many_shdr_elf(2);
    fx::put_u16(&mut xnum_small, 56, 0xffff);
    fx::put_u32(&mut xnum_small, 0x1000 + 44, 10);
    let mut xnum_big = many_shdr_elf(2);
    fx::put_u16(&mut xnum_big, 56, 0xffff);
    fx::put_u32(&mut xnum_big, 0x1000 + 44, 100_000);
    // Extended section count via section 0 (table space for section 0
    // with the header count zeroed).
    let mut xsh_small = many_shdr_elf(2);
    fx::put_u16(&mut xsh_small, 60, 0);
    fx::put_u64(&mut xsh_small, 0x1000 + 32, 40);
    let mut xsh_big = many_shdr_elf(2);
    fx::put_u16(&mut xsh_big, 60, 0);
    fx::put_u64(&mut xsh_big, 0x1000 + 32, 100_000);
    // Zero program entry size with PN_XNUM: no billed walk.
    let mut zero_xnum = many_shdr_elf(2);
    fx::put_u16(&mut zero_xnum, 56, 0xffff);
    fx::put_u16(&mut zero_xnum, 54, 0);
    // Mach-O and big-endian sparse shapes refuse pre-parse.
    let mut macho = vec![0u8; 64];
    macho[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    let mut bigendian = many_phdr_elf(4);
    bigendian[5] = 2;
    // A dynsym spanicer: SHT_DYNSYM claiming past-EOF bytes.
    let mut lying = many_shdr_elf(4);
    fx::put_u32(&mut lying, 0x1000 + 64 + 4, 11);
    fx::put_u64(&mut lying, 0x1000 + 64 + 32, 1 << 40);
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("phdr-at-cap", many_phdr_elf(1170)),
        ("phdr-over-cap", many_phdr_elf(1171)),
        ("shdr-at-cap", many_shdr_elf(16384)),
        ("shdr-over-cap", many_shdr_elf(16385)),
        ("xnum-small", xnum_small),
        ("xnum-big", xnum_big),
        ("xsh-small", xsh_small),
        ("xsh-big", xsh_big),
        ("zero-xnum", zero_xnum),
        ("macho", macho),
        ("bigendian", bigendian),
        ("pe", b"MZ fake dos stub".to_vec()),
        ("lying-dynsym", lying),
        ("empty", Vec::new()),
    ];
    for (index, (name, bytes)) in inputs.iter().enumerate() {
        let header = &bytes[..bytes.len().min(64)];
        match (
            p11scope_manifest::elf::table_bounds_from_header(header, None),
            scopekit_elf::table_bounds_from_header(header, None),
        ) {
            (Ok(a), Ok(b)) => assert_eq!(
                (a.program_table_bytes, a.section_table_bytes),
                (b.program_table_bytes, b.section_table_bytes),
                "{name}: gate"
            ),
            (Err(a), Err(b)) => {
                assert_eq!(a, b.reason(), "{name}: gate");
                assert_predicates_agree(&a, &b);
            }
            (a, b) => panic!("{name}: gate split: {a:?} vs {b:?}"),
        }
        let file = corpus.file(&format!("d8-{index}"), bytes);
        match (
            p11scope_manifest::elf::read_table_bounds(&file).0,
            scopekit_elf::read_table_bounds(&file).0,
        ) {
            (Ok(a), Ok(b)) => assert_eq!(
                (a.program_table_bytes, a.section_table_bytes, a.dynsym_bytes),
                (b.program_table_bytes, b.section_table_bytes, b.dynsym_bytes),
                "{name}: probe"
            ),
            (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{name}: probe"),
            (a, b) => panic!("{name}: probe split: {a:?} vs {b:?}"),
        }
        match (
            p11scope_manifest::elf::ElfSnapshot::read(&file),
            scopekit_elf::ElfSnapshot::from_vec(bytes.clone()),
        ) {
            (Ok(_), Ok(_)) => {}
            (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{name}: snapshot"),
            (a, b) => panic!("{name}: snapshot split: {a:?} vs {b:?}"),
        }
        match (
            p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                p11scope_manifest::elf::read_export_facts(&file, WANTED, meter)
            })
            .0,
            scopekit_elf::ProofMeter::tallied(|meter| {
                scopekit_elf::read_export_facts(&file, WANTED, meter)
            })
            .0,
        ) {
            (Ok(a), Ok(b)) => assert_eq!((a.1, a.2), (b.1, b.2), "{name}: mapped"),
            (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{name}: mapped"),
            (a, b) => panic!("{name}: mapped split: {a:?} vs {b:?}"),
        }
        match (
            p11scope_manifest::elf::ProofMeter::tallied(|meter| {
                p11scope_manifest::elf::needed_libraries(&file, meter)
            })
            .0,
            scopekit_elf::ProofMeter::tallied(|meter| scopekit_elf::needed_libraries(&file, meter))
                .0,
        ) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{name}: needed"),
            (Err(a), Err(b)) => assert_eq!(a, b.reason(), "{name}: needed"),
            (a, b) => panic!("{name}: needed split: {a:?} vs {b:?}"),
        }
    }
}

/// D6: the identity inspection's ELF facts against `ValidatedObject`.
#[test]
fn d6_inspection_facts_match_validated_object() {
    let corpus = Corpus::build("d6");
    for (index, (name, bytes)) in corpus.all().iter().enumerate() {
        for wanted in [WANTED, &[] as &[&str]] {
            let file = corpus.file(&format!("d6-{index}-{}", wanted.len()), bytes);
            let old = p11scope_manifest::identity::inspect_file_with_reader_exporting(
                &file,
                |file, buf, offset| file.read_at(buf, offset),
                wanted,
            );
            let new = scopekit_elf::ValidatedObject::parse(bytes);
            match (old, new) {
                (Ok(a), Ok(b)) => {
                    assert_eq!(
                        in_tree_abi_tag(a.abi),
                        abi_tag(b.abi()),
                        "{name}: abi (wanted {})",
                        wanted.len()
                    );
                    // The in-tree inspection skips the walk when nothing
                    // was asked for; the switch-over keeps that skip at
                    // the call site (see CALLERS.md §7).
                    let walk = if wanted.is_empty() {
                        scopekit_elf::ExportWalk::default()
                    } else {
                        b.export_walk(wanted, GETTERS)
                    };
                    assert_eq!(a.exports, walk.exports, "{name}: exports");
                    assert_eq!(a.getter_present, walk.presence_present, "{name}: presence");
                    assert_eq!(a.witness_fault, walk.witness_fault, "{name}: fault");
                    assert_eq!(
                        Ok(&a.function_starts),
                        b.function_starts().as_ref(),
                        "{name}: starts"
                    );
                    assert_eq!(
                        a.executable_ranges.as_slice(),
                        b.executable_ranges(),
                        "{name}: ranges"
                    );
                    match b.build_id() {
                        Ok(Some(raw)) => {
                            assert_eq!(
                                a.identity.kind,
                                p11scope_manifest::identity::IdentityKind::GnuBuildId,
                                "{name}: kind"
                            );
                            assert_eq!(
                                a.identity.value,
                                Some(raw.iter().map(|v| format!("{v:02x}")).collect::<String>()),
                                "{name}: build-id"
                            );
                        }
                        Ok(None) => {
                            assert_eq!(
                                a.identity.kind,
                                p11scope_manifest::identity::IdentityKind::Sha256,
                                "{name}: kind"
                            );
                            assert_eq!(a.identity.note, None, "{name}: note");
                        }
                        Err(error) => {
                            assert_eq!(
                                a.identity.kind,
                                p11scope_manifest::identity::IdentityKind::Sha256,
                                "{name}: kind"
                            );
                            assert_eq!(
                                a.identity.note,
                                Some(format!("build-id read failed: {}", error.reason())),
                                "{name}: build-id note"
                            );
                        }
                    }
                }
                (Err(a), Err(b)) => {
                    assert_eq!(a, b.reason(), "{name}: inspect");
                    assert_predicates_agree(&a, &b);
                }
                (a, b) => panic!(
                    "{name}: inspect split (wanted {}): {a:?} vs {:?}",
                    wanted.len(),
                    b.map(|_| "ok".to_string()).map_err(|e| e.reason())
                ),
            }
        }
    }
}
