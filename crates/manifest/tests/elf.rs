//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use object::elf;
use p11scope_manifest::elf::{
    ElfAbi, ElfSnapshot, RawScanElfFacts, entry_file_offset, exports_matching,
    exports_matching_bounded, needed_libraries, read_export_facts, read_export_facts_bounded,
    read_raw_scan_facts_bounded, read_raw_scan_facts_bounded_with_reader, read_table_bounds_with,
    symbol_file_offset, symbol_file_offset_bounded, table_bounds_from_header,
};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cc_so(dir: &Path, name: &str, source: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("{name}.so"));
    std::fs::write(&c, source).unwrap();
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&c)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

fn cc_exe(dir: &Path, name: &str, source: &str) -> PathBuf {
    cc_exe_width(dir, name, source, 64)
}

fn cc_exe_width(dir: &Path, name: &str, source: &str, bits: u8) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let exe = dir.join(name);
    std::fs::write(&c, source).unwrap();
    let ok = Command::new("gcc")
        .arg(format!("-m{bits}"))
        .args(["-rdynamic", "-o"])
        .arg(&exe)
        .arg(&c)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    exe
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Hermetic executable with a custom entry point: `-nostdlib` means no libc
/// is needed at all, so the static variant also builds without a static
/// toolchain — the shape a statically linked observer has.
fn cc_entry_exe(dir: &Path, name: &str, extra: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    let exe = dir.join(name);
    std::fs::write(&c, "void entry_point(void) {}\n").unwrap();
    let mut cmd = Command::new("gcc");
    cmd.args(["-nostdlib", "-e", "entry_point", "-o"]);
    cmd.arg(&exe).arg(&c).args(extra);
    let ok = cmd.status().unwrap().success();
    assert!(ok, "gcc failed for {name}");
    exe
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn program_header(bytes: &[u8], kind: u32, executable: bool) -> std::ops::Range<usize> {
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4], 2, "fixture must be ELF64");
    assert_eq!(bytes[5], 1, "fixture must be little-endian");
    let start: usize = le_u64(bytes, 0x20).try_into().unwrap();
    let size = usize::from(le_u16(bytes, 0x36));
    let count = usize::from(le_u16(bytes, 0x38));
    (0..count)
        .map(|index| start + index * size)
        .find(|offset| {
            u32::from_le_bytes(bytes[*offset..*offset + 4].try_into().unwrap()) == kind
                && (!executable
                    || u32::from_le_bytes(bytes[*offset + 4..*offset + 8].try_into().unwrap())
                        & elf::PF_X
                        != 0)
        })
        .map(|offset| offset..offset + size)
        .unwrap()
}

const REGISTRY: &[&str] = &[
    "C_GetFunctionList",
    "C_GetInterfaceList",
    "C_GetInterface",
    "NSC_GetFunctionList",
    "FC_GetFunctionList",
];

#[test]
fn snapshot_reads_once_and_separates_data_from_attachable_hook() {
    let d = tmp("elf-snapshot-once");
    let exe = cc_exe(
        &d,
        "loader-fixture",
        "unsigned long loader_state = 7;\n\
         void loader_hook(void) {}\n\
         int main(void) { loader_hook(); return (int)loader_state; }\n",
    );
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();

    // Destroy the backing bytes after the snapshot. Every fact below must still
    // come from the one retained read, never from reopening or rereading the ELF.
    std::fs::write(&exe, b"not an ELF any more").unwrap();

    let interpreter = snapshot.interpreter().unwrap();
    assert!(interpreter.starts_with(b"/"), "{interpreter:?}");

    let state = snapshot.defined_symbol("loader_state").unwrap().unwrap();
    assert_ne!(state.virtual_address, 0);
    assert!(!snapshot.is_executable_offset(state.file_offset));

    let hook = snapshot.defined_symbol("loader_hook").unwrap().unwrap();
    assert_ne!(hook.virtual_address, 0);
    assert!(snapshot.is_executable_offset(hook.file_offset));
}

#[test]
fn interpreter_absence_and_malformed_nul_are_explicit() {
    let d = tmp("elf-interpreter-refusals");
    let shared = cc_so(&d, "no-interpreter", "int hook(void) { return 0; }\n");
    let file = p11scope_manifest::identity::open_object(&shared).unwrap();
    assert_eq!(ElfSnapshot::read(&file).unwrap().interpreter(), None);

    let exe = cc_exe(&d, "bad-interpreter", "int main(void) { return 0; }\n");
    let mut bytes = std::fs::read(&exe).unwrap();
    let header = program_header(&bytes, elf::PT_INTERP, false);
    let offset: usize = le_u64(&bytes, header.start + 8).try_into().unwrap();
    let size: usize = le_u64(&bytes, header.start + 32).try_into().unwrap();
    bytes[offset + size - 1] = b'X';
    std::fs::write(&exe, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    let error = ElfSnapshot::read(&file).unwrap_err();
    assert!(error.contains("NUL"), "{error}");

    let exe = cc_exe(&d, "embedded-nul", "int main(void) { return 0; }\n");
    let mut bytes = std::fs::read(&exe).unwrap();
    let header = program_header(&bytes, elf::PT_INTERP, false);
    let offset: usize = le_u64(&bytes, header.start + 8).try_into().unwrap();
    bytes[offset + 1] = 0;
    std::fs::write(&exe, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    let error = ElfSnapshot::read(&file).unwrap_err();
    assert!(error.contains("embedded NUL"), "{error}");
}

#[test]
fn defined_symbol_refuses_undefined_duplicates_and_missing_names() {
    let d = tmp("elf-symbol-refusals");
    let shared = cc_so(
        &d,
        "undefined",
        "extern void never_defined(void);\n\
         void *keep_undefined = (void *)never_defined;\n\
         void defined_hook(void) {}\n",
    );
    let file = p11scope_manifest::identity::open_object(&shared).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    assert_eq!(snapshot.defined_symbol("never_defined").unwrap(), None);
    assert_eq!(snapshot.defined_symbol("missing_name").unwrap(), None);
    assert!(snapshot.defined_symbol("defined_hook").unwrap().is_some());

    let exe = cc_exe(
        &d,
        "duplicate",
        "void dupe_one(void) {}\n\
         void dupe_two(void) {}\n\
         int main(void) { dupe_one(); dupe_two(); return 0; }\n",
    );
    let mut bytes = std::fs::read(&exe).unwrap();
    let mut replacements = 0;
    for offset in 0..=bytes.len() - b"dupe_two\0".len() {
        if &bytes[offset..offset + b"dupe_two\0".len()] == b"dupe_two\0" {
            bytes[offset..offset + b"dupe_one\0".len()].copy_from_slice(b"dupe_one\0");
            replacements += 1;
        }
    }
    assert!(replacements >= 2, "both symbol tables must be patched");
    std::fs::write(&exe, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    let error = ElfSnapshot::read(&file)
        .unwrap()
        .defined_symbol("dupe_one")
        .unwrap_err();
    assert!(error.contains("duplicate"), "{error}");
}

#[test]
fn malformed_and_overflowing_program_header_ranges_are_refused() {
    let d = tmp("elf-range-refusals");
    let exe = cc_exe(&d, "malformed-range", "int main(void) { return 0; }\n");
    let mut bytes = std::fs::read(&exe).unwrap();
    let header = program_header(&bytes, elf::PT_INTERP, false);
    bytes[header.start + 8..header.start + 16].copy_from_slice(&u64::MAX.to_le_bytes());
    std::fs::write(&exe, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    assert!(ElfSnapshot::read(&file).is_err());

    let exe = cc_exe(&d, "overflow-range", "int main(void) { return 0; }\n");
    let mut bytes = std::fs::read(&exe).unwrap();
    let header = program_header(&bytes, elf::PT_LOAD, true);
    bytes[header.start + 8..header.start + 16].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
    bytes[header.start + 32..header.start + 40].copy_from_slice(&4_u64.to_le_bytes());
    std::fs::write(&exe, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    assert!(ElfSnapshot::read(&file).is_err());

    let exe = cc_exe(&d, "past-eof-range", "int main(void) { return 0; }\n");
    let mut bytes = std::fs::read(&exe).unwrap();
    let header = program_header(&bytes, elf::PT_LOAD, true);
    let past_end_size = bytes.len() as u64 + 1;
    bytes[header.start + 32..header.start + 40].copy_from_slice(&past_end_size.to_le_bytes());
    std::fs::write(&exe, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    assert!(
        ElfSnapshot::read(&file).is_err(),
        "a non-overflowing PT_LOAD range past EOF must be refused"
    );
}

#[test]
fn only_registry_exports_are_reported_with_usable_offsets() {
    let d = tmp("elf-exports");
    let so = cc_so(
        &d,
        "provider",
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n\
         unsigned long NSC_GetFunctionList(void **p){(void)p;return 0;}\n\
         unsigned long some_other_symbol(void){return 7;}\n",
    );
    let file = p11scope_manifest::identity::open_object(&so).unwrap();
    let mut found = exports_matching(&file, REGISTRY).unwrap();
    found.sort();
    let names: Vec<&str> = found.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, vec!["C_GetFunctionList", "NSC_GetFunctionList"]);

    // Every reported offset must land inside an executable segment — the same
    // property manifest offsets must satisfy.
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    for (name, offset) in &found {
        assert!(
            inspected.contains_executable_offset(*offset),
            "{name} offset {offset:#x} is outside every executable segment"
        );
    }
    assert!(
        symbol_file_offset(&file, "some_other_symbol")
            .unwrap()
            .is_some()
    );
    assert_eq!(symbol_file_offset(&file, "C_NotThere").unwrap(), None);
}

#[test]
fn entry_offset_is_the_custom_entry_symbol_in_both_linkages() {
    // The ELF entry-offset helper (formerly the doctor's static anchor
    // site; still covered for the manifest contract): the entry symbol
    // route (symtab) and the entry header route must agree.
    for (case, extra) in [("dynamic", &[] as &[&str]), ("static", &["-static"])] {
        let d = tmp(&format!("elf-entry-{case}"));
        let exe = cc_entry_exe(&d, "anchored", extra);
        let file = p11scope_manifest::identity::open_object(&exe).unwrap();
        let entry = entry_file_offset(&file)
            .unwrap_or_else(|e| panic!("{case}: entry unreadable: {e}"))
            .unwrap_or_else(|| panic!("{case}: entry outside every loaded segment"));
        let symbol = symbol_file_offset(&file, "entry_point")
            .unwrap()
            .unwrap_or_else(|| panic!("{case}: entry symbol missing"));
        assert_eq!(
            entry, symbol,
            "{case}: header route and symtab route disagree"
        );
        let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
        assert!(
            inspected.contains_executable_offset(entry),
            "{case}: entry offset {entry:#x} is outside every executable segment"
        );
    }
}

#[test]
fn a_table_less_object_reports_no_registry_exports() {
    let d = tmp("elf-empty");
    let so = cc_so(&d, "plain", "int unrelated(void){return 1;}\n");
    let file = p11scope_manifest::identity::open_object(&so).unwrap();
    assert!(exports_matching(&file, REGISTRY).unwrap().is_empty());
}

#[test]
fn conventional_lp64_and_ilp32_are_classified_and_mismatches_refused() {
    let d = tmp("elf-abi");
    let lp64 = cc_so(&d, "lp64", "int hook(void) { return 0; }\n");
    let file = p11scope_manifest::identity::open_object(&lp64).unwrap();
    assert_eq!(ElfSnapshot::read(&file).unwrap().abi(), ElfAbi::Lp64);
    assert_eq!(
        ElfSnapshot::read_with_reader(&file, |file, bytes, offset| { file.read_at(bytes, offset) })
            .unwrap()
            .abi(),
        ElfAbi::Lp64
    );

    let ilp32 = d.join("ilp32.so");
    let status = Command::new("gcc")
        .args(["-m32", "-shared", "-fPIC", "-o"])
        .arg(&ilp32)
        .arg("-x")
        .arg("c")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"int hook(void) { return 0; }\n")?;
            child.wait()
        })
        .unwrap();
    assert!(
        status.success(),
        "the W7 test environment requires gcc -m32"
    );
    let file = p11scope_manifest::identity::open_object(&ilp32).unwrap();
    assert_eq!(ElfSnapshot::read(&file).unwrap().abi(), ElfAbi::Ilp32);
    assert_eq!(
        ElfSnapshot::read_with_reader(&file, |file, bytes, offset| { file.read_at(bytes, offset) })
            .unwrap()
            .abi(),
        ElfAbi::Ilp32
    );

    for (name, class, machine) in [("x32", 1, elf::EM_X86_64), ("elf64-i386", 2, elf::EM_386)] {
        let path = d.join(name);
        let mut bytes = std::fs::read(if class == 1 { &ilp32 } else { &lp64 }).unwrap();
        bytes[4] = class;
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();
        let file = p11scope_manifest::identity::open_object(&path).unwrap();
        assert!(ElfSnapshot::read(&file).is_err(), "{name} must be refused");
    }

    let path = d.join("big-endian");
    let mut bytes = std::fs::read(&lp64).unwrap();
    bytes[5] = 2;
    std::fs::write(&path, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    assert!(ElfSnapshot::read(&file).is_err());
}

#[test]
fn virtual_symbol_accepts_bss_but_requires_complete_load_memory_span() {
    let d = tmp("elf-bss-symbol");
    for (bits, abi) in [(32, ElfAbi::Ilp32), (64, ElfAbi::Lp64)] {
        let exe = cc_exe_width(
            &d,
            &format!("bss-state-{bits}"),
            "unsigned int loader_state;\nint main(void) { return (int)loader_state; }\n",
            bits,
        );
        let file = p11scope_manifest::identity::open_object(&exe).unwrap();
        let snapshot = ElfSnapshot::read(&file).unwrap();
        assert_eq!(snapshot.abi(), abi);
        let address = snapshot
            .defined_symbol_virtual_address("loader_state", 4)
            .unwrap()
            .unwrap();
        assert_ne!(address, 0);
        assert_eq!(snapshot.defined_symbol("loader_state").unwrap(), None);
        assert!(
            snapshot
                .defined_symbol_virtual_address("loader_state", usize::MAX)
                .is_err()
        );

        // Keep the symbol and section metadata intact while shortening only
        // its PT_LOAD memory boundary to one byte short of the requested word.
        let mut bytes = std::fs::read(&exe).unwrap();
        let (phoff, phsize, phnum) = if bits == 32 {
            (
                u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize,
                le_u16(&bytes, 42) as usize,
                le_u16(&bytes, 44) as usize,
            )
        } else {
            (
                le_u64(&bytes, 32) as usize,
                le_u16(&bytes, 54) as usize,
                le_u16(&bytes, 56) as usize,
            )
        };
        let mut shortened = false;
        for header in (0..phnum).map(|index| phoff + index * phsize) {
            if u32::from_le_bytes(bytes[header..header + 4].try_into().unwrap()) != elf::PT_LOAD {
                continue;
            }
            let (vaddr, memsz) = if bits == 32 {
                (
                    u32::from_le_bytes(bytes[header + 8..header + 12].try_into().unwrap()) as u64,
                    u32::from_le_bytes(bytes[header + 20..header + 24].try_into().unwrap()) as u64,
                )
            } else {
                (le_u64(&bytes, header + 16), le_u64(&bytes, header + 40))
            };
            if vaddr <= address && address + 4 <= vaddr + memsz {
                let size = address + 3 - vaddr;
                if bits == 32 {
                    bytes[header + 20..header + 24].copy_from_slice(&(size as u32).to_le_bytes());
                } else {
                    bytes[header + 40..header + 48].copy_from_slice(&size.to_le_bytes());
                }
                shortened = true;
            }
        }
        assert!(shortened);
        std::fs::write(&exe, bytes).unwrap();
        let file = p11scope_manifest::identity::open_object(&exe).unwrap();
        assert_eq!(
            ElfSnapshot::read(&file)
                .unwrap()
                .defined_symbol_virtual_address("loader_state", 4),
            Ok(None)
        );
    }
}

#[test]
fn ilp32_interpreter_rejects_malformed_paths_and_program_headers() {
    let d = tmp("elf32-interpreter-refusals");
    let exe = cc_exe_width(&d, "interpreter", "int main(void) { return 0; }\n", 32);
    let original = std::fs::read(&exe).unwrap();
    let phoff = u32::from_le_bytes(original[28..32].try_into().unwrap()) as usize;
    let phsize = le_u16(&original, 42) as usize;
    let phnum = le_u16(&original, 44) as usize;
    let headers: Vec<_> = (0..phnum).map(|i| phoff + i * phsize).collect();
    let header = *headers
        .iter()
        .find(|&&h| u32::from_le_bytes(original[h..h + 4].try_into().unwrap()) == elf::PT_INTERP)
        .unwrap();
    let offset = u32::from_le_bytes(original[header + 4..header + 8].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(original[header + 16..header + 20].try_into().unwrap()) as usize;
    let file = p11scope_manifest::identity::open_object(&exe).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    assert_eq!(snapshot.abi(), ElfAbi::Ilp32);
    assert_eq!(
        snapshot.interpreter(),
        Some(&original[offset..offset + size - 1])
    );

    for case in [
        "missing-nul",
        "embedded-nul",
        "empty",
        "past-eof",
        "duplicate",
    ] {
        let mut bytes = original.clone();
        match case {
            "missing-nul" => bytes[offset + size - 1] = b'X',
            "embedded-nul" => bytes[offset + 1] = 0,
            "empty" => bytes[header + 16..header + 20].copy_from_slice(&0_u32.to_le_bytes()),
            "past-eof" => bytes[header + 4..header + 8].copy_from_slice(&u32::MAX.to_le_bytes()),
            "duplicate" => {
                let other = *headers.iter().find(|&&h| h != header).unwrap();
                bytes.copy_within(header..header + phsize, other);
            }
            _ => unreachable!(),
        }
        assert_ne!(bytes, original);
        let path = d.join(case);
        std::fs::write(&path, bytes).unwrap();
        let file = p11scope_manifest::identity::open_object(&path).unwrap();
        assert!(ElfSnapshot::read(&file).is_err(), "accepted {case}");
    }
}

#[test]
fn non_elf_and_foreign_class_are_refused_with_a_named_reason() {
    let d = tmp("elf-refuse");
    let text = d.join("not-an-elf.so");
    std::fs::write(&text, b"#!/bin/sh\necho hi\n").unwrap();
    let file = p11scope_manifest::identity::open_object(&text).unwrap();
    let error = exports_matching(&file, REGISTRY).unwrap_err();
    assert!(error.contains("ELF"), "{error}");

    // Conventional ia32 is an admitted W7 target and must use the same export path.
    let ok = Command::new("gcc")
        .args(["-m32", "-shared", "-fPIC", "-o"])
        .arg(d.join("m32.so"))
        .arg("-x")
        .arg("c")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write as _;
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(b"unsigned long C_GetFunctionList(void**p){(void)p;return 0;}\n")?;
            c.wait()
        })
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ok, "the W7 test environment requires gcc -m32");
    let file = p11scope_manifest::identity::open_object(&d.join("m32.so")).unwrap();
    assert_eq!(
        exports_matching(&file, REGISTRY).unwrap()[0].0,
        "C_GetFunctionList"
    );
}

// --- A5: demand-paged export facts (mmap + the existing object parser) ---

/// Whole-file oracle: `(abi, exports)` from a retained snapshot.
fn oracle_facts(path: &Path, wanted: &[&str]) -> Result<(ElfAbi, Vec<(String, u64)>), String> {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let snapshot = ElfSnapshot::read(&file)?;
    Ok((snapshot.abi(), snapshot.exports_matching(wanted)?))
}

// Mirrors the frozen `read_export_facts` return shape.
#[allow(clippy::type_complexity)]
fn sparse_result(
    path: &Path,
    wanted: &[&str],
) -> Result<(ElfAbi, Vec<(String, u64)>, u64), String> {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    read_export_facts(&file, wanted)
}

/// The sparse facts must equal the whole-file oracle exactly — same ABI, same
/// exports in the same order with the same offsets, or byte-identical errors.
/// Returns the charged bytes on success.
fn assert_sparse_matches_oracle(path: &Path, wanted: &[&str]) -> u64 {
    match (oracle_facts(path, wanted), sparse_result(path, wanted)) {
        (Ok((abi, exports)), Ok((sparse_abi, sparse_exports, charged))) => {
            assert_eq!(
                (sparse_abi, sparse_exports),
                (abi, exports),
                "facts for {}",
                path.display()
            );
            assert!(charged > 0, "charge must be nonzero for {}", path.display());
            charged
        }
        (Err(expected), Err(actual)) => {
            assert_eq!(actual, expected, "error for {}", path.display());
            0
        }
        (oracle, sparse) => panic!(
            "oracle/sparse disposition differs for {}: {oracle:?} vs {sparse:?}",
            path.display()
        ),
    }
}

fn assert_bounded_charge(path: &Path, charged: u64) {
    let file_len = std::fs::metadata(path).unwrap().len();
    assert!(
        charged < 1024 * 1024,
        "charge for {} must be tables, not the file: {charged} of {file_len}",
        path.display()
    );
    assert!(
        charged < file_len,
        "charge for {} must be below the whole file: {charged} of {file_len}",
        path.display()
    );
}

fn provider_source() -> &'static str {
    "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n\
     unsigned long NSC_GetFunctionList(void **p){(void)p;return 0;}\n"
}

#[test]
fn export_facts_match_snapshot_on_provider_and_system_objects() {
    let d = tmp("elf-export-facts-oracle");
    let provider = cc_so(&d, "provider", provider_source());
    let charged = assert_sparse_matches_oracle(&provider, REGISTRY);
    assert_bounded_charge(&provider, charged);
    let (_, exports) = oracle_facts(&provider, REGISTRY).unwrap();
    assert!(
        !exports.is_empty(),
        "the provider fixture must export hooks, or the offsets are unpinned"
    );

    // A real shell: table-less for the registry, but the ABI and the (empty)
    // export list must still agree exactly.
    let sh = Path::new("/bin/sh");
    let charged = assert_sparse_matches_oracle(sh, REGISTRY);
    assert_bounded_charge(sh, charged);

    // The system libc exports no registry hooks, so pin it with its own names.
    let mut saw_libc = false;
    for candidate in [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib/libc.so.6",
    ] {
        if !Path::new(candidate).exists() {
            continue;
        }
        saw_libc = true;
        let wanted = ["malloc", "printf", "calloc"];
        let charged = assert_sparse_matches_oracle(Path::new(candidate), &wanted);
        assert_bounded_charge(Path::new(candidate), charged);
        let (_, exports) = oracle_facts(Path::new(candidate), &wanted).unwrap();
        assert!(!exports.is_empty(), "libc must export malloc/printf");
    }
    assert!(saw_libc, "the test environment must provide a libc");

    // Installed providers exercise real-world table shapes (GNU_HASH-only
    // softhsm, p11-kit-trust); absent ones are skipped, never failed.
    for optional in [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
    ] {
        if !Path::new(optional).exists() {
            eprintln!("SKIP: {optional} not installed");
            continue;
        }
        let charged = assert_sparse_matches_oracle(Path::new(optional), REGISTRY);
        assert_bounded_charge(Path::new(optional), charged);
    }
}

#[test]
fn export_facts_match_snapshot_on_ilp32_provider() {
    let d = tmp("elf-export-facts-ilp32");
    let ilp32 = d.join("provider32.so");
    let ok = Command::new("gcc")
        .args(["-m32", "-shared", "-fPIC", "-o"])
        .arg(&ilp32)
        .arg("-x")
        .arg("c")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(provider_source().as_bytes())?;
            child.wait()
        })
        .map(|status| status.success())
        .unwrap_or(false);
    assert!(ok, "the W7 test environment requires gcc -m32");
    let charged = assert_sparse_matches_oracle(&ilp32, REGISTRY);
    assert_bounded_charge(&ilp32, charged);
    let (abi, exports) = oracle_facts(&ilp32, REGISTRY).unwrap();
    assert_eq!(abi, ElfAbi::Ilp32);
    assert!(!exports.is_empty(), "the ilp32 provider must export hooks");
}

/// `(shoff, entsize, count)` of the ELF64 section-header table.
fn section_table(bytes: &[u8]) -> (usize, usize, usize) {
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4], 2, "fixture must be ELF64");
    (
        le_u64(bytes, 0x28).try_into().unwrap(),
        usize::from(le_u16(bytes, 0x3A)),
        usize::from(le_u16(bytes, 0x3C)),
    )
}

fn section_offset_mut(bytes: &mut [u8], kind: u32) -> Option<(usize, u32)> {
    let (start, size, count) = section_table(bytes);
    (0..count)
        .map(|index| start + index * size)
        .find(|offset| {
            u32::from_le_bytes(bytes[*offset + 4..*offset + 8].try_into().unwrap()) == kind
        })
        .map(|offset| {
            let link = u32::from_le_bytes(bytes[offset + 40..offset + 44].try_into().unwrap());
            (offset, link)
        })
}

#[test]
fn export_facts_refuse_corrupt_tables_exactly_like_snapshot() {
    let d = tmp("elf-export-facts-corrupt");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();

    // Every corruption below fails inside `classified_object` (the shared
    // parse core), so the sparse error must be byte-identical to the oracle.
    let mut bad_magic = original.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    let mut big_endian = original.clone();
    big_endian[5] = 2;
    // (0xFFFF is PN_XNUM — extended numbering, not a huge count — so a
    // truncated header table is pinned via e_phoff past EOF instead.)
    let mut phoff_past_eof = original.clone();
    phoff_past_eof[0x20..0x28].copy_from_slice(&(original.len() as u64 + 0x1000).to_le_bytes());
    let mut bad_dynsym = original.clone();
    let (dynsym, _) = section_offset_mut(&mut bad_dynsym, elf::SHT_DYNSYM).unwrap();
    bad_dynsym[dynsym + 24..dynsym + 32]
        .copy_from_slice(&(original.len() as u64 + 0x1000).to_le_bytes());
    let mut dynsym_overflow = original.clone();
    let (dynsym, _) = section_offset_mut(&mut dynsym_overflow, elf::SHT_DYNSYM).unwrap();
    dynsym_overflow[dynsym + 24..dynsym + 32].copy_from_slice(&u64::MAX.to_le_bytes());

    for (case, bytes) in [
        ("bad-magic", bad_magic),
        ("short", original[..32].to_vec()),
        ("text", b"#!/bin/sh\necho hi\n".to_vec()),
        ("big-endian", big_endian),
        ("phoff-past-eof", phoff_past_eof),
        ("dynsym-past-eof", bad_dynsym),
        ("dynsym-offset-overflow", dynsym_overflow),
    ] {
        let path = d.join(case);
        std::fs::write(&path, bytes).unwrap();
        assert!(
            sparse_result(&path, REGISTRY).is_err(),
            "{case} must error, never answer or panic"
        );
        assert_sparse_matches_oracle(&path, REGISTRY);
    }
}

#[test]
fn bounded_export_facts_map_no_more_than_the_reserved_file_length() {
    use std::io::Write as _;

    let d = tmp("elf-export-facts-bounded");
    let provider = cc_so(&d, "provider", provider_source());
    let file = p11scope_manifest::identity::open_object(&provider).unwrap();
    let reserved = file.metadata().unwrap().len();
    let ordinary = read_export_facts(&file, REGISTRY).unwrap();
    assert_eq!(
        read_export_facts_bounded(&file, REGISTRY, reserved).unwrap(),
        ordinary,
        "an exact reservation preserves the existing export facts"
    );
    assert!(
        read_export_facts_bounded(&file, REGISTRY, reserved - 1)
            .unwrap_err()
            .contains("reserved"),
        "one byte over the reservation is refused before mapping"
    );

    std::fs::OpenOptions::new()
        .append(true)
        .open(&provider)
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert!(
        read_export_facts_bounded(&file, REGISTRY, reserved)
            .unwrap_err()
            .contains("reserved"),
        "growth after reservation cannot enlarge the dependency mapping"
    );
}

#[test]
fn export_facts_tolerate_an_unreadable_dynstr_exactly_like_snapshot() {
    // The dynamic-strings table is read lazily per symbol: a past-EOF offset
    // (non-overflowing, so the eager range check passes) skips names rather
    // than refusing the file — whatever the oracle does, sparse must match.
    let d = tmp("elf-export-facts-dynstr");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let mut bytes = original.clone();
    let (_, link) = section_offset_mut(&mut bytes, elf::SHT_DYNSYM).unwrap();
    let (start, size, _) = section_table(&bytes);
    let dynstr = start + link as usize * size;
    bytes[dynstr + 24..dynstr + 32]
        .copy_from_slice(&(original.len() as u64 + 0x1000).to_le_bytes());
    let path = d.join("dynstr-past-eof.so");
    std::fs::write(&path, &bytes).unwrap();
    assert_sparse_matches_oracle(&path, REGISTRY);
}

#[test]
fn export_facts_clamp_a_lying_dynstr_size_to_the_file() {
    // I-1 regression: the dynstr charge term must not trust the raw `sh_size`
    // u64. A corrupt file claiming a ~281 TB string table still parses (the
    // lazy walk skips unreadable names), so without a clamp one 15 KB file
    // would saturate the whole capture budget. Facts must stay correct —
    // success with empty exports, exactly like the snapshot oracle — while
    // the charge stays within the bytes that could physically have moved.
    let d = tmp("elf-export-facts-lying-dynstr");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let mut bytes = original.clone();
    let (_, link) = section_offset_mut(&mut bytes, elf::SHT_DYNSYM).unwrap();
    let (start, size, _) = section_table(&bytes);
    let dynstr = start + link as usize * size;
    bytes[dynstr + 32..dynstr + 40].copy_from_slice(&0xFFFF_FFFF_FFFF_u64.to_le_bytes());
    assert_ne!(bytes, original);
    let path = d.join("lying-dynstr.so");
    std::fs::write(&path, &bytes).unwrap();

    let file_len = std::fs::metadata(&path).unwrap().len();
    let (abi, exports, charged) = sparse_result(&path, REGISTRY)
        .unwrap_or_else(|error| panic!("a lying dynstr size must skip names, not refuse: {error}"));
    assert!(
        exports.is_empty(),
        "unreadable names must skip: {exports:?}"
    );
    assert!(
        charged <= file_len,
        "charge must be bounded by the file: {charged} of {file_len}"
    );
    let (oracle_abi, oracle_exports) = oracle_facts(&path, REGISTRY).unwrap();
    assert_eq!(
        (abi, exports),
        (oracle_abi, oracle_exports),
        "facts must equal the snapshot oracle"
    );
}

#[test]
fn export_facts_mmap_refuses_segment_past_eof() {
    // A LOAD segment whose file range extends past EOF must make the
    // demand-paged path refuse byte-identically to the snapshot oracle,
    // never answer with translated offsets past EOF. Minimized to one
    // patched field: the executable segment's p_offset moves its file
    // range past EOF without overflowing u64, the corrupt-header shape a
    // fuzz seed mutation produced (offset past EOF from intact tables).
    let d = tmp("elf-export-facts-segment-past-eof");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let mut bytes = original.clone();
    let header = program_header(&bytes, elf::PT_LOAD, true);
    let offset = le_u64(&bytes, header.start + 8);
    let filesz = le_u64(&bytes, header.start + 32);
    assert!(
        offset
            .checked_add(filesz)
            .is_some_and(|end| end <= original.len() as u64),
        "fixture segment must start in range (offset {offset:#x}, filesz {filesz:#x})"
    );
    let corrupted = original.len() as u64 + 0x1000;
    bytes[header.start + 8..header.start + 16].copy_from_slice(&corrupted.to_le_bytes());
    assert_ne!(bytes, original, "the patch must change the image");
    let path = d.join("segment-past-eof.so");
    std::fs::write(&path, &bytes).unwrap();

    // The oracle pins the setup: the image still classifies, and refuses
    // only on the segment range.
    let oracle_err = oracle_facts(&path, REGISTRY).unwrap_err();
    assert_eq!(oracle_err, "segment file range extends past the ELF bytes");
    // The mmap path refuses byte-identically (pre-fix: Ok with offsets past EOF).
    assert_sparse_matches_oracle(&path, REGISTRY);
    // The bounded twin shares the same refused core.
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    let reserved = file.metadata().unwrap().len();
    assert_eq!(
        read_export_facts_bounded(&file, REGISTRY, reserved).unwrap_err(),
        oracle_err
    );
}

#[test]
fn export_facts_mmap_matches_snapshot_on_valid_image() {
    // Healthy twin of the segment-past-EOF refusal: the same seed image,
    // unpatched, yields mmap facts equal to the snapshot oracle, with
    // every offset inside the file and the charge within the mapped length.
    let d = tmp("elf-export-facts-valid-twin");
    let provider = cc_so(&d, "provider", provider_source());
    let file_len = std::fs::metadata(&provider).unwrap().len();
    let (abi, exports) = oracle_facts(&provider, REGISTRY).unwrap();
    assert!(
        !exports.is_empty(),
        "the fixture must export hooks, or the offsets are unpinned"
    );
    let (sparse_abi, sparse_exports, charged) = sparse_result(&provider, REGISTRY).unwrap();
    assert_eq!((sparse_abi, sparse_exports.clone()), (abi, exports));
    for (name, offset) in &sparse_exports {
        assert!(
            *offset < file_len,
            "{name} offset {offset} outside {file_len} bytes"
        );
    }
    assert!(
        charged <= file_len,
        "charged {charged} exceeds mapped {file_len}"
    );
    let file = p11scope_manifest::identity::open_object(&provider).unwrap();
    assert_eq!(
        read_export_facts_bounded(&file, REGISTRY, file_len).unwrap(),
        (abi, sparse_exports, charged)
    );
}

#[test]
fn export_facts_refuse_an_empty_file_exactly_like_snapshot() {
    // Mapping a 0-length file derefs to an empty slice (memmap2 documents
    // this), so the shared parser refuses it with today's exact snapshot
    // string — a skip, never a panic and never facts.
    let d = tmp("elf-export-facts-empty");
    let empty = d.join("empty.so");
    std::fs::write(&empty, b"").unwrap();
    assert!(
        sparse_result(&empty, REGISTRY).is_err(),
        "an empty file must error, never answer or panic"
    );
    assert_sparse_matches_oracle(&empty, REGISTRY);
}

#[test]
fn raw_scan_metadata_clips_loaded_headers_at_the_exact_file_extent() {
    let dir = tmp("elf-raw-metadata-loaded-headers");
    let path = cc_so(
        &dir,
        "headers",
        "unsigned long C_GetFunctionList(void **out) { *out = 0; return 0; }",
    );
    let original = std::fs::read(&path).unwrap();
    let phoff = le_u64(&original, 32) as usize;
    let phsize = usize::from(le_u16(&original, 54));
    let phnum = usize::from(le_u16(&original, 56));
    let first_load = (0..phnum)
        .map(|index| phoff + index * phsize)
        .find(|at| original[*at..*at + 4] == 1u32.to_le_bytes() && le_u64(&original, *at + 8) == 0)
        .unwrap();
    assert!(le_u64(&original, first_load + 32) >= (phoff + phsize * phnum) as u64);
    let loaded = ElfSnapshot::read(&p11scope_manifest::identity::open_object(&path).unwrap())
        .unwrap()
        .raw_scan_facts(&[])
        .unwrap();
    assert!(
        loaded
            .excluded_anchor_ranges
            .iter()
            .any(|(start, end)| { *start == 0 && *end >= (phoff + phsize * phnum) as u64 })
    );

    // Below/exactly at/above the ELF-header boundary: clipping includes
    // the actual last byte, never a byte of the loader's zero-filled tail.
    for filesz in [63u64, 64, 65] {
        let mut bytes = original.clone();
        bytes[first_load + 32..first_load + 40].copy_from_slice(&filesz.to_le_bytes());
        let clipped = dir.join(format!("headers-{filesz}.so"));
        std::fs::write(&clipped, bytes).unwrap();
        let facts = ElfSnapshot::read(&p11scope_manifest::identity::open_object(&clipped).unwrap())
            .unwrap()
            .raw_scan_facts(&[])
            .unwrap();
        assert_eq!(facts.excluded_anchor_ranges[0], (0, filesz));
        assert!(
            facts
                .excluded_anchor_ranges
                .iter()
                .all(|(start, end)| filesz < *start || *end <= filesz)
        );
    }
}

#[test]
fn raw_scan_metadata_does_not_exclude_the_loader_zero_fill_tail() {
    use object::{Object as _, ObjectSection as _, ObjectSegment as _, ObjectSymbol as _};

    let dir = tmp("elf-raw-metadata-zero-fill");
    let path = dir.join("provider.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../discover/tests/fixture/version_matrix.c"
            ))
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&path).unwrap();
    let object = object::File::parse(bytes.as_slice()).unwrap();
    let table = object
        .symbols()
        .find(|symbol| symbol.name() == Ok("t240"))
        .unwrap()
        .address();
    let load = object
        .segments()
        .find(|segment| {
            let (_, filesz) = segment.file_range();
            segment.address() + filesz <= table
                && table + 69 * 8 <= segment.address() + segment.size()
                && table + 69 * 8 <= (segment.address() + filesz).next_multiple_of(4096)
        })
        .expect("actual PT_LOAD must contain this table in its last file page's zero-fill");
    let (offset, filesz) = load.file_range();
    let projection = offset + table - load.address();
    assert!(projection >= offset + filesz);
    let symtab = object.section_by_name(".symtab").unwrap();
    let (symtab_start, symtab_len) = symtab.file_range().unwrap();
    assert!(symtab_start <= projection && projection + 8 <= symtab_start + symtab_len);
    assert_eq!(
        symtab.address(),
        0,
        "symbol metadata is not runtime storage"
    );
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    let facts = ElfSnapshot::read(&file)
        .unwrap()
        .raw_scan_facts(&["C_GetFunctionList"])
        .unwrap();
    assert_eq!(
        facts.exports.len(),
        1,
        "real own-export witness remains available"
    );
    assert!(
        facts
            .excluded_anchor_ranges
            .iter()
            .all(|(start, end)| projection + 8 <= *start || *end <= projection),
        "unloaded metadata cannot suppress runtime BSS: {facts:?}"
    );

    // A second valid LOAD can really map those same file offsets as
    // metadata at another VA. Global offset exclusions still cannot prove
    // which interpretation a file-named BSS VMA's projection represents.
    let mut aliased = bytes.clone();
    let phoff = le_u64(&bytes, 32) as usize;
    let phsize = usize::from(le_u16(&bytes, 54));
    let phnum = usize::from(le_u16(&bytes, 56));
    let spare = (0..phnum)
        .map(|index| phoff + index * phsize)
        .find(|at| bytes[*at..*at + 4] == elf::PT_GNU_STACK.to_le_bytes())
        .unwrap();
    let metadata_va = 0x20_0000 + (symtab_start & 4095);
    aliased[spare..spare + 4].copy_from_slice(&elf::PT_LOAD.to_le_bytes());
    aliased[spare + 4..spare + 8].copy_from_slice(&elf::PF_R.to_le_bytes());
    for (field, value) in [
        (8, symtab_start),
        (16, metadata_va),
        (24, metadata_va),
        (32, symtab_len),
        (40, symtab_len),
        (48, 4096),
    ] {
        aliased[spare + field..spare + field + 8].copy_from_slice(&value.to_le_bytes());
    }
    let shoff = le_u64(&bytes, 40) as usize;
    let shsize = usize::from(le_u16(&bytes, 58));
    let symtab_header = shoff + symtab.index().0 * shsize;
    aliased[symtab_header + 8..symtab_header + 16]
        .copy_from_slice(&u64::from(elf::SHF_ALLOC).to_le_bytes());
    aliased[symtab_header + 16..symtab_header + 24].copy_from_slice(&metadata_va.to_le_bytes());
    let alias_object = object::File::parse(aliased.as_slice()).unwrap();
    assert!(alias_object.segments().any(|segment| {
        segment.address() == metadata_va && segment.file_range() == (symtab_start, symtab_len)
    }));
    let alias_path = dir.join("metadata-alias.so");
    std::fs::write(&alias_path, &aliased).unwrap();
    let alias = ElfSnapshot::read(&p11scope_manifest::identity::open_object(&alias_path).unwrap())
        .unwrap()
        .raw_scan_facts(&["C_GetFunctionList"])
        .unwrap();
    assert_eq!(alias.exports, facts.exports);
    assert!(
        alias
            .excluded_anchor_ranges
            .iter()
            .all(|(start, end)| projection + 8 <= *start || *end <= projection),
        "BSS/metadata alias is not suppression authority: {alias:?}"
    );
    assert!(
        alias
            .excluded_anchor_ranges
            .iter()
            .any(|(start, end)| *start == 0 && *end >= 64),
        "unambiguous loaded headers remain structural"
    );
}

#[test]
fn raw_scan_metadata_ranges_preserve_data_tables_for_both_abis() {
    use object::{Object as _, ObjectSection as _};
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;

    let dir = tmp("elf-raw-anchor-sections");
    for bits in [32u8, 64] {
        let source = dir.join(format!("raw-metadata-{bits}.c"));
        std::fs::write(
            &source,
            r#"
#include <stdio.h>
int private_callback(void) { return 0; }
int (*const ordinary_table[])(void) __attribute__((section(".data.rel.ro"))) = { private_callback };
unsigned long C_GetFunctionList(void **out) { *out = (void *)ordinary_table; return 0; }
int main(void) { return puts("metadata fixture"); }
"#,
        )
        .unwrap();
        let path = dir.join(format!("raw-metadata-{bits}"));
        // Explicit lazy binding retains a separate actual .got.plt on both
        // ABIs; this host otherwise merges it into .got under full RELRO.
        assert!(
            Command::new("gcc")
                .arg(format!("-m{bits}"))
                .args(["-rdynamic", "-Wl,-z,lazy", "-o"])
                .arg(&path)
                .arg(&source)
                .status()
                .unwrap()
                .success()
        );
        let bytes = std::fs::read(&path).unwrap();
        let object = object::File::parse(bytes.as_slice()).unwrap();
        let file = p11scope_manifest::identity::open_object(&path).unwrap();
        let snapshot = ElfSnapshot::read(&file).unwrap();
        let facts = snapshot.raw_scan_facts(&["C_GetFunctionList"]).unwrap();
        let mapped =
            read_raw_scan_facts_bounded(&file, &["C_GetFunctionList"], bytes.len() as u64).unwrap();
        assert_eq!(facts.excluded_anchor_ranges, mapped.excluded_anchor_ranges);
        assert_eq!(facts.exports, mapped.exports);
        assert!(
            facts.work_units >= (object.sections().count() + 1 + object.segments().count()) as u64,
            "section, LOAD indexing and clipping work must be charged"
        );
        assert!(facts.structural_bytes <= bytes.len() as u64);
        assert!(read_raw_scan_facts_bounded(&file, &[], bytes.len() as u64 - 1).is_err());
        let overlaps = |start: u64, len: u64| {
            facts
                .excluded_anchor_ranges
                .iter()
                .any(|(a, b)| start < *b && *a < start + len)
        };
        let mut covered = std::collections::BTreeSet::new();
        for section in object.sections() {
            let name = section.name().unwrap();
            let Some((start, len)) = section.file_range().filter(|(_, len)| *len > 0) else {
                continue;
            };
            if matches!(
                name,
                ".gnu.hash"
                    | ".dynsym"
                    | ".dynamic"
                    | ".init_array"
                    | ".fini_array"
                    | ".got"
                    | ".got.plt"
            ) {
                assert!(overlaps(start, len), "{bits}: metadata {name}");
                covered.insert(name);
            }
            if matches!(name, ".data" | ".data.rel.ro" | ".rodata") {
                assert!(!overlaps(start, len), "{bits}: ordinary {name}");
            }
        }
        for required in [
            ".gnu.hash",
            ".dynsym",
            ".dynamic",
            ".init_array",
            ".fini_array",
            ".got",
            ".got.plt",
        ] {
            assert!(
                covered.contains(required),
                "{bits}: the actual fixture must contain {required}"
            );
        }
        let table = snapshot
            .defined_symbol("ordinary_table")
            .unwrap()
            .unwrap()
            .file_offset;
        assert!(
            !overlaps(table, u64::from(bits / 8)),
            "relocated constant table stays eligible"
        );

        // No section headers is uncertainty, not a blanket raw-source ban.
        // Only the actually loaded ELF/program headers remain structural.
        let headers_end = if bits == 64 {
            le_u64(&bytes, 32) + u64::from(le_u16(&bytes, 54)) * u64::from(le_u16(&bytes, 56))
        } else {
            u64::from(u32::from_le_bytes(bytes[28..32].try_into().unwrap()))
                + u64::from(le_u16(&bytes, 42)) * u64::from(le_u16(&bytes, 44))
        };
        let mut no_sections = bytes;
        let fields = if bits == 64 {
            [(40, 8), (60, 2), (62, 2)]
        } else {
            [(32, 4), (48, 2), (50, 2)]
        };
        for (at, len) in fields {
            no_sections[at..at + len].fill(0);
        }
        let bare_path = dir.join(format!("raw-no-sections-{bits}"));
        std::fs::write(&bare_path, no_sections).unwrap();
        let bare =
            ElfSnapshot::read(&p11scope_manifest::identity::open_object(&bare_path).unwrap())
                .unwrap();
        assert_eq!(
            bare.raw_scan_facts(&[]).unwrap().excluded_anchor_ranges,
            vec![(0, headers_end)]
        );
    }
}

/// File range of section-header-table entry `index` (ELF64).
fn section_range(bytes: &[u8], index: usize) -> (usize, usize) {
    let (start, size, count) = section_table(bytes);
    assert!(index < count, "section {index} of {count}");
    let header = start + index * size;
    (
        le_u64(bytes, header + 24).try_into().unwrap(),
        le_u64(bytes, header + 32).try_into().unwrap(),
    )
}

/// Header-table index of the first section of type `kind`.
fn section_index(bytes: &[u8], kind: u32) -> Option<usize> {
    let (start, size, count) = section_table(bytes);
    (0..count).find(|index| {
        let header = start + index * size;
        u32::from_le_bytes(bytes[header + 4..header + 8].try_into().unwrap()) == kind
    })
}

/// `.dynsym` file range plus the linked string table's file range.
fn dynsym_ranges(bytes: &[u8]) -> ((usize, usize), (usize, usize)) {
    let (start, size, _) = section_table(bytes);
    let index = section_index(bytes, elf::SHT_DYNSYM).expect("fixture has .dynsym");
    let header = start + index * size;
    let link = u32::from_le_bytes(bytes[header + 40..header + 44].try_into().unwrap()) as usize;
    (section_range(bytes, index), section_range(bytes, link))
}

/// File offset of the `.dynsym` entry naming `name`.
fn dynsym_entry(bytes: &[u8], name: &str) -> Option<usize> {
    let ((sym_off, sym_len), (str_off, str_len)) = dynsym_ranges(bytes);
    assert_eq!(sym_len % 24, 0, "ELF64 symbols are 24 bytes");
    (0..sym_len / 24).map(|i| sym_off + i * 24).find(|at| {
        let name_off = u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap()) as usize;
        if name_off >= str_len {
            return false;
        }
        let end = str_off + name_off;
        let rest = &bytes[end..str_off + str_len];
        let nul = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        &rest[..nul] == name.as_bytes()
    })
}

#[test]
fn ifunc_getter_sets_presence_bit_but_stays_out_of_definitions() {
    use object::{Object as _, ObjectSymbol as _};

    let d = tmp("elf-ifunc-getter");
    let so = cc_so(
        &d,
        "ifunc-provider",
        "unsigned long C_Initialize(void) { return 0; }\n\
         static unsigned long get_interface_impl(void) { return 0; }\n\
         static void *get_interface_resolver(void) { return (void *)get_interface_impl; }\n\
         unsigned long C_GetInterface(void) __attribute__((ifunc(\"get_interface_resolver\")));\n",
    );
    let bytes = std::fs::read(&so).unwrap();
    // The fixture really exports `C_GetInterface` as an indirect function:
    // raw type STT_GNU_IFUNC (10), which `is_definition` excludes.
    let entry = dynsym_entry(&bytes, "C_GetInterface").expect("dynsym names the getter");
    assert_eq!(
        bytes[entry + 4] & 0xf,
        10,
        "C_GetInterface must be STT_GNU_IFUNC"
    );
    let object = object::File::parse(bytes.as_slice()).unwrap();
    let getter = object
        .dynamic_symbols()
        .find(|symbol| symbol.name() == Ok("C_GetInterface"))
        .expect("dynamic symbols name the getter");
    assert!(
        !getter.is_definition(),
        "IFUNC is not a definition: the witness filter hides it"
    );

    let wanted = [
        "C_GetInterface",
        "C_GetInterfaceList",
        "C_Initialize",
        "C_GetFunctionList",
    ];
    let file = p11scope_manifest::identity::open_object(&so).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let facts = snapshot.raw_scan_facts(&wanted).unwrap();
    let names: Vec<&str> = facts
        .exports
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        names,
        ["C_Initialize"],
        "definitions only: the IFUNC getter stays out of exports"
    );
    assert!(
        facts.getter_present,
        "the presence bit sees the getter whatever its symbol type"
    );
    assert!(!facts.witness_fault, "a healthy image walks without faults");

    let inspected = p11scope_manifest::identity::inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &wanted,
    )
    .unwrap();
    assert!(
        !inspected
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetInterface"),
        "the pinned inspection lists definitions only"
    );
    assert!(
        inspected.getter_present,
        "the pinned inspection records the presence bit"
    );
    assert!(!inspected.witness_fault);

    assert!(
        !exports_matching(&file, &wanted)
            .unwrap()
            .iter()
            .any(|(name, _)| name == "C_GetInterface"),
        "the frozen export API keeps listing definitions only"
    );
}

#[test]
fn per_symbol_faults_set_the_sticky_witness_flag() {
    let d = tmp("elf-witness-fault");
    let source = "unsigned long C_Initialize(void) { return 0; }\n\
         unsigned long C_GetFunctionList(void **p) { (void)p; return 0; }\n";
    let wanted = ["C_Initialize", "C_GetFunctionList"];
    let corrupt = |name: &str, patch: &dyn Fn(&mut Vec<u8>)| {
        let path = cc_so(&d, name, source);
        let mut bytes = std::fs::read(&path).unwrap();
        patch(&mut bytes);
        std::fs::write(&path, bytes).unwrap();
        path
    };

    let healthy = cc_so(&d, "healthy", source);
    let file = p11scope_manifest::identity::open_object(&healthy).unwrap();
    let facts = ElfSnapshot::read(&file)
        .unwrap()
        .raw_scan_facts(&wanted)
        .unwrap();
    assert_eq!(facts.exports.len(), 2, "healthy control exports both");
    assert!(!facts.getter_present);
    assert!(!facts.witness_fault, "healthy control walks without faults");

    // A name offset past the string table: the walk cannot read the name.
    let bad_name = corrupt("bad-name", &|bytes| {
        let entry = dynsym_entry(bytes, "C_Initialize").expect("dynsym names it");
        bytes[entry..entry + 4].copy_from_slice(&0x00ff_ffff_u32.to_le_bytes());
    });
    let file = p11scope_manifest::identity::open_object(&bad_name).unwrap();
    let facts = ElfSnapshot::read(&file)
        .unwrap()
        .raw_scan_facts(&wanted)
        .unwrap();
    assert!(
        !facts.exports.iter().any(|(name, _)| name == "C_Initialize"),
        "the unreadable name drops out of exports"
    );
    assert!(
        facts.witness_fault,
        "an unreadable name sets the sticky fault"
    );
    let inspected = p11scope_manifest::identity::inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &wanted,
    )
    .unwrap();
    assert!(
        inspected.witness_fault,
        "the pinned inspection records the fault"
    );

    // A wanted definition outside every segment: untranslatable address.
    let bad_address = corrupt("bad-address", &|bytes| {
        let entry = dynsym_entry(bytes, "C_GetFunctionList").expect("dynsym names it");
        bytes[entry + 8..entry + 16].copy_from_slice(&(u64::MAX - 4096).to_le_bytes());
    });
    let file = p11scope_manifest::identity::open_object(&bad_address).unwrap();
    let facts = ElfSnapshot::read(&file)
        .unwrap()
        .raw_scan_facts(&wanted)
        .unwrap();
    assert!(
        !facts
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetFunctionList"),
        "the untranslatable definition drops out of exports"
    );
    assert!(
        facts.witness_fault,
        "an untranslatable address sets the sticky fault"
    );
}

#[test]
fn needed_libraries_lists_direct_dependencies_in_dynamic_order() {
    let d = tmp("elf-needed");
    let dep_c = d.join("needed_dep.c");
    std::fs::write(&dep_c, "int needed_helper(void){return 1;}\n").unwrap();
    let dep = d.join("needed-dep.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-Wl,-soname,needed-dep.so", "-o"])
            .arg(&dep)
            .arg(&dep_c)
            .status()
            .unwrap()
            .success()
    );
    let user_c = d.join("needed_user.c");
    std::fs::write(&user_c, "int use_it(void){return 0;}\n").unwrap();
    let user = d.join("needed-user.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&user)
            .arg(&user_c)
            .arg(format!("-L{}", d.display()))
            .arg("-Wl,--no-as-needed")
            .arg("-l:needed-dep.so")
            .arg("-Wl,--as-needed")
            .status()
            .unwrap()
            .success()
    );
    let file = p11scope_manifest::identity::open_object(&user).unwrap();
    let needed = needed_libraries(&file).unwrap();
    assert!(
        needed.contains(&"needed-dep.so".to_string()),
        "DT_NEEDED must name the linked sibling: {needed:?}"
    );
    let dep_file = p11scope_manifest::identity::open_object(&dep).unwrap();
    let dep_needed = needed_libraries(&dep_file).unwrap();
    assert!(
        !dep_needed.iter().any(|name| name == "needed-dep.so"),
        "the dependency itself must not need itself: {dep_needed:?}"
    );
}

#[test]
fn needed_libraries_refuses_a_non_elf_file() {
    let d = tmp("elf-needed-garbage");
    let bad = d.join("bad.so");
    std::fs::write(&bad, b"not an ELF object").unwrap();
    let file = std::fs::File::open(&bad).unwrap();
    needed_libraries(&file).unwrap_err();
}

// ---- ELF table caps (B1): bound the tables, never the file ----------

/// The gate's named reasons, byte-exact: every entry point refuses an
/// over-cap table with the same string, so identical files fold.
fn program_table_reason(table_bytes: u64) -> String {
    format!("ELF program-header table is {table_bytes} bytes; limit is 65536")
}

fn section_table_reason(table_bytes: u64) -> String {
    format!("ELF section-header table is {table_bytes} bytes; limit is 1048576")
}

/// Minimal synthetic ELF64: `phnum` zero program headers at offset 64,
/// no section table. Zero headers are PT_NULL, so the legacy parser
/// accepts any count — only the table gate refuses the over-cap file.
fn write_many_phdr_elf(path: &Path, phnum: u16) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&phnum.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(64 + phnum as usize * 56, 0);
    std::fs::write(path, bytes).unwrap();
}

/// Minimal synthetic ELF64: `shnum` section headers at offset 64
/// (section 0 null, section 1 a string table, the rest SHT_NULL), no
/// program headers. Any section table needs its string table: the
/// parser refuses a zero `e_shstrndx` with sections present.
fn write_many_shdr_elf(path: &Path, shnum: u16) {
    assert!(shnum >= 2, "the table needs section 0 and a string table");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&shnum.to_le_bytes());
    header[62..64].copy_from_slice(&1u16.to_le_bytes());
    let table_end = 64 + shnum as usize * 64;
    let mut bytes = header.to_vec();
    bytes.resize(table_end, 0);
    // Section 1: SHT_STRTAB over the 11 string bytes past the table.
    bytes[64 + 64 + 4..64 + 64 + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[64 + 64 + 24..64 + 64 + 32].copy_from_slice(&(table_end as u64).to_le_bytes());
    bytes[64 + 64 + 32..64 + 64 + 40].copy_from_slice(&11u64.to_le_bytes());
    bytes.extend_from_slice(b"\0.shstrtab\0");
    std::fs::write(path, bytes).unwrap();
}

/// Synthetic ELF64 with `e_phnum == PN_XNUM`: the real program count
/// rides section 0's `sh_info`. The file holds only the header and
/// section 0: an over-cap count refuses on the counts alone.
fn write_extended_phnum_elf(path: &Path, real_phnum: u32) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&128u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[44..48].copy_from_slice(&real_phnum.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

/// Synthetic ELF64 with `e_shnum == 0` and a section table present:
/// the real section count rides section 0's `sh_size`.
fn write_extended_shnum_elf(path: &Path, real_shnum: u64) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[32..40].copy_from_slice(&real_shnum.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

/// Minimal synthetic ELF32 (i386): `phnum` zero program headers at
/// offset 52, no section table.
fn write_many_phdr_elf32(path: &Path, phnum: u16) {
    let mut header = [0u8; 52];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 1;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&3u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[28..32].copy_from_slice(&52u32.to_le_bytes());
    header[40..42].copy_from_slice(&52u16.to_le_bytes());
    header[42..44].copy_from_slice(&32u16.to_le_bytes());
    header[44..46].copy_from_slice(&phnum.to_le_bytes());
    header[46..48].copy_from_slice(&40u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(52 + phnum as usize * 32, 0);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn program_table_over_64kib_refuses_on_every_entry_point() {
    use p11scope_manifest::elf::{needed_libraries, read_raw_scan_facts_bounded};
    let d = tmp("elf-table-cap-phdr");
    let path = d.join("many-phdr.so");
    write_many_phdr_elf(&path, 2048);
    let expected = program_table_reason(2048 * 56);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err(),
        expected
    );
    assert_eq!(read_export_facts(&file, &[]).unwrap_err(), expected);
    assert_eq!(ElfSnapshot::read(&file).unwrap_err(), expected);
    assert_eq!(needed_libraries(&file).unwrap_err(), expected);
}

#[test]
fn program_table_at_64kib_parses_and_one_entry_over_refuses() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-phdr-edge");
    // 1170 * 56 = 65520: the largest table at or under the cap.
    let admitted = d.join("phdr-edge-ok.so");
    write_many_phdr_elf(&admitted, 1170);
    let file = std::fs::File::open(&admitted).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap();
    assert!(facts.exports.is_empty());
    // 1171 * 56 = 65576: one entry over the cap refuses.
    let refused = d.join("phdr-edge-no.so");
    write_many_phdr_elf(&refused, 1171);
    let file = std::fs::File::open(&refused).unwrap();
    assert_eq!(
        read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err(),
        program_table_reason(1171 * 56)
    );
}

#[test]
fn section_table_over_1mib_refuses_on_every_entry_point() {
    use p11scope_manifest::elf::{needed_libraries, read_raw_scan_facts_bounded};
    let d = tmp("elf-table-cap-shdr");
    let path = d.join("many-shdr.so");
    write_many_shdr_elf(&path, 16385);
    let expected = section_table_reason(16385 * 64);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err(),
        expected
    );
    assert_eq!(read_export_facts(&file, &[]).unwrap_err(), expected);
    assert_eq!(ElfSnapshot::read(&file).unwrap_err(), expected);
    assert_eq!(needed_libraries(&file).unwrap_err(), expected);
}

#[test]
fn section_table_at_1mib_parses_and_one_entry_over_refuses() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-shdr-edge");
    // 16384 * 64 = 1048576: exactly the cap, admitted.
    let admitted = d.join("shdr-edge-ok.so");
    write_many_shdr_elf(&admitted, 16384);
    let file = std::fs::File::open(&admitted).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap();
    assert!(facts.exports.is_empty());
    let refused = d.join("shdr-edge-no.so");
    write_many_shdr_elf(&refused, 16385);
    let file = std::fs::File::open(&refused).unwrap();
    assert_eq!(
        read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err(),
        section_table_reason(16385 * 64)
    );
}

#[test]
fn extended_program_count_in_section0_is_gated() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-pnxum");
    let path = d.join("pnxnum.so");
    write_extended_phnum_elf(&path, 100_000);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err(),
        program_table_reason(100_000 * 56)
    );
}

#[test]
fn extended_section_count_in_section0_is_gated() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-shnum0");
    let path = d.join("shnum0.so");
    write_extended_shnum_elf(&path, 100_000);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err(),
        section_table_reason(100_000 * 64)
    );
}

/// Small extended counts parse: the gate refuses over-cap tables,
/// never the extended encoding itself. `e_shnum == 0` with three
/// real sections (null, string table, null).
#[test]
fn extended_section_count_small_parses() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-shnum0-ok");
    let path = d.join("shnum0-ok.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[62..64].copy_from_slice(&1u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(64 + 3 * 64, 0);
    bytes[64 + 32..64 + 40].copy_from_slice(&3u64.to_le_bytes());
    bytes[128 + 4..128 + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[128 + 24..128 + 32].copy_from_slice(&256u64.to_le_bytes());
    bytes[128 + 32..128 + 40].copy_from_slice(&11u64.to_le_bytes());
    bytes.extend_from_slice(b"\0.shstrtab\0");
    std::fs::write(&path, bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap();
    assert!(facts.exports.is_empty());
}

/// Small extended program count parses: `e_phnum == PN_XNUM` with
/// two real program headers plus the section-0 count carrier.
#[test]
fn extended_program_count_small_parses() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-pnxnum-ok");
    let path = d.join("pnxnum-ok.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&192u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[62..64].copy_from_slice(&1u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(192 + 2 * 56, 0);
    bytes[64 + 32..64 + 40].copy_from_slice(&2u64.to_le_bytes());
    bytes[64 + 44..64 + 48].copy_from_slice(&2u32.to_le_bytes());
    bytes[128 + 4..128 + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[128 + 24..128 + 32].copy_from_slice(&304u64.to_le_bytes());
    bytes[128 + 32..128 + 40].copy_from_slice(&11u64.to_le_bytes());
    bytes.extend_from_slice(b"\0.shstrtab\0");
    std::fs::write(&path, bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap();
    assert!(facts.exports.is_empty());
}

#[test]
fn elf32_program_table_is_gated() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-32");
    let path = d.join("many-phdr32.so");
    write_many_phdr_elf32(&path, 3000);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err(),
        program_table_reason(3000 * 32)
    );
}

/// Synthetic ELF64 with `e_phnum == PN_XNUM` (the real count rides
/// section 0's `sh_info`) but a zero `e_phentsize`: the byte cap
/// computes 0 while the count stays billion-scale. The parser
/// refuses the entry size, so the gate must admit with zero program
/// entries instead of charging a walk that never happens.
fn write_zero_phentsize_xnum_elf(path: &Path, real_phnum: u32) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[32..40].copy_from_slice(&128u64.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&0u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[44..48].copy_from_slice(&real_phnum.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn zero_phentsize_with_pn_xnum_charges_no_program_entries() {
    use p11scope_manifest::elf::{read_raw_scan_facts_bounded, read_table_bounds};
    let d = tmp("elf-table-cap-zero-phentsize");
    let path = d.join("zero-phentsize.so");
    write_zero_phentsize_xnum_elf(&path, u32::MAX);
    let file = std::fs::File::open(&path).unwrap();
    let bounds = read_table_bounds(&file).0.unwrap();
    assert_eq!(bounds.program_entries, 0);
    assert_eq!(bounds.program_table_bytes, 0);
    assert_eq!(bounds.table_entries(), bounds.section_entries);
    // The file itself is still refused (the legacy parser fails
    // fast on the entry size) — as its own file, never as an
    // over-cap table and never with a pass-stopping charge.
    let refused = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err();
    assert!(
        !p11scope_manifest::elf::is_table_cap_reason(&refused),
        "zero-size tables are a corrupt file, not an over-cap table: {refused}"
    );
}

#[test]
fn zero_shentsize_charges_no_section_entries() {
    use p11scope_manifest::elf::read_table_bounds;
    let d = tmp("elf-table-cap-zero-shentsize");
    let path = d.join("zero-shentsize.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&0u16.to_le_bytes());
    header[60..62].copy_from_slice(&1000u16.to_le_bytes());
    std::fs::write(&path, header).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let bounds = read_table_bounds(&file).0.unwrap();
    assert_eq!(bounds.section_entries, 0);
    assert_eq!(bounds.section_table_bytes, 0);
    assert_eq!(bounds.table_entries(), bounds.program_entries);
}

/// The header probe moves at most 128 bytes however large the file:
/// the 64-byte header, plus section 0 only when the extended counts
/// are used. Both the actual reads and the reported charge basis.
#[test]
fn table_probe_reads_only_the_header_and_section0() {
    use p11scope_manifest::elf::read_table_bounds_with;
    use std::os::unix::fs::FileExt as _;
    let d = tmp("elf-table-cap-probe");
    let direct = d.join("direct.so");
    write_many_phdr_elf(&direct, 2048);
    let file = std::fs::File::open(&direct).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    assert!(outcome.is_err());
    assert_eq!(moved, 64);
    assert_eq!(reported, 64);
    assert_eq!(calls, 1);
    let extended = d.join("extended.so");
    write_extended_phnum_elf(&extended, 100_000);
    let file = std::fs::File::open(&extended).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    assert!(outcome.is_err());
    assert_eq!(moved, 128);
    assert_eq!(reported, 128);
    assert_eq!(calls, 2);
}

#[test]
fn corrupt_headers_keep_their_legacy_refusals() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-table-cap-legacy");
    // Zeroes: not parseable, never a table refusal.
    let zeros = d.join("zeros.so");
    std::fs::write(&zeros, vec![0u8; 4096]).unwrap();
    let file = std::fs::File::open(&zeros).unwrap();
    let error = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err();
    assert!(
        error.contains("not parseable") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
    // Big-endian: the gate must not misread the counts.
    let big = d.join("bigendian.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 2;
    header[6] = 1;
    std::fs::write(&big, header).unwrap();
    let file = std::fs::File::open(&big).unwrap();
    let error = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err();
    assert!(
        error.contains("little-endian") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
    // Foreign machine with small tables: the ABI refusal stands.
    let arm = d.join("arm.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&183u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    std::fs::write(&arm, header).unwrap();
    let file = std::fs::File::open(&arm).unwrap();
    let error = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err();
    assert!(
        error.contains("conventional x86") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
}

// ---- C1: non-ELF and big-endian refuse before any parse --------------------

/// Sparse Mach-O 64 with `nsects` section headers: the header and one
/// LC_SEGMENT_64 command are written (104 bytes, one block on disk),
/// the section headers are a sparse hole of zeros. Without the gate
/// the Mach-O parse builds one entry per section (16M sections is
/// 1.34 GB logical, 653 MB anonymous in the reviewer's probe).
fn write_sparse_macho(path: &Path, nsects: u32) {
    let mut header = [0u8; 32];
    header[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
    header[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
    header[8..12].copy_from_slice(&3u32.to_le_bytes());
    header[12..16].copy_from_slice(&2u32.to_le_bytes());
    header[16..20].copy_from_slice(&1u32.to_le_bytes());
    let sizeofcmds = 72u32.saturating_add(nsects.saturating_mul(80));
    header[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    let mut segment = [0u8; 72];
    segment[0..4].copy_from_slice(&0x19u32.to_le_bytes());
    segment[4..8].copy_from_slice(&sizeofcmds.to_le_bytes());
    segment[56..60].copy_from_slice(&5u32.to_le_bytes());
    segment[60..64].copy_from_slice(&5u32.to_le_bytes());
    segment[64..68].copy_from_slice(&nsects.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&segment).unwrap();
    out.flush().unwrap();
    drop(out);
    let logical = 32u64
        .saturating_add(72)
        .saturating_add(u64::from(nsects).saturating_mul(80));
    file.set_len(logical).unwrap();
}

/// Sparse big-endian ELF64 with `real_shnum` sections via the extended
/// encoding (`e_shnum == 0`, count in section 0's BE `sh_size`): the
/// header and section 0 are written (128 bytes), the section table is
/// a sparse hole. Without the gate the ELF parse walks the table
/// three times (67M sections is 4 GiB logical, 2.9 s in the probe).
fn write_sparse_bigendian_elf(path: &Path, real_shnum: u64) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 2;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_be_bytes());
    header[18..20].copy_from_slice(&62u16.to_be_bytes());
    header[20..24].copy_from_slice(&1u32.to_be_bytes());
    header[40..48].copy_from_slice(&64u64.to_be_bytes());
    header[52..54].copy_from_slice(&64u16.to_be_bytes());
    header[54..56].copy_from_slice(&56u16.to_be_bytes());
    header[58..60].copy_from_slice(&64u16.to_be_bytes());
    let mut section0 = [0u8; 64];
    section0[32..40].copy_from_slice(&real_shnum.to_be_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&section0).unwrap();
    out.flush().unwrap();
    drop(out);
    let logical = 64u64.saturating_add(real_shnum.saturating_mul(64));
    file.set_len(logical).unwrap();
}

/// C1: a sparse Mach-O refuses in the gate with header-only reads,
/// never reaching the section-list parse. Keeps the legacy text.
#[test]
fn sparse_macho_refuses_before_parse_with_header_only_reads() {
    use p11scope_manifest::elf::read_table_bounds_with;
    let d = tmp("elf-c1-macho");
    let path = d.join("sparse-macho");
    write_sparse_macho(&path, 2_000_000);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    let error = outcome.unwrap_err();
    assert!(
        error.contains("not an ELF object") && error.contains("MachO"),
        "legacy text stands: {error}"
    );
    assert_eq!(moved, 64);
    assert_eq!(reported, 64);
    assert_eq!(calls, 1);
}

/// C1: a sparse big-endian ELF refuses in the gate with header-only
/// reads, never walking the section table. The extended count rides
/// section 0, but the big-endian entry sizes misread as little-endian
/// never match, so only the header moves. Keeps the legacy text.
#[test]
fn sparse_bigendian_elf_refuses_before_parse_with_header_only_reads() {
    use p11scope_manifest::elf::read_table_bounds_with;
    let d = tmp("elf-c1-bigendian");
    let path = d.join("sparse-bigendian.so");
    write_sparse_bigendian_elf(&path, 10_000_000);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let mut moved = 0usize;
    let mut calls = 0u32;
    let (outcome, reported) = read_table_bounds_with(
        |buf, offset| {
            calls += 1;
            let read = file.read_at(buf, offset).unwrap();
            moved += read;
            Ok(read)
        },
        file_len,
    );
    let error = outcome.unwrap_err();
    assert!(
        error.contains("little-endian") && !error.contains("table is"),
        "legacy refusal stands: {error}"
    );
    assert_eq!(moved, 64);
    assert_eq!(reported, 64);
    assert_eq!(calls, 1);
}

// ---- fix3: pandoc-sized spans admit (no fixed 8 MiB cap) --------------------

/// Sparse ELF64 with pandoc-sized dynamic spans: `.dynsym` 11,497,776 B
/// at offset 4096 linked to `.dynstr` 43,660,724 B, plus a tiny
/// `.shstrtab`. Total spans 55,158,500 B fit a 64 MiB window. Sparse
/// hole, so 4 KiB on disk for a 55 MB file.
fn write_pandoc_sized_dynsym_elf(path: &Path) {
    const DYNSYM_BYTES: u64 = 11_497_776;
    const DYNSTR_BYTES: u64 = 43_660_724;
    const DYNSYM_OFF: u64 = 4096;
    const DYNSTR_OFF: u64 = DYNSYM_OFF + DYNSYM_BYTES;
    const SHSTRTAB_OFF: u64 = 320;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&4u16.to_le_bytes());
    header[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[4..8].copy_from_slice(&11u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&DYNSYM_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&DYNSYM_BYTES.to_le_bytes());
    shdr1[40..44].copy_from_slice(&2u32.to_le_bytes());
    shdr1[48..56].copy_from_slice(&8u64.to_le_bytes());
    shdr1[56..64].copy_from_slice(&24u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr2[24..32].copy_from_slice(&DYNSTR_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&DYNSTR_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr3 = [0u8; 64];
    shdr3[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr3[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr3[32..40].copy_from_slice(&11u64.to_le_bytes());
    shdr3[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&shdr3).unwrap();
    out.write_all(b"\0.shstrtab\0").unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(DYNSTR_OFF + DYNSTR_BYTES).unwrap();
}

/// Sparse ELF64 with a 2 GiB `.shstrtab` hole (tiny tables, 4 KiB on
/// disk): section 1 is a 16-byte ALLOC PROGBITS, section 2 is the
/// 2 GiB STRTAB the header names as the section-name table.
fn write_sparse_huge_shstrtab_elf(path: &Path) {
    const SHSTRTAB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const SHSTRTAB_OFF: u64 = 4096;
    const PROGBITS_OFF: u64 = 256;
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&3u16.to_le_bytes());
    header[62..64].copy_from_slice(&2u16.to_le_bytes());
    let mut shdr1 = [0u8; 64];
    shdr1[0..4].copy_from_slice(&1u32.to_le_bytes());
    shdr1[4..8].copy_from_slice(&1u32.to_le_bytes());
    shdr1[8..16].copy_from_slice(&2u64.to_le_bytes());
    shdr1[24..32].copy_from_slice(&PROGBITS_OFF.to_le_bytes());
    shdr1[32..40].copy_from_slice(&16u64.to_le_bytes());
    shdr1[48..56].copy_from_slice(&1u64.to_le_bytes());
    let mut shdr2 = [0u8; 64];
    shdr2[4..8].copy_from_slice(&3u32.to_le_bytes());
    shdr2[24..32].copy_from_slice(&SHSTRTAB_OFF.to_le_bytes());
    shdr2[32..40].copy_from_slice(&SHSTRTAB_BYTES.to_le_bytes());
    shdr2[48..56].copy_from_slice(&1u64.to_le_bytes());
    let file = std::fs::File::create(path).unwrap();
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(&file);
    out.write_all(&header).unwrap();
    out.write_all(&[0u8; 64]).unwrap();
    out.write_all(&shdr1).unwrap();
    out.write_all(&shdr2).unwrap();
    out.write_all(&[0u8; 16]).unwrap();
    out.flush().unwrap();
    drop(out);
    file.set_len(SHSTRTAB_OFF + SHSTRTAB_BYTES).unwrap();
}

/// fix3: pandoc-sized spans admit on every already-read path: the
/// snapshot, the pin, and the demand-paged facts all parse the
/// 11.5 MB / 43.7 MB spans instead of refusing them for size.
#[test]
fn pandoc_sized_spans_admit_on_snapshot_pin_and_mmap() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-pandoc-spans");
    let path = d.join("pandoc-sized.so");
    write_pandoc_sized_dynsym_elf(&path);
    let file = std::fs::File::open(&path).unwrap();
    ElfSnapshot::read(&file).expect("the snapshot must admit pandoc-sized spans");
    p11scope_manifest::identity::inspect_file(&file)
        .expect("the pin must admit pandoc-sized spans");
    read_raw_scan_facts_bounded(&file, &[], u64::MAX)
        .expect("the mmap facts must admit pandoc-sized spans");
}

/// fix3: a 2 GiB sparse `.shstrtab` charges only the examined name
/// bytes, never the whole table: the structural charge stays under
/// 1 MiB for a 2 GiB file.
#[test]
fn huge_shstrtab_charges_only_examined_name_bytes() {
    use p11scope_manifest::elf::read_raw_scan_facts_bounded;
    let d = tmp("elf-huge-shstrtab-charge");
    let path = d.join("huge-shstrtab.so");
    write_sparse_huge_shstrtab_elf(&path);
    let file = std::fs::File::open(&path).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, &[], u64::MAX)
        .expect("a huge shstrtab must not refuse the parse");
    assert!(
        facts.structural_bytes < 1 << 20,
        "structural {} must be examined bytes, not the 2 GiB table",
        facts.structural_bytes
    );
}

/// fix3 nit: a PE file keeps the legacy refusal text through the
/// 64-byte gate, byte-exact with the full parser.
#[test]
fn pe_file_keeps_the_legacy_not_an_elf_refusal() {
    use p11scope_manifest::elf::table_bounds_from_header;
    let mut header = [0u8; 64];
    header[0..2].copy_from_slice(b"MZ");
    header[60..64].copy_from_slice(&128u32.to_le_bytes());
    let error = table_bounds_from_header(&header, None).unwrap_err();
    assert_eq!(error, "not an ELF object (Pe)");
}

/// Target safety: `function_starts` proves exported and internal
/// functions (via `.dynsym`/`.symtab` and `.eh_frame_hdr`) and never a
/// mid-function offset. The stripped twin keeps the internal function
/// through unwind tables alone.
#[test]
fn function_starts_prove_exported_and_internal_functions() {
    use p11scope_manifest::identity::inspect_file;
    let dir = tmp("function-starts");
    let so = cc_so(
        &dir,
        "funcstarts",
        "int exported_fn(void) { return 1; }\n\
         static int internal_fn(void) { return 2; }\n\
         int call_internal(void) { return internal_fn(); }\n",
    );
    let file = std::fs::File::open(&so).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let exported = snapshot
        .defined_symbol("exported_fn")
        .unwrap()
        .expect("exported_fn is defined")
        .file_offset;
    let internal = snapshot
        .defined_symbol("internal_fn")
        .unwrap()
        .expect("internal_fn is in symtab")
        .file_offset;
    let inspected = inspect_file(&file).unwrap();
    assert!(
        inspected.function_starts.contains(&exported),
        "an exported function start is proven: {exported:#x} in {:?}",
        inspected.function_starts
    );
    assert!(
        inspected.function_starts.contains(&internal),
        "an internal function start is proven: {internal:#x} in {:?}",
        inspected.function_starts
    );
    // A mid-function offset is never a start (both test functions are
    // longer than one byte; +1 lands inside, not on a neighbor).
    for proven in [exported, internal] {
        assert!(
            !inspected.function_starts.contains(&(proven + 1)),
            "a mid-function offset is never proven: {:#x}",
            proven + 1
        );
    }
    // Sorted and deduplicated.
    let mut sorted = inspected.function_starts.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        inspected.function_starts, sorted,
        "starts are sorted deduped"
    );

    // Stripped twin: symtab gone, unwind proof remains.
    let stripped = dir.join("funcstarts-stripped.so");
    std::fs::copy(&so, &stripped).unwrap();
    assert!(
        Command::new("strip")
            .arg("--strip-all")
            .arg(&stripped)
            .status()
            .unwrap()
            .success(),
        "strip must succeed"
    );
    let stripped_file = std::fs::File::open(&stripped).unwrap();
    let stripped_inspected = inspect_file(&stripped_file).unwrap();
    // Stripping keeps file layout for code (only sections change), so
    // resolve the exported offset fresh and require the internal one by
    // its unwind entry: at minimum the exported start survives, and the
    // set is non-empty (unwind tables are not stripped).
    let stripped_snapshot = ElfSnapshot::read(&stripped_file).unwrap();
    let stripped_exported = stripped_snapshot
        .defined_symbol("exported_fn")
        .unwrap()
        .expect("exported_fn survives stripping")
        .file_offset;
    assert!(
        stripped_inspected
            .function_starts
            .contains(&stripped_exported),
        "an exported start survives stripping: {stripped_exported:#x}"
    );
    assert!(
        !stripped_inspected.function_starts.is_empty(),
        "stripped objects keep unwind function starts"
    );
}

/// Target safety: a function-entry proof must resolve through an
/// EXECUTABLE (`PF_X`) load segment. An `STT_FUNC` symbol (and its
/// `.eh_frame_hdr` FDE) whose address maps through a data segment
/// contributes no function start — a uprobe must never be proven at
/// a data offset. The fixture links a function into the data
/// segment, then clears `PF_X` on that segment (the linker marks it
/// `RWE` for the `AX` section it carries): the symbol stays
/// `STT_FUNC`, only the segment stops being executable.
#[test]
fn function_starts_exclude_data_segment_function_symbols() {
    use object::{Object as _, ObjectSymbol as _, SymbolKind};
    use p11scope_manifest::identity::inspect_file;
    let dir = tmp("function-starts-data-segment");
    let c_path = dir.join("datastart.c");
    let so = dir.join("datastart.so");
    let ld = dir.join("place.ld");
    std::fs::write(
        &c_path,
        "int exported_fn(void) { return 1; }\n\
         __attribute__((section(\".mydata\"))) int data_fn(void) { return 3; }\n",
    )
    .unwrap();
    std::fs::write(
        &ld,
        "SECTIONS {\n  .mydata : { *(.mydata) }\n}\nINSERT AFTER .data;\n",
    )
    .unwrap();
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c_path)
            .arg(format!("-Wl,-T,{}", ld.display()))
            .status()
            .unwrap()
            .success(),
        "gcc failed for datastart"
    );
    let bytes = std::fs::read(&so).unwrap();
    let object = object::File::parse(&*bytes).unwrap();
    let data_symbol = object
        .symbols()
        .find(|symbol| symbol.name() == Ok("data_fn"))
        .expect("data_fn is in symtab");
    assert_eq!(
        data_symbol.kind(),
        SymbolKind::Text,
        "the fixture symbol really is STT_FUNC"
    );
    let file = std::fs::File::open(&so).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let data_off = snapshot
        .defined_symbol("data_fn")
        .unwrap()
        .expect("data_fn is defined")
        .file_offset;
    let exported_off = snapshot
        .defined_symbol("exported_fn")
        .unwrap()
        .expect("exported_fn is defined")
        .file_offset;
    // Clear PF_X on the data_fn LOAD only: parse the 64-bit LE
    // program headers, find the PT_LOAD whose file range holds the
    // symbol, and drop bit 0 (PF_X). The .text LOAD is untouched.
    assert_eq!(&bytes[..6], b"\x7fELF\x02\x01", "64-bit LE fixture");
    let e_phoff = le_u64(&bytes, 0x20) as usize;
    let e_phentsize = le_u16(&bytes, 0x36) as usize;
    let e_phnum = le_u16(&bytes, 0x38) as usize;
    let mut patched = bytes.clone();
    let mut cleared = false;
    for index in 0..e_phnum {
        let base = e_phoff + index * e_phentsize;
        let p_type = u32::from_le_bytes(patched[base..base + 4].try_into().unwrap());
        if p_type != elf::PT_LOAD {
            continue;
        }
        let p_offset = le_u64(&patched, base + 8);
        let p_filesz = le_u64(&patched, base + 32);
        if !(p_offset..p_offset + p_filesz).contains(&data_off) {
            continue;
        }
        assert!(
            !cleared,
            "data_fn sits in exactly one LOAD (file ranges are disjoint here)"
        );
        let flags = u32::from_le_bytes(patched[base + 4..base + 8].try_into().unwrap());
        assert_ne!(
            flags & 0x1,
            0,
            "the data LOAD starts executable (linker RWE for the AX section)"
        );
        assert!(
            !(p_offset..p_offset + p_filesz).contains(&exported_off),
            "the patch is surgical: .text lives in another LOAD"
        );
        patched[base + 4..base + 8].copy_from_slice(&(flags & !0x1).to_le_bytes());
        cleared = true;
    }
    assert!(cleared, "a LOAD holds data_fn");
    let patched_path = dir.join("datastart-noexec.so");
    std::fs::write(&patched_path, &patched).unwrap();
    let patched_file = std::fs::File::open(&patched_path).unwrap();
    let patched_snapshot = ElfSnapshot::read(&patched_file).unwrap();
    assert!(
        !patched_snapshot.is_executable_offset(data_off),
        "the patch took: data_fn is no longer in an executable segment"
    );
    assert!(
        patched_snapshot.is_executable_offset(exported_off),
        ".text stays executable after the patch"
    );
    let inspected = inspect_file(&patched_file).unwrap();
    assert!(
        inspected.function_starts.contains(&exported_off),
        "the .text control still proves: {exported_off:#x} in {:?}",
        inspected.function_starts
    );
    assert!(
        !inspected.function_starts.contains(&data_off),
        "a data-segment STT_FUNC (and its FDE) proves no function start: {data_off:#x} in {:?}",
        inspected.function_starts
    );
}

/// Synthetic 128-byte ELF64: the header claims `e_phnum == PN_XNUM`
/// with a zero program entry size, and section 0 carries a
/// billion-scale `sh_info`. The bounds gate must zero the program
/// count (a zero entry size parses nothing) instead of billing a
/// walk that never happens.
fn write_entry_size_attack_elf(path: &Path) {
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&64u64.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&0u16.to_le_bytes());
    header[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut section0 = [0u8; 64];
    section0[32..40].copy_from_slice(&1u64.to_le_bytes());
    section0[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(&section0);
    assert_eq!(bytes.len(), 128);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn wrong_entry_sizes_zero_table_counts_before_any_charge() {
    let d = tmp("elf-entry-size-zero");
    let path = d.join("attack.so");
    write_entry_size_attack_elf(&path);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 128);
    let bounds = table_bounds_from_header(&bytes[..64], Some(&bytes[64..])).unwrap();
    assert_eq!(
        bounds.program_entries, 0,
        "a zero program entry size parses no entries, so it bills none"
    );
    assert_eq!(
        bounds.table_entries(),
        1,
        "only the real section entry is billable: {bounds:?}"
    );
    assert!(
        bounds.table_bytes() < 1024,
        "no billion-scale charge from a 128-byte file: {bounds:?}"
    );

    // An oversized entry size zeroes its table the same way: the
    // parser requires the exact class size and refuses without a walk.
    let mut wide = bytes.clone();
    wide[54..56].copy_from_slice(&100u16.to_le_bytes());
    wide[56..58].copy_from_slice(&5u16.to_le_bytes());
    wide[58..60].copy_from_slice(&100u16.to_le_bytes());
    wide[60..62].copy_from_slice(&5u16.to_le_bytes());
    let wide_bounds = table_bounds_from_header(&wide[..64], Some(&wide[64..])).unwrap();
    assert_eq!(wide_bounds.program_entries, 0);
    assert_eq!(wide_bounds.section_entries, 0);
    assert_eq!(wide_bounds.table_entries(), 0);
}

/// A positioned reader over fixed bytes with scripted faults: `fail`
/// decides per call whether to fail (and how), otherwise the bytes
/// are served (short reads when `short` is set, zeros past EOF when
/// `past_eof_zeros` models a larger zero-filled file).
fn scripted_probe_reader<'a>(
    bytes: &'a [u8],
    mut fail: impl FnMut(u64, usize) -> Option<std::io::Error> + 'a,
    short: usize,
    past_eof_zeros: bool,
) -> impl FnMut(&mut [u8], u64) -> std::io::Result<usize> + 'a {
    move |buf: &mut [u8], offset: u64| {
        if let Some(error) = fail(offset, buf.len()) {
            return Err(error);
        }
        let offset_usize = usize::try_from(offset).unwrap_or(usize::MAX);
        if offset_usize >= bytes.len() {
            if !past_eof_zeros {
                return Ok(0);
            }
            let read = if short > 0 {
                short.min(buf.len())
            } else {
                buf.len()
            };
            buf[..read].fill(0);
            return Ok(read);
        }
        let mut end = (offset_usize + buf.len()).min(bytes.len());
        if short > 0 {
            end = (offset_usize + short).min(end);
        }
        let read = end - offset_usize;
        buf[..read].copy_from_slice(&bytes[offset_usize..end]);
        Ok(read)
    }
}

#[test]
fn bounds_probe_propagates_section_table_io_errors() {
    let d = tmp("elf-probe-eio");
    let provider = cc_so(&d, "provider", provider_source());
    let bytes = std::fs::read(&provider).unwrap();
    let shoff = le_u64(&bytes, 0x28);
    assert!(shoff > 0, "the fixture needs a section table to fault on");

    // An I/O error on the section table is a catchable per-object
    // refusal, never a silent admit-with-zero-spans (which would walk
    // straight into mapping the unreadable pages).
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| (offset >= shoff).then(|| std::io::Error::other("EIO")),
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("a section-table EIO must propagate");
    assert!(
        error.contains("read failed"),
        "the refusal names the read failure: {error}"
    );

    // Clean EOF short reads still admit (a truncated table fails fast
    // in the parser); only errors propagate.
    let short = bytes[..shoff as usize + 64].to_vec();
    let reader = scripted_probe_reader(&short, |_, _| None, 0, false);
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    assert!(
        result.is_ok(),
        "a cleanly truncated table admits for the parser's fast failure"
    );
}

#[test]
fn bounds_probe_loops_interrupted_and_short_reads() {
    use std::cell::Cell;
    let d = tmp("elf-probe-eintr");
    let provider = cc_so(&d, "provider", provider_source());
    let bytes = std::fs::read(&provider).unwrap();
    let shoff = le_u64(&bytes, 0x28);

    // One EINTR on the header, then bytes: the probe retries and
    // sizes the real spans instead of refusing the file.
    let header_faults = Cell::new(1);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| {
            if offset == 0 && header_faults.get() > 0 {
                header_faults.set(0);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let bounds = result.expect("an EINTR on the header must be retried");
    assert!(
        bounds.dynsym_bytes > 0,
        "the retried probe sizes the real spans: {bounds:?}"
    );

    // One EINTR on the section table, then bytes: same recovery.
    let table_faults = Cell::new(1);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| {
            if offset >= shoff && table_faults.get() > 0 {
                table_faults.set(0);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let bounds = result.expect("an EINTR on the table must be retried");
    assert!(
        bounds.dynsym_bytes > 0,
        "the retried table read sizes the real spans: {bounds:?}"
    );

    // Seven-byte short reads everywhere: the probe loops to full
    // header and table instead of misreading a short header.
    let reader = scripted_probe_reader(&bytes, |_, _| None, 7, false);
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let bounds = result.expect("short reads must be looped, not misread");
    assert!(
        bounds.dynsym_bytes > 0,
        "the looped probe sizes the real spans: {bounds:?}"
    );
}

#[test]
fn bounds_probe_pin_is_a_hundred_first_consecutive_interrupts() {
    use std::cell::Cell;
    let d = tmp("elf-probe-eintr-pin");
    let provider = cc_so(&d, "provider", provider_source());
    let bytes = std::fs::read(&provider).unwrap();
    let shoff = le_u64(&bytes, 0x28);

    // A hundred first interrupts on the header, then bytes: the
    // header loop fails instead of spinning. Without the budget the
    // probe reads through and succeeds, so a removed counter fails
    // here instead of hanging.
    let header_faults = Cell::new(101);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| {
            if offset == 0 && header_faults.get() > 0 {
                header_faults.set(header_faults.get() - 1);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("101 header interrupts must fail");
    assert!(error.contains("read failed"), "the pin names it: {error}");
    assert_eq!(
        header_faults.get(),
        0,
        "the whole storm went through the header loop"
    );

    // The same storm on the section-table loop, isolated by request
    // size: header and section-zero reads ask for 64 bytes, the
    // table loop asks for the whole table.
    let table_faults = Cell::new(101);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, len| {
            if offset >= shoff && len > 64 && table_faults.get() > 0 {
                table_faults.set(table_faults.get() - 1);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("101 table interrupts must fail");
    assert!(error.contains("read failed"), "the pin names it: {error}");
    assert_eq!(
        table_faults.get(),
        0,
        "the whole storm went through the table loop"
    );
}

#[test]
fn bounds_probe_refuses_an_overflowing_section_table_offset() {
    let d = tmp("elf-probe-overflow");
    let path = d.join("overflow.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&2u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(1024, 0);
    std::fs::write(&path, &bytes).unwrap();

    // 64-byte short reads: the second table read starts at
    // (u64::MAX - 10) + 64, which overflows u64 and must refuse with
    // a named error instead of wrapping to a wrong file offset.
    let reader = scripted_probe_reader(&bytes, |_, _| None, 64, true);
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("an overflowing table offset must refuse");
    assert!(
        error.contains("overflow"),
        "the refusal names the overflow: {error}"
    );
}

/// `(entry offset, file offset, size, link, address)` of
/// section-table entry `index` in an in-memory ELF64 image.
fn section_entry(bytes: &[u8], index: usize) -> (usize, u64, u64, u32, u64) {
    let (start, size, _) = section_table(bytes);
    let at = start + index * size;
    let addr = le_u64(bytes, at + 16);
    let off = le_u64(bytes, at + 24);
    let len = le_u64(bytes, at + 32);
    let link = u32::from_le_bytes(bytes[at + 40..at + 44].try_into().unwrap());
    (at, off, len, link, addr)
}

/// Point section `index` at `[new_off, new_off + new_size)`.
fn relocate_section(bytes: &mut [u8], index: usize, new_off: u64, new_size: u64) {
    let (at, _, _, _, _) = section_entry(bytes, index);
    bytes[at + 24..at + 32].copy_from_slice(&new_off.to_le_bytes());
    bytes[at + 32..at + 40].copy_from_slice(&new_size.to_le_bytes());
}

/// Clear the symbol type of every dynamic symbol definition to
/// `STT_NOTYPE`, so floods resolve without interference from the
/// fixture's own handful of text starts (which live in both tables
/// and would otherwise blur exact capped counts through dedup).
fn null_dynsym_text(image: &mut [u8]) {
    let index = section_index(image, elf::SHT_DYNSYM).expect("fixture has a dynsym");
    let (_, off, len, _, _) = section_entry(image, index);
    let off = off as usize;
    assert_eq!(len % 24, 0, "ELF64 symbols are 24 bytes");
    for entry in 0..len / 24 {
        image[off + entry as usize * 24 + 4] = 0;
    }
}

/// `(vaddr, file_off, filesz)` of the first executable PT_LOAD in an
/// in-memory ELF64 image, plus the program-header entry offset.
fn executable_load(bytes: &[u8]) -> (usize, u64, u64, u64) {
    let range = program_header(bytes, elf::PT_LOAD, true);
    let at = range.start;
    let flags = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
    assert_ne!(flags & elf::PF_X, 0);
    let off = le_u64(bytes, at + 8);
    let vaddr = le_u64(bytes, at + 16);
    let filesz = le_u64(bytes, at + 32);
    (at, vaddr, off, filesz)
}

#[test]
fn unwind_table_fde_flood_refuses_loudly() {
    use p11scope_manifest::identity::inspect_file;
    let d = tmp("elf-fde-flood");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();

    // The hostile shape needs a real `.eh_frame_hdr` (linker default)
    // and an executable segment to resolve through.
    let eh_index = {
        let strtab = {
            let shstrndx = usize::from(le_u16(&original, 0x3E));
            let (_, off, len, _, _) = section_entry(&original, shstrndx);
            (off as usize, len as usize)
        };
        let (start, size, count) = section_table(&original);
        (0..count)
            .find(|index| {
                let at = start + index * size;
                let name = u32::from_le_bytes(original[at..at + 4].try_into().unwrap()) as usize;
                if name + 14 > strtab.1 {
                    return false;
                }
                original[strtab.0 + name..strtab.0 + name + 14].starts_with(b".eh_frame_hdr\0")
            })
            .expect("the fixture links a .eh_frame_hdr section")
    };
    let (_, _, _, _, eh_addr) = section_entry(&original, eh_index);
    let (load_at, load_vaddr, _, _) = executable_load(&original);

    // Widen the executable LOAD to 16 MiB (sparse) so millions of
    // distinct unwind locations resolve to distinct file offsets.
    // The widened range stays inside the extended file: segment
    // validation still rules corrupt headers, only honest truncation
    // past the retained prefix is admitted elsewhere.
    const LOAD_SPAN: u64 = 16 * 1024 * 1024;
    let mut hostile = original.clone();
    hostile[load_at + 32..load_at + 40].copy_from_slice(&LOAD_SPAN.to_le_bytes());
    hostile[load_at + 40..load_at + 48].copy_from_slice(&LOAD_SPAN.to_le_bytes());

    // Three million distinct FDE pairs after the old end of file; the
    // section header is repointed at them. Locations are
    // data-relative signed words resolving inside the widened LOAD.
    const PAIRS: u64 = 3_000_000;
    let eh_off = hostile.len() as u64;
    let mut table = vec![0u8; 16 + PAIRS as usize * 8];
    table[0] = 1;
    table[1] = 0x00;
    table[2] = 0x03;
    table[3] = 0x3b;
    table[12..16].copy_from_slice(&(PAIRS as u32).to_le_bytes());
    // Locations run from the RX base upward, so every pair resolves
    // (locations below the RX base would skip, like the 4096 that did
    // before this bias dropped its file-offset term).
    let bias = load_vaddr as i64 - eh_addr as i64;
    for i in 0..PAIRS {
        let word = (bias + i as i64) as i32;
        let at = 16 + i as usize * 8;
        table[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    relocate_section(&mut hostile, eh_index, eh_off, table.len() as u64);
    // The symbol tables contribute nothing: this flood is unwind-only
    // (the nulled dynamic types keep the exact count independent of
    // the fixture's own starts).
    let symtab = section_index(&hostile, elf::SHT_SYMTAB).expect("fixture has a symtab");
    let (sym_at, _, _, _, _) = section_entry(&hostile, symtab);
    hostile[sym_at + 4..sym_at + 8].copy_from_slice(&0u32.to_le_bytes());
    hostile[sym_at + 32..sym_at + 40].copy_from_slice(&0u64.to_le_bytes());
    null_dynsym_text(&mut hostile);
    let path = d.join("fde-flood.so");
    std::fs::write(&path, &hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(eh_off + table.len() as u64).unwrap();
    file.write_at(&table, eh_off).unwrap();
    drop(file);

    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        inspect_file(&file).unwrap_err(),
        FUNCTION_STARTS_FLOOD_REFUSAL,
        "an FDE table past the entry bound refuses instead of keeping a silent prefix"
    );
}

#[test]
fn symbol_table_flood_refuses_loudly() {
    use p11scope_manifest::identity::inspect_file;
    let d = tmp("elf-symtab-flood");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let (load_at, load_vaddr, _, _) = executable_load(&original);
    let mut hostile = original.clone();

    // Five million defined STT_FUNC symbols after the old end of
    // file; the symbol-table header is repointed at them. Values are
    // distinct addresses inside the widened LOAD, 8 MiB above its
    // base so the flood resolves disjointly from the real text (the
    // capped count is then exact, not hostage to dedup overlap).
    const SYMBOLS: u64 = 5_000_000;
    const FLOOD_BASE: u64 = 8 * 1024 * 1024;
    let symtab = section_index(&hostile, elf::SHT_SYMTAB).expect("fixture has a symtab");
    let (_, sym_off, sym_len, _, _) = section_entry(&hostile, symtab);
    let new_off = hostile.len() as u64;
    let mut table = original[sym_off as usize..sym_off as usize + sym_len as usize].to_vec();
    // The copied original entries contribute nothing: only the flood
    // counts, so the capped total is exact.
    assert_eq!(table.len() % 24, 0, "ELF64 symbols are 24 bytes");
    for entry in 0..table.len() / 24 {
        table[entry * 24 + 4] = 0;
    }
    null_dynsym_text(&mut hostile);
    table.reserve(SYMBOLS as usize * 24);
    for i in 0..SYMBOLS {
        let mut entry = [0u8; 24];
        entry[4] = 0x12;
        entry[6..8].copy_from_slice(&1u16.to_le_bytes());
        entry[8..16].copy_from_slice(&(load_vaddr + FLOOD_BASE + i).to_le_bytes());
        entry[16..24].copy_from_slice(&1u64.to_le_bytes());
        table.extend_from_slice(&entry);
    }
    relocate_section(&mut hostile, symtab, new_off, table.len() as u64);
    // Widen the executable LOAD over the flood (sparse past the old
    // end): the span stays inside the extended file, so segment
    // validation still rules corrupt headers.
    let span = table.len() as u64;
    hostile[load_at + 32..load_at + 40].copy_from_slice(&span.to_le_bytes());
    hostile[load_at + 40..load_at + 48].copy_from_slice(&span.to_le_bytes());
    // The unwind table stays small: this flood is symbols-only.
    let path = d.join("symtab-flood.so");
    std::fs::write(&path, &hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(new_off + table.len() as u64).unwrap();
    file.write_at(&table, new_off).unwrap();
    drop(file);

    let file = std::fs::File::open(&path).unwrap();
    let error = inspect_file(&file).unwrap_err();
    assert_eq!(
        error, FUNCTION_STARTS_FLOOD_REFUSAL,
        "a symbol table past the total starts bound refuses instead of keeping a silent prefix"
    );
    assert!(
        p11scope_manifest::elf::is_gate_refusal_reason(&error),
        "the scan caches the starts refusal: {error}"
    );
}

#[test]
fn export_match_flood_refuses_loudly() {
    use p11scope_manifest::identity::inspect_file_with_reader_exporting;
    let d = tmp("elf-export-flood");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let (_, load_vaddr, _, _) = executable_load(&original);
    let mut hostile = original.clone();

    // Five thousand defined STT_FUNC symbols all named `C_Sign`: the
    // linked string table gains the name, the dynamic symbol table
    // gains the entries (both relocated past the old end of file).
    const DUPES: u64 = 5000;
    let dynsym = section_index(&hostile, elf::SHT_DYNSYM).expect("fixture has a dynsym");
    let (_, sym_off, sym_len, str_idx, _) = section_entry(&hostile, dynsym);
    let (_, str_off, str_len, _, _) = section_entry(&hostile, str_idx as usize);
    let name_off = str_len;
    let new_str_off = hostile.len() as u64;
    let mut strtab = original[str_off as usize..str_off as usize + str_len as usize].to_vec();
    strtab.extend_from_slice(b"C_Sign\0");
    relocate_section(
        &mut hostile,
        str_idx as usize,
        new_str_off,
        strtab.len() as u64,
    );
    let new_sym_off = new_str_off + strtab.len() as u64;
    let mut table = original[sym_off as usize..sym_off as usize + sym_len as usize].to_vec();
    for _ in 0..DUPES {
        let mut entry = [0u8; 24];
        entry[0..4].copy_from_slice(&(name_off as u32).to_le_bytes());
        entry[4] = 0x12;
        entry[6..8].copy_from_slice(&1u16.to_le_bytes());
        entry[8..16].copy_from_slice(&load_vaddr.to_le_bytes());
        entry[16..24].copy_from_slice(&1u64.to_le_bytes());
        table.extend_from_slice(&entry);
    }
    relocate_section(&mut hostile, dynsym, new_sym_off, table.len() as u64);
    let path = d.join("export-flood.so");
    std::fs::write(&path, &hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(new_sym_off + table.len() as u64).unwrap();
    file.write_at(&strtab, new_str_off).unwrap();
    file.write_at(&table, new_sym_off).unwrap();
    drop(file);

    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &["C_Sign"],
        )
        .unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL,
        "a duplicate flood refuses instead of keeping a silent capped prefix"
    );
    // The bounded query API refuses the same flood: corruption is
    // loud there too, never an authority-cleared partial.
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        exports_matching_bounded(&file, &["C_Sign"]).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
}

/// Entries of the first SHT_DYNAMIC before its terminating null, plus
/// the section index and its linked string-table index.
fn dynamic_prefix(bytes: &[u8]) -> (Vec<u8>, usize, usize) {
    let index = section_index(bytes, elf::SHT_DYNAMIC).expect("fixture has a dynamic section");
    let (_, off, len, link, _) = section_entry(bytes, index);
    let table = &bytes[off as usize..off as usize + len as usize];
    let mut end = 0;
    while end + 16 <= table.len() {
        let tag = i64::from_le_bytes(table[end..end + 8].try_into().unwrap());
        if tag == 0 {
            break;
        }
        end += 16;
    }
    (table[..end].to_vec(), index, link as usize)
}

/// Value of the first DT_NEEDED entry (an offset into the linked
/// string table), or None when the fixture needs nothing.
fn first_needed_value(bytes: &[u8]) -> Option<u64> {
    let (prefix, _, _) = dynamic_prefix(bytes);
    let mut at = 0;
    while at + 16 <= prefix.len() {
        let tag = i64::from_le_bytes(prefix[at..at + 8].try_into().unwrap());
        let val = u64::from_le_bytes(prefix[at + 8..at + 16].try_into().unwrap());
        if tag == 1 {
            return Some(val);
        }
        at += 16;
    }
    None
}

/// Rewrite the first SHT_DYNAMIC in `hostile` (an in-memory image) to
/// `prefix + extra + null`, relocated to file offset `at`. Returns
/// the new table bytes; the caller extends the file and writes them
/// at `at`.
fn relocate_dynamic(hostile: &mut [u8], extra: &[u8], at: u64) -> Vec<u8> {
    let (prefix, index, _) = dynamic_prefix(hostile);
    assert_eq!(extra.len() % 16, 0, "dynamic entries come in 16-byte pairs");
    let mut table = prefix;
    table.extend_from_slice(extra);
    table.extend_from_slice(&[0u8; 16]);
    relocate_section(hostile, index, at, table.len() as u64);
    table
}

/// Shared library that really needs libc: `--no-as-needed` keeps
/// the DT_NEEDED even though the code calls nothing from it, so the
/// dynamic-table crafts have a genuine string to reuse.
fn cc_so_needing_libc(dir: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("{name}.so"));
    std::fs::write(&c, provider_source()).unwrap();
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-Wl,--no-as-needed", "-o"])
        .arg(&so)
        .arg(&c)
        .arg("-lc")
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

fn write_relocated(path: &Path, hostile: &[u8], parts: &[(u64, &[u8])]) {
    std::fs::write(path, hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let end = parts
        .iter()
        .map(|(off, bytes)| off + bytes.len() as u64)
        .max()
        .unwrap_or(hostile.len() as u64);
    file.set_len(end).unwrap();
    for (off, bytes) in parts {
        file.write_at(bytes, *off).unwrap();
    }
}

#[test]
fn dynamic_table_floods_refuse_with_named_bounds() {
    let d = tmp("elf-dynamic-flood");
    let provider = cc_so_needing_libc(&d, "provider");
    let original = std::fs::read(&provider).unwrap();
    let needed_val = first_needed_value(&original).expect("the fixture needs a library");

    // Control: the unmodified fixture keeps its exact library list.
    let file = std::fs::File::open(&provider).unwrap();
    let control = needed_libraries(&file).unwrap();
    assert!(
        control.iter().any(|name| name.contains("libc")),
        "the control lists its libc: {control:?}"
    );

    // Five thousand DT_NEEDED entries: the entry cap refuses.
    let mut hostile = original.clone();
    let mut extra = Vec::with_capacity(5000 * 16);
    for _ in 0..5000 {
        extra.extend_from_slice(&1i64.to_le_bytes());
        extra.extend_from_slice(&needed_val.to_le_bytes());
    }
    let dyn_off = hostile.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("needed-flood.so");
    write_relocated(&path, &hostile, &[(dyn_off, &table)]);
    let file = std::fs::File::open(&path).unwrap();
    let error = needed_libraries(&file).expect_err("five thousand DT_NEEDED must refuse");
    assert!(
        error.contains("4096"),
        "the refusal names the entry bound: {error}"
    );

    // One 5000-byte name: the per-name length cap refuses.
    let mut hostile = original.clone();
    let (_, _, _, link, _) = section_entry(
        &hostile,
        section_index(&hostile, elf::SHT_DYNAMIC).expect("fixture has a dynamic section"),
    );
    let (_, str_off, str_len, _, _) = section_entry(&hostile, link as usize);
    let name_off = str_len;
    let new_str_off = hostile.len() as u64;
    let mut strtab = original[str_off as usize..str_off as usize + str_len as usize].to_vec();
    strtab.extend(std::iter::repeat_n(b'A', 5000));
    strtab.push(0);
    relocate_section(
        &mut hostile,
        link as usize,
        new_str_off,
        strtab.len() as u64,
    );
    let mut extra = Vec::new();
    extra.extend_from_slice(&1i64.to_le_bytes());
    extra.extend_from_slice(&name_off.to_le_bytes());
    let dyn_off = new_str_off + strtab.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("needed-long.so");
    write_relocated(
        &path,
        &hostile,
        &[(new_str_off, &strtab), (dyn_off, &table)],
    );
    let file = std::fs::File::open(&path).unwrap();
    let error = needed_libraries(&file).expect_err("a 5000-byte DT_NEEDED name must refuse");
    assert!(
        error.contains("4096"),
        "the refusal names the length bound: {error}"
    );

    // Seventy thousand skipped entries: the scan cap refuses before
    // the walk spends unbounded time in a giant table.
    let mut hostile = original.clone();
    let mut extra = Vec::with_capacity(70_000 * 16);
    for _ in 0..70_000 {
        extra.extend_from_slice(&0x6fff_fff0i64.to_le_bytes());
        extra.extend_from_slice(&0u64.to_le_bytes());
    }
    let dyn_off = hostile.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("dynamic-scan.so");
    write_relocated(&path, &hostile, &[(dyn_off, &table)]);
    let file = std::fs::File::open(&path).unwrap();
    let error = needed_libraries(&file).expect_err("seventy thousand dynamic entries must refuse");
    assert!(
        error.contains("65536"),
        "the refusal names the scan bound: {error}"
    );
}

#[test]
fn dynamic_name_total_stays_bounded() {
    let d = tmp("elf-dynamic-total");
    let provider = cc_so_needing_libc(&d, "provider");
    let original = std::fs::read(&provider).unwrap();
    let mut hostile = original.clone();

    // Three hundred names of exactly the per-name cap each: every
    // name is admitted alone, but their 1.2 MiB total refuses.
    let (_, _, _, link, _) = section_entry(
        &hostile,
        section_index(&hostile, elf::SHT_DYNAMIC).expect("fixture has a dynamic section"),
    );
    let (_, str_off, str_len, _, _) = section_entry(&hostile, link as usize);
    let new_str_off = hostile.len() as u64;
    let mut strtab = original[str_off as usize..str_off as usize + str_len as usize].to_vec();
    let mut extra = Vec::new();
    for i in 0..300u32 {
        let name_off = strtab.len() as u64;
        strtab.extend(std::iter::repeat_n(b'B' + (i % 26) as u8, 4096));
        strtab.push(0);
        extra.extend_from_slice(&1i64.to_le_bytes());
        extra.extend_from_slice(&name_off.to_le_bytes());
    }
    relocate_section(
        &mut hostile,
        link as usize,
        new_str_off,
        strtab.len() as u64,
    );
    let dyn_off = new_str_off + strtab.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("needed-total.so");
    write_relocated(
        &path,
        &hostile,
        &[(new_str_off, &strtab), (dyn_off, &table)],
    );
    let file = std::fs::File::open(&path).unwrap();
    let error = needed_libraries(&file).expect_err("1.2 MiB of DT_NEEDED names must refuse");
    assert!(
        error.contains("1048576"),
        "the refusal names the total bound: {error}"
    );
}

#[test]
fn bounded_snapshot_variants_agree_with_legacy_on_small_files() {
    let d = tmp("elf-bounded-parity");
    let provider = cc_so(&d, "provider", provider_source());
    for path in [provider, PathBuf::from("/proc/self/exe")] {
        let file = std::fs::File::open(&path).unwrap();
        let legacy = ElfSnapshot::read(&file).unwrap();
        let (bounded, authoritative) = ElfSnapshot::read_bounded(&file).unwrap();
        assert!(authoritative, "{path:?}: whole bytes stay authoritative");
        assert_eq!(bounded.abi(), legacy.abi(), "{path:?}");
        assert_eq!(bounded.interpreter(), legacy.interpreter(), "{path:?}");
        assert_eq!(
            format!("{:?}", bounded.table_bounds()),
            format!("{:?}", legacy.table_bounds()),
            "{path:?}"
        );
        for probe in [0u64, 1, 0x1000, 0x10000] {
            assert_eq!(
                bounded.is_executable_offset(probe),
                legacy.is_executable_offset(probe),
                "{path:?} at {probe:#x}"
            );
        }
        let wanted = ["C_GetFunctionList", "C_Sign"];
        assert_eq!(
            exports_matching_bounded(&file, &wanted).unwrap(),
            (exports_matching(&file, &wanted).unwrap(), true),
            "{path:?}"
        );
        assert_eq!(
            symbol_file_offset_bounded(&file, "C_GetFunctionList").unwrap(),
            (
                symbol_file_offset(&file, "C_GetFunctionList").unwrap(),
                true
            ),
            "{path:?}"
        );
        assert_eq!(
            symbol_file_offset_bounded(&file, "C_NotThere").unwrap().0,
            None,
            "{path:?}: a miss stays a miss"
        );
    }
}

#[test]
fn bounded_snapshot_proves_a_fifty_gigabyte_prefix() {
    let d = tmp("elf-bounded-50g");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let path = d.join("fifty.so");
    std::fs::write(&path, &original).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
    drop(file);

    // Fifty gibibytes complete on bounded memory: the tables land
    // early, so every bounded query answers authoritatively from the
    // prefix — and the legacy entry query (migrated inside) too.
    let file = std::fs::File::open(&path).unwrap();
    let wanted = ["C_GetFunctionList"];
    let (exports, authoritative) = exports_matching_bounded(&file, &wanted).unwrap();
    assert!(authoritative);
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].0, "C_GetFunctionList");
    let (symbol, authoritative) = symbol_file_offset_bounded(&file, "C_GetFunctionList").unwrap();
    assert!(authoritative);
    assert_eq!(symbol, Some(exports[0].1));
    let (missing, authoritative) = symbol_file_offset_bounded(&file, "C_NotThere").unwrap();
    assert!(authoritative);
    assert_eq!(missing, None);
    let legacy = std::fs::File::open(&provider).unwrap();
    assert_eq!(
        entry_file_offset(&file).unwrap(),
        entry_file_offset(&legacy).unwrap(),
        "the entry translation is pure arithmetic over validated segments"
    );
}

#[test]
fn bounded_snapshot_marks_a_sectionless_prefix_partial() {
    let d = tmp("elf-bounded-sectionless-prefix");
    let provider = cc_so(&d, "provider", provider_source());
    let mut bytes = std::fs::read(&provider).unwrap();
    // Drop the section table: no symbol table is in view, so no miss
    // proves a negative — over a prefix exactly as over whole bytes.
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let path = d.join("sectionless-big.so");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(200 * 1024 * 1024).unwrap();
    drop(file);

    // Past the retention every bounded query parses the prefix — and
    // every miss stays unproven, never a negative.
    let file = std::fs::File::open(&path).unwrap();
    let wanted = ["C_GetFunctionList"];
    let (exports, authoritative) = exports_matching_bounded(&file, &wanted).unwrap();
    assert!(exports.is_empty());
    assert!(
        !authoritative,
        "a section-less prefix proves no exports negative"
    );
    let (missing, authoritative) = symbol_file_offset_bounded(&file, "C_GetFunctionList").unwrap();
    assert_eq!(missing, None);
    assert!(
        !authoritative,
        "a section-less prefix proves no symbol negative"
    );
    let (snapshot, authoritative) = ElfSnapshot::read_bounded(&file).unwrap();
    assert!(
        !authoritative,
        "a section-less prefix snapshot stays partial"
    );
    assert_eq!(snapshot.defined_symbol("C_GetFunctionList").unwrap(), None);
}

#[test]
fn bounded_exports_writer_thread_racing_read_stays_bounded() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let d = tmp("elf-bounded-race");
    let provider = cc_so(&d, "provider", provider_source());
    // A writer thread hammers the length for the whole query; the
    // exact interleaving is scheduling, but every outcome completes
    // on bounded retention with a named gap or a sound proof.
    let done = Arc::new(AtomicBool::new(false));
    let iterations = Arc::new(AtomicUsize::new(0));
    let writer = {
        let done = Arc::clone(&done);
        let iterations = Arc::clone(&iterations);
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .open(&provider)
            .unwrap();
        std::thread::spawn(move || {
            let mut big = false;
            while !done.load(Ordering::Relaxed) {
                big = !big;
                let len = if big {
                    50 * 1024 * 1024 * 1024
                } else {
                    51 * 1024 * 1024 * 1024
                };
                if handle.set_len(len).is_err() {
                    break;
                }
                iterations.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    // Wait until the writer is hot: the read must overlap live
    // hammering (a 15 KiB read otherwise finishes before thread
    // startup and the race never happens). From here the file only
    // ever reads 50+ GiB, so the capped read deterministically hits
    // over-cap and proves the held prefix.
    while iterations.load(Ordering::Relaxed) < 50 {
        std::thread::yield_now();
    }
    let file = std::fs::File::open(&provider).unwrap();
    let wanted = ["C_GetFunctionList"];
    let outcome = exports_matching_bounded(&file, &wanted);
    done.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    match outcome {
        Ok((exports, _)) => assert_eq!(exports.len(), 1, "a sound prefix proof finds the export"),
        Err(error) => assert!(
            error.contains("changed during read"),
            "a torn read names itself: {error}"
        ),
    }
}

#[test]
fn snapshot_read_capped_declines_past_the_cap_with_an_exact_envelope() {
    // Launch's whole-read shape: under the cap the snapshot parses
    // whole; past it — statically huge or grown — the read declines
    // after exactly cap + 1 bytes, never sizing from stat.
    const CAP: u64 = 256 * 1024 * 1024;
    let d = tmp("elf-read-capped");
    let provider = cc_so(&d, "provider", provider_source());
    let small_len = std::fs::metadata(&provider).unwrap().len();
    assert!(small_len < CAP);
    let file = std::fs::File::open(&provider).unwrap();
    assert!(
        ElfSnapshot::read_capped(&file, CAP).unwrap().is_some(),
        "under-cap files snapshot whole"
    );
    drop(file);
    // The cap edge admits exactly: a file of exactly `cap` bytes
    // reads whole, one byte past declines.
    let file = std::fs::File::open(&provider).unwrap();
    assert!(
        ElfSnapshot::read_capped(&file, small_len)
            .unwrap()
            .is_some(),
        "a file of exactly the cap reads whole"
    );
    assert!(
        ElfSnapshot::read_capped(&file, small_len - 1)
            .unwrap()
            .is_none(),
        "one byte past the cap declines"
    );
    drop(file);
    for grown in [300 * 1024 * 1024u64, 50 * 1024 * 1024 * 1024u64] {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&provider)
            .unwrap()
            .set_len(grown)
            .unwrap();
        let file = std::fs::File::open(&provider).unwrap();
        assert!(
            ElfSnapshot::read_capped(&file, CAP).unwrap().is_none(),
            "a {grown}-byte file declines"
        );
        let max_end = std::cell::Cell::new(0u64);
        let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            max_end.set(max_end.get().max(offset + bytes.len() as u64));
            file.read_at(bytes, offset)
        };
        assert!(
            ElfSnapshot::read_capped_with_reader(&file, &mut reader, CAP)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            max_end.get(),
            CAP + 1,
            "the decline moves exactly cap + 1 bytes for a {grown}-byte file"
        );
    }
}

#[test]
fn sectionless_static_exports_are_an_authoritative_skip() {
    // A sectionless file without a dynamic segment has no dynamic
    // exports by construction: the empty exports walk is a certain
    // negative, not doubt. The defined-symbol walk still doubts
    // (its view is purely section-driven), and a sectionless file
    // WITH a dynamic segment still doubts everywhere (segment-side
    // exports may hide from the section-driven walk).
    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn has_dynamic_segment(bytes: &[u8]) -> bool {
        let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
        (0..phnum).any(|index| {
            let at = phoff + index * phentsize;
            u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 2
        })
    }
    let d = tmp("elf-sectionless-authority");
    // Hand-built static executable: one PT_LOAD, no dynamic
    // segment, no section table (shoff/shnum zero-filled).
    let mut bytes = vec![0u8; 0x110];
    bytes[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 32, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 1);
    put32(&mut bytes, 64, 1);
    put32(&mut bytes, 68, 5);
    for (at, value) in [
        (72, 0u64),
        (80, 0x400_000),
        (88, 0x400_000),
        (96, 0x110),
        (104, 0x110),
        (112, 0x1000),
    ] {
        put64(&mut bytes, at, value);
    }
    assert!(!has_dynamic_segment(&bytes), "the fixture is static");
    let path = d.join("static-sectionless");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let wanted = ["C_GetFunctionList"];
    let (exports, authoritative) = exports_matching_bounded(&file, &wanted).unwrap();
    assert!(exports.is_empty());
    assert!(
        authoritative,
        "a static sectionless file proves its exports negative"
    );
    let (missing, authoritative) = symbol_file_offset_bounded(&file, "entry_point").unwrap();
    assert_eq!(missing, None);
    assert!(
        !authoritative,
        "the defined-symbol walk doubts sectionless files"
    );
    // Dynamic twin: the same shape with a dynamic segment doubts
    // everywhere.
    let provider = cc_so(&d, "provider", provider_source());
    let mut bytes = std::fs::read(&provider).unwrap();
    assert!(has_dynamic_segment(&bytes), "the provider is dynamic");
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let path = d.join("dynamic-sectionless.so");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let (exports, authoritative) = exports_matching_bounded(&file, &wanted).unwrap();
    assert!(exports.is_empty());
    assert!(
        !authoritative,
        "a dynamic sectionless file proves no exports negative"
    );
    let (missing, authoritative) = symbol_file_offset_bounded(&file, "C_GetFunctionList").unwrap();
    assert_eq!(missing, None);
    assert!(
        !authoritative,
        "the defined-symbol walk doubts sectionless files"
    );
}

/// The loader resolves an export through the dynamic segment while
/// the section-driven walk looks at an emptied or truncated section
/// table: the miss doubts instead of clearing as a negative.
fn still_exports(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = std::ffi::CString::new("C_GetFunctionList").unwrap();
    // SAFETY: a private fixture path, `RTLD_NOW` resolution, closed
    // before return; only the symbol's presence is read.
    unsafe {
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        assert!(!handle.is_null(), "the fixture loads");
        let symbol = libc::dlsym(handle, name.as_ptr());
        let found = !symbol.is_null();
        libc::dlclose(handle);
        found
    }
}

#[test]
fn decoy_dynsym_section_doubts_while_the_loader_exports() {
    let d = tmp("elf-decoy-dynsym");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let (start, size, _) = section_table(&original);
    let index = section_index(&original, elf::SHT_DYNSYM).expect("fixture has a dynsym");
    let entry = start + index * size;
    // Empty and one-entry section tables over the live runtime
    // table: the walk is blind but the loader resolves, so the
    // answer doubts instead of caching a negative.
    for (name, sh_size) in [("empty", 0u64), ("truncated", 24u64)] {
        let mut decoy = original.clone();
        decoy[entry + 32..entry + 40].copy_from_slice(&sh_size.to_le_bytes());
        let path = d.join(format!("decoy-{name}.so"));
        std::fs::write(&path, &decoy).unwrap();
        assert!(still_exports(&path), "the {name} file still exports");
        let file = std::fs::File::open(&path).unwrap();
        let (exports, authoritative) =
            exports_matching_bounded(&file, &["C_GetFunctionList"]).unwrap();
        assert!(exports.is_empty(), "the section walk is blind");
        assert!(
            !authoritative,
            "a {name} section table over a live runtime table doubts"
        );
    }
}

#[test]
fn mismatched_dynamic_symtab_doubts() {
    let d = tmp("elf-dynamic-mismatch");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    // Retarget DT_SYMTAB at file offset 0: the section walk still
    // finds the export in the intact section table, but the views
    // disagree, so any miss would be unproven.
    let dynamic = section_index(&original, elf::SHT_DYNAMIC).expect("fixture has a dynamic");
    let (_, dyn_off, dyn_len, _, _) = section_entry(&original, dynamic);
    let mut patched = original.clone();
    let mut retargeted = false;
    let mut at = dyn_off as usize;
    while at + 16 <= dyn_off as usize + dyn_len as usize {
        let tag = i64::from_le_bytes(patched[at..at + 8].try_into().unwrap());
        if tag == 0 {
            break;
        }
        if tag == 6 {
            patched[at + 8..at + 16].copy_from_slice(&0u64.to_le_bytes());
            retargeted = true;
            break;
        }
        at += 16;
    }
    assert!(retargeted, "the fixture links a DT_SYMTAB");
    let path = d.join("mismatch.so");
    std::fs::write(&path, &patched).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let (exports, authoritative) = exports_matching_bounded(&file, &["C_GetFunctionList"]).unwrap();
    assert_eq!(exports.len(), 1, "the section walk still finds it");
    assert!(
        !authoritative,
        "disagreeing section and segment views doubt"
    );
}

#[test]
fn agreement_holds_for_both_hash_styles() {
    // No-regression control: ordinary dynamic files agree through
    // either hash table and keep their authoritative negatives.
    let d = tmp("elf-hash-styles");
    let build = |name: &str, style: Option<&str>| {
        let c = d.join(format!("{name}.c"));
        let so = d.join(format!("{name}.so"));
        std::fs::write(&c, provider_source()).unwrap();
        let mut command = Command::new("gcc");
        command.args(["-shared", "-fPIC", "-o"]).arg(&so).arg(&c);
        if let Some(style) = style {
            command.arg(format!("-Wl,--hash-style={style}"));
        }
        assert!(command.status().unwrap().success(), "gcc {name}");
        so
    };
    let tags = |bytes: &[u8]| {
        let dynamic = section_index(bytes, elf::SHT_DYNAMIC).expect("a dynamic section");
        let (_, dyn_off, dyn_len, _, _) = section_entry(bytes, dynamic);
        let mut tags = Vec::new();
        let mut at = dyn_off as usize;
        while at + 16 <= dyn_off as usize + dyn_len as usize {
            let tag = i64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            if tag == 0 {
                break;
            }
            tags.push(tag);
            at += 16;
        }
        tags
    };
    for (name, style, want_hash, want_gnu) in [
        ("provider-sysv", Some("sysv"), true, false),
        ("provider-gnu", Some("gnu"), false, true),
        ("provider-both", Some("both"), true, true),
    ] {
        let path = build(name, style);
        let bytes = std::fs::read(&path).unwrap();
        let tags = tags(&bytes);
        assert_eq!(
            tags.contains(&4),
            want_hash,
            "{name} carries the SysV hash entry"
        );
        assert_eq!(
            tags.contains(&0x6ffffef5),
            want_gnu,
            "{name} carries the GNU hash entry"
        );
        let file = std::fs::File::open(&path).unwrap();
        let (exports, authoritative) =
            exports_matching_bounded(&file, &["C_GetFunctionList"]).unwrap();
        assert_eq!(exports.len(), 1);
        assert!(authoritative, "{name} agrees and proves");
        let (missing, authoritative) =
            exports_matching_bounded(&file, &["no_such_export_xyz"]).unwrap();
        assert!(missing.is_empty());
        assert!(authoritative, "{name} proves its negatives");
    }
    // A real system binary proves its negative too.
    let file = std::fs::File::open("/bin/true").unwrap();
    let (missing, authoritative) = exports_matching_bounded(&file, &["C_GetFunctionList"]).unwrap();
    assert!(missing.is_empty());
    assert!(authoritative, "a real dynamic file proves its negative");
}

#[test]
fn snapshot_read_capped_growth_during_read_declines() {
    // The launch TOCTOU shape, deterministic: the file is small at
    // open and 50 GiB inside the first read call. No stat length
    // sizes anything, so the read declines after cap + 1.
    const CAP: u64 = 256 * 1024 * 1024;
    let d = tmp("elf-read-capped-growth");
    let provider = cc_so(&d, "provider", provider_source());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&provider)
        .unwrap();
    let grown = std::cell::Cell::new(false);
    let max_end = std::cell::Cell::new(0u64);
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if !grown.get() {
            grown.set(true);
            file.set_len(50 * 1024 * 1024 * 1024).unwrap();
        }
        max_end.set(max_end.get().max(offset + bytes.len() as u64));
        file.read_at(bytes, offset)
    };
    assert!(
        ElfSnapshot::read_capped_with_reader(&file, &mut reader, CAP)
            .unwrap()
            .is_none(),
        "mid-read growth past the cap declines"
    );
    assert!(grown.get(), "the growth landed inside the read");
    assert_eq!(
        max_end.get(),
        CAP + 1,
        "growth never sizes the read: {}",
        max_end.get()
    );
}

fn raw_scan_oracle(path: &Path, wanted: &[&str]) -> Result<RawScanElfFacts, String> {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let snapshot = ElfSnapshot::read(&file)?;
    snapshot.raw_scan_facts(wanted)
}

/// The raw-scan fast path must equal the whole-file snapshot oracle
/// exactly — same facts struct (ranges, exports, witnesses, charges)
/// or byte-identical errors. Any fast-path doubt falls back to the
/// contiguous read, so a mismatch is a mirror bug, never a verdict.
fn assert_raw_scan_matches_oracle(path: &Path, wanted: &[&str]) {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let seen = read_raw_scan_facts_bounded(&file, wanted, u64::MAX);
    match (raw_scan_oracle(path, wanted), seen) {
        (Ok(expected), Ok(seen)) => {
            assert_eq!(seen, expected, "facts for {}", path.display())
        }
        (Err(expected), Err(seen)) => {
            assert_eq!(seen, expected, "error for {}", path.display())
        }
        (expected, seen) => panic!(
            "oracle/fast-path disposition differs for {}: {expected:?} vs {seen:?}",
            path.display()
        ),
    }
}

#[test]
fn raw_scan_fast_path_matches_snapshot_on_provider_and_system_objects() {
    let d = tmp("elf-raw-scan-oracle");
    let provider = cc_so(&d, "provider", provider_source());
    assert_raw_scan_matches_oracle(&provider, REGISTRY);
    let exe = cc_exe(&d, "tool", "int main(void){return 0;}\n");
    assert_raw_scan_matches_oracle(&exe, REGISTRY);

    let ilp32 = d.join("provider32.so");
    let ok = Command::new("gcc")
        .args(["-m32", "-shared", "-fPIC", "-o"])
        .arg(&ilp32)
        .arg("-x")
        .arg("c")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(provider_source().as_bytes())?;
            child.wait()
        })
        .map(|status| status.success())
        .unwrap_or(false);
    assert!(ok, "the W7 test environment requires gcc -m32");
    let file = p11scope_manifest::identity::open_object(&ilp32).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, REGISTRY, u64::MAX).unwrap();
    assert_eq!(facts.abi, ElfAbi::Ilp32);
    assert_raw_scan_matches_oracle(&ilp32, REGISTRY);

    assert_raw_scan_matches_oracle(Path::new("/bin/sh"), REGISTRY);
    assert_raw_scan_matches_oracle(Path::new("/bin/true"), REGISTRY);

    let mut saw_libc = false;
    for candidate in [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib/libc.so.6",
    ] {
        if !Path::new(candidate).exists() {
            continue;
        }
        saw_libc = true;
        assert_raw_scan_matches_oracle(Path::new(candidate), &["malloc", "printf", "calloc"]);
    }
    assert!(saw_libc, "the test environment must provide a libc");

    for optional in [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
    ] {
        if !Path::new(optional).exists() {
            eprintln!("SKIP: {optional} not installed");
            continue;
        }
        assert_raw_scan_matches_oracle(Path::new(optional), REGISTRY);
    }
}

#[test]
fn raw_scan_fast_path_reads_tables_not_files() {
    // A 20 MiB file with small tables: the fast path moves the
    // tables (kilobytes), never the file. Fails on the whole-read
    // path, which retains all 20 MiB.
    let d = tmp("elf-raw-scan-byte-count");
    let provider = cc_so(&d, "provider", provider_source());
    let mut bytes = std::fs::read(&provider).unwrap();
    bytes.extend_from_slice(&vec![0u8; 20 * 1024 * 1024]);
    let path = d.join("padded.so");
    std::fs::write(&path, &bytes).unwrap();
    let expected = raw_scan_oracle(&provider, REGISTRY).unwrap();
    assert_eq!(
        raw_scan_oracle(&path, REGISTRY).unwrap(),
        expected,
        "trailing zeros are provably irrelevant"
    );
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    let mut moved = 0u64;
    let seen =
        read_raw_scan_facts_bounded_with_reader(&file, REGISTRY, u64::MAX, |file, buf, offset| {
            let read = file.read_at(buf, offset)?;
            moved = moved.saturating_add(read as u64);
            Ok(read)
        })
        .unwrap();
    assert_eq!(seen, expected);
    assert!(
        moved < 1024 * 1024,
        "moved {moved} of {}: tables, not the file",
        bytes.len()
    );
}

fn many_exports_source(count: usize) -> String {
    (0..count)
        .map(|i| format!("void fix4_export_{i:05}(void){{}}\n"))
        .collect()
}

fn many_exports_wanted(count: usize) -> Vec<String> {
    (0..count).map(|i| format!("fix4_export_{i:05}")).collect()
}

/// The controller's 8192-shape through both whole-file export APIs:
/// every distinct export comes back, never a capped prefix.
fn assert_all_distinct_exports_returned(path: &Path, count: usize) {
    let wanted = many_exports_wanted(count);
    let borrowed: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let mut index = snapshot.exports_matching(&borrowed).unwrap();
    index.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let names: Vec<&str> = index.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, borrowed, "snapshot API returns all {count}");
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let mut direct = p11scope_manifest::elf::exports_matching(&file, &borrowed).unwrap();
    direct.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(direct, index, "file API agrees with the snapshot API");
}

#[test]
fn exports_matching_returns_all_8192_distinct_exports() {
    let d = tmp("elf-exports-8192");
    let provider = cc_so(&d, "many8192", &many_exports_source(8192));
    assert_all_distinct_exports_returned(&provider, 8192);
}

#[test]
fn exports_matching_returns_all_16384_distinct_exports() {
    let d = tmp("elf-exports-16384");
    let provider = cc_so(&d, "many16384", &many_exports_source(16384));
    assert_all_distinct_exports_returned(&provider, 16384);
}

/// Duplicate one dynsym definition over the table tail: `copies`
/// extra twins of the first definition, so the name matches
/// `copies + 1` times. Returns the duplicated name.
fn duplicate_dynsym_tail(path: &Path, copies: usize) -> String {
    let mut bytes = std::fs::read(path).unwrap();
    let (shoff, entsize, count) = section_table(&bytes);
    let mut dynsym_at = None;
    for index in 0..count {
        let at = shoff + index * entsize;
        let kind = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        if kind == elf::SHT_DYNSYM {
            dynsym_at = Some(at);
            break;
        }
    }
    let at = dynsym_at.expect("fixture carries .dynsym");
    let off = u64::from_le_bytes(bytes[at + 24..at + 32].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize;
    let entries = size / 24;
    assert!(entries > copies + 1, "dynsym holds the flood");
    // First true definition (entry 0 is the null symbol; imports,
    // absolute markers, and mapping symbols never match the walk).
    let mut donor = None;
    for index in 1..entries {
        let entry = off + index * 24;
        let shndx = u16::from_le_bytes(bytes[entry + 6..entry + 8].try_into().unwrap());
        let kind = bytes[entry + 4] & 0xf;
        let defined = shndx != elf::SHN_UNDEF
            && (shndx < elf::SHN_LORESERVE || shndx == elf::SHN_XINDEX)
            && (kind == elf::STT_FUNC || kind == elf::STT_OBJECT);
        if defined {
            donor = Some(entry);
            break;
        }
    }
    let donor = donor.expect("fixture defines a symbol");
    let name_off = u32::from_le_bytes(bytes[donor..donor + 4].try_into().unwrap()) as usize;
    let link = u32::from_le_bytes(bytes[at + 40..at + 44].try_into().unwrap()) as usize;
    let str_at = shoff + link * entsize;
    let str_off = u64::from_le_bytes(bytes[str_at + 24..str_at + 32].try_into().unwrap()) as usize;
    let name_end = bytes[str_off + name_off..]
        .iter()
        .position(|byte| *byte == 0)
        .unwrap();
    let name = String::from_utf8(bytes[str_off + name_off..str_off + name_off + name_end].to_vec())
        .unwrap();
    let donor_bytes = bytes[donor..donor + 24].to_vec();
    for index in 0..copies {
        let at = off + (entries - 1 - index) * 24;
        bytes[at..at + 24].copy_from_slice(&donor_bytes);
    }
    std::fs::write(path, &bytes).unwrap();
    name
}

const DUPLICATE_FLOOD_REFUSAL: &str =
    "duplicate export flood past the per-name bound; exports unproven";
const FUNCTION_STARTS_FLOOD_REFUSAL: &str = "function starts past the bound; starts unproven";

#[test]
fn exports_matching_refuses_duplicate_floods_loudly() {
    // Twenty twins of one name: every export API refuses with the
    // named reason — never a silent capped prefix.
    let d = tmp("elf-exports-flood");
    let provider = cc_so(&d, "donor64", &many_exports_source(64));
    let path = d.join("flood.so");
    std::fs::copy(&provider, &path).unwrap();
    let name = duplicate_dynsym_tail(&path, 19);
    let wanted = [&*name];
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    assert_eq!(
        p11scope_manifest::elf::exports_matching(&file, &wanted).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    assert_eq!(
        snapshot.exports_matching(&wanted).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    assert_eq!(
        p11scope_manifest::elf::exports_matching_bounded(&file, &wanted).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
}

#[test]
fn raw_scan_fallback_matches_oracle_on_corrupt_and_truncated_tables() {
    // Every mutant the fast path cannot hold whole — corrupt
    // headers, truncations, sizes no parser accepts, links no
    // strings parse resolves — falls back to the contiguous read:
    // same facts or byte-identical errors, never a third verdict.
    let d = tmp("elf-raw-scan-fallback");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let mut mutants: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut bad_magic = original.clone();
    bad_magic[0] = 0;
    mutants.push(("bad-magic", bad_magic));
    // Sections with no resolvable name table: both paths walk
    // with empty names (the contiguous parse does not refuse), so
    // this pins oracle equivalence, not the fast path's decline.
    // The fast path still declines before walking nameless — see
    // the shstrtab fetch arm — as defense in depth.
    let mut no_shstrndx = original.clone();
    no_shstrndx[62..64].copy_from_slice(&0u16.to_le_bytes());
    mutants.push(("shstrndx-zero", no_shstrndx));
    for cut in [64, 512, 4096, original.len() / 2, original.len() - 100] {
        mutants.push(("truncated", original[..cut.min(original.len())].to_vec()));
    }
    // A dynamic-symbol size that is not a whole number of entries:
    // the contiguous parse refuses, so the fast path must decline.
    let mut sized = original.clone();
    if let Some((entry, _)) = section_offset_mut(&mut sized, elf::SHT_DYNSYM) {
        let at = entry + 32;
        let size = u64::from_le_bytes(sized[at..at + 8].try_into().unwrap());
        sized[at..at + 8].copy_from_slice(&(size + 1).to_le_bytes());
        mutants.push(("dynsym-size-plus-one", sized));
    }
    // A dynamic-symbol table linked to a non-string table: the
    // contiguous strings parse refuses, so the fast path declines.
    {
        let (shoff, entsize, count) = section_table(&original);
        let mut bytes = original.clone();
        for index in 0..count {
            let at = shoff + index * entsize;
            let kind = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
            if kind == elf::SHT_DYNSYM {
                bytes[at + 40..at + 44]
                    .copy_from_slice(&u32::try_from(index).unwrap().to_le_bytes());
                break;
            }
        }
        mutants.push(("dynsym-link-to-self", bytes));
    }
    assert_eq!(
        mutants.len(),
        9,
        "the provider fixture must carry the mutated tables"
    );
    for (name, bytes) in &mutants {
        let path = d.join(format!("mutant-{name}"));
        std::fs::write(&path, bytes).unwrap();
        assert_raw_scan_matches_oracle(&path, REGISTRY);
    }
    // A name duplicated within the per-name bound parses on both
    // paths with every twin kept; one past it refuses identically.
    // The wanted list names the flood: otherwise the walk never
    // matches it and the mutant exercises nothing.
    let donor64 = cc_so(&d, "donor64", &many_exports_source(64));
    for (copies, tag) in [(15, "flood-16-kept"), (16, "flood-17-refused")] {
        let path = d.join(format!("mutant-{tag}"));
        std::fs::copy(&donor64, &path).unwrap();
        let name = duplicate_dynsym_tail(&path, copies);
        let wanted = [&*name];
        assert_raw_scan_matches_oracle(&path, &wanted);
        let file = p11scope_manifest::identity::open_object(&path).unwrap();
        let seen = read_raw_scan_facts_bounded(&file, &wanted, u64::MAX);
        if copies == 15 {
            assert_eq!(seen.unwrap().exports.len(), 16, "16 twins kept");
        } else {
            assert_eq!(seen.unwrap_err(), DUPLICATE_FLOOD_REFUSAL);
        }
    }
}
