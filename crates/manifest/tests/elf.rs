//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use object::elf;
use object::{Object as _, ObjectSection as _, ObjectSegment as _};
use p11scope_manifest::elf::{
    ElfAbi, ElfSnapshot, RxSegmentProof, entry_file_offset, exports_matching, needed_libraries,
    read_export_facts, read_export_facts_bounded, read_raw_scan_facts_bounded, symbol_file_offset,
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
    let mut cmd = Command::new("gcc");
    // Only the 32-bit lane needs an explicit width flag; the native
    // 64-bit build needs none (and aarch64 gcc rejects `-m64`).
    if bits == 32 {
        cmd.arg("-m32");
    }
    let ok = cmd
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

    // Synthetic aarch64 header: classification is structural, so the
    // native object with e_machine patched to EM_AARCH64 must classify
    // as LP64 on any host.
    let aarch64 = d.join("aarch64.so");
    let mut bytes = std::fs::read(&lp64).unwrap();
    bytes[18..20].copy_from_slice(&elf::EM_AARCH64.to_le_bytes());
    std::fs::write(&aarch64, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&aarch64).unwrap();
    assert_eq!(ElfSnapshot::read(&file).unwrap().abi(), ElfAbi::Lp64);

    let path = d.join("elf64-i386");
    let mut bytes = std::fs::read(&lp64).unwrap();
    bytes[4] = 2;
    bytes[18..20].copy_from_slice(&elf::EM_386.to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    assert!(
        ElfSnapshot::read(&file).is_err(),
        "elf64-i386 must be refused"
    );

    // The ia32 lane needs a 32-bit x86 compiler, which only x86_64
    // hosts provide; on other hosts it simply does not compile in.
    #[cfg(target_arch = "x86_64")]
    {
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
            ElfSnapshot::read_with_reader(&file, |file, bytes, offset| {
                file.read_at(bytes, offset)
            })
            .unwrap()
            .abi(),
            ElfAbi::Ilp32
        );

        let x32 = d.join("x32");
        let mut bytes = std::fs::read(&ilp32).unwrap();
        bytes[4] = 1;
        bytes[18..20].copy_from_slice(&elf::EM_X86_64.to_le_bytes());
        std::fs::write(&x32, bytes).unwrap();
        let file = p11scope_manifest::identity::open_object(&x32).unwrap();
        assert!(ElfSnapshot::read(&file).is_err(), "x32 must be refused");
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
        if bits == 32 && !cfg!(target_arch = "x86_64") {
            continue;
        }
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

#[cfg(target_arch = "x86_64")]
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

    // Conventional ia32 is an admitted W7 target and must use the same
    // export path. Only x86_64 hosts can build the fixture.
    #[cfg(target_arch = "x86_64")]
    {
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

#[cfg(target_arch = "x86_64")]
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
        if bits == 32 && !cfg!(target_arch = "x86_64") {
            continue;
        }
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
        let mut gcc = Command::new("gcc");
        if bits == 32 {
            gcc.arg("-m32");
        }
        assert!(
            gcc.args(["-rdynamic", "-Wl,-z,lazy", "-o"])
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
    // Unsupported machine (RISC-V, 243) with small tables: the ABI
    // refusal stands. AArch64 (183) is admitted as LP64 since the
    // ARM64 support change, so it no longer serves as the foreign case.
    let arm = d.join("foreign.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&243u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    std::fs::write(&arm, header).unwrap();
    let file = std::fs::File::open(&arm).unwrap();
    let error = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap_err();
    assert!(
        error.contains("conventional Linux") && !error.contains("table is"),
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

/// Minimal ELF64 whose layout mimics one linker shape: `rx_rodata`
/// merges `.rodata` into the executable LOAD (the default aarch64
/// link), otherwise `.rodata` sits in its own read-only LOAD (the
/// x86-64 separate-code link). A NOTE header rides in the
/// rodata-carrying LOAD so stripped files keep loader truth about
/// data in RX. `with_sections` keeps or drops the section table.
fn rx_shape_elf(rx_rodata: bool, with_sections: bool) -> Vec<u8> {
    let loads: &[(u32, &str)] = if rx_rodata {
        &[(elf::PF_R | elf::PF_X, "rx")]
    } else {
        &[(elf::PF_R | elf::PF_X, "rx"), (elf::PF_R, "r")]
    };
    let phnum = loads.len() + 1; // plus the NOTE header
    let phoff = 64usize;
    let text_off = phoff + phnum * 56;
    let rodata_off = text_off + 16;
    let note_off = rodata_off + 16;
    let shstr: &[u8] = b"\0.text\0.rodata\0.shstrtab\0";
    let shstr_off = note_off + 16;
    let shoff = (shstr_off + shstr.len()).next_multiple_of(8);
    let shnum = if with_sections { 4 } else { 0 };
    let len = shoff + shnum * 64;
    let mut bytes = vec![0u8; len];
    // ELF header.
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
    bytes[0x28..0x30]
        .copy_from_slice(&(if with_sections { shoff as u64 } else { 0 }).to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    bytes[62..64].copy_from_slice(&(if with_sections { 3u16 } else { 0 }).to_le_bytes());
    // Program headers: LOADs first, then NOTE.
    let mut ph = phoff;
    let mut put_ph = |kind: u32, flags: u32, offset: usize, filesz: usize| {
        bytes[ph..ph + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
        bytes[ph + 8..ph + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 16..ph + 24].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 24..ph + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 32..ph + 40].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 40..ph + 48].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes());
        ph += 56;
    };
    if rx_rodata {
        put_ph(elf::PT_LOAD, loads[0].0, 0, note_off + 16);
    } else {
        put_ph(elf::PT_LOAD, loads[0].0, 0, rodata_off);
        put_ph(elf::PT_LOAD, loads[1].0, rodata_off, 32);
    }
    put_ph(elf::PT_NOTE, elf::PF_R, note_off, 16);
    // Section contents.
    bytes[text_off..text_off + 16].copy_from_slice(&[0x90; 16]);
    bytes[rodata_off..rodata_off + 16].copy_from_slice(b"const-table-byte");
    bytes[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes());
    bytes[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    // Section headers: null, .text, .rodata, .shstrtab.
    if with_sections {
        let mut sh = shoff;
        let mut put_sh = |name: u32, kind: u32, flags: u64, offset: usize, size: usize| {
            bytes[sh..sh + 4].copy_from_slice(&name.to_le_bytes());
            bytes[sh + 4..sh + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[sh + 8..sh + 16].copy_from_slice(&flags.to_le_bytes());
            bytes[sh + 16..sh + 24].copy_from_slice(&(offset as u64).to_le_bytes());
            bytes[sh + 24..sh + 32].copy_from_slice(&(offset as u64).to_le_bytes());
            bytes[sh + 32..sh + 40].copy_from_slice(&(size as u64).to_le_bytes());
            sh += 64;
        };
        put_sh(0, 0, 0, 0, 0);
        put_sh(
            1,
            elf::SHT_PROGBITS,
            (elf::SHF_ALLOC | elf::SHF_EXECINSTR) as u64,
            text_off,
            16,
        );
        put_sh(7, elf::SHT_PROGBITS, elf::SHF_ALLOC as u64, rodata_off, 16);
        put_sh(15, elf::SHT_STRTAB, 0, shstr_off, shstr.len());
    }
    bytes
}

/// `.rodata` ending exactly where the executable LOAD begins:
/// touching half-open ranges share no byte, so this shape must not
/// report unscanned data (it pins the touch-at-start boundary the
/// way the separate-code shape pins touch-at-end).
fn rodata_touching_rx_elf() -> Vec<u8> {
    let phoff = 64usize;
    let rodata_off = phoff + 2 * 56;
    let text_off = rodata_off + 16;
    let shstr: &[u8] = b"\0.text\0.rodata\0.shstrtab\0";
    let shstr_off = text_off + 16;
    let shoff = (shstr_off + shstr.len()).next_multiple_of(8);
    let mut bytes = vec![0u8; shoff + 4 * 64];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
    bytes[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&4u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&3u16.to_le_bytes());
    let mut ph = phoff;
    let mut put_ph = |kind: u32, flags: u32, offset: usize, filesz: usize| {
        bytes[ph..ph + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
        bytes[ph + 8..ph + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 16..ph + 24].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 24..ph + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 32..ph + 40].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 40..ph + 48].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes());
        ph += 56;
    };
    put_ph(elf::PT_LOAD, elf::PF_R, 0, text_off);
    put_ph(elf::PT_LOAD, elf::PF_R | elf::PF_X, text_off, 16);
    bytes[rodata_off..rodata_off + 16].copy_from_slice(b"const-table-byte");
    bytes[text_off..text_off + 16].copy_from_slice(&[0x90; 16]);
    bytes[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    let mut sh = shoff;
    let mut put_sh = |name: u32, kind: u32, flags: u64, offset: usize, size: usize| {
        bytes[sh..sh + 4].copy_from_slice(&name.to_le_bytes());
        bytes[sh + 4..sh + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[sh + 8..sh + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[sh + 16..sh + 24].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[sh + 24..sh + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[sh + 32..sh + 40].copy_from_slice(&(size as u64).to_le_bytes());
        sh += 64;
    };
    put_sh(0, 0, 0, 0, 0);
    put_sh(
        1,
        elf::SHT_PROGBITS,
        (elf::SHF_ALLOC | elf::SHF_EXECINSTR) as u64,
        text_off,
        16,
    );
    put_sh(7, elf::SHT_PROGBITS, elf::SHF_ALLOC as u64, rodata_off, 16);
    put_sh(15, elf::SHT_STRTAB, 0, shstr_off, shstr.len());
    bytes
}

fn rx_shape_proof(dir: &Path, name: &str, bytes: &[u8]) -> RxSegmentProof {
    rx_shape_facts(dir, name, bytes).rx_segment_proof
}

fn rx_shape_facts(dir: &Path, name: &str, bytes: &[u8]) -> p11scope_manifest::elf::RawScanElfFacts {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap();
    assert_eq!(facts.abi, ElfAbi::Lp64);
    assert!(facts.exports.is_empty());
    facts
}

/// Stripped RELRO shape: no sections; the `PT_GNU_RELRO` header sits
/// inside the executable LOAD (`relro_in_rx`) or in its own read-only
/// LOAD. Relocated-then-read-only bytes are data by definition.
fn rx_relro_elf(relro_in_rx: bool) -> Vec<u8> {
    let phoff = 64usize;
    let phnum = if relro_in_rx { 2 } else { 3 };
    let text_off = phoff + phnum * 56;
    let relro_off = text_off + 16;
    let len = relro_off + 16;
    let mut bytes = vec![0u8; len];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut ph = phoff;
    let mut put_ph = |kind: u32, flags: u32, offset: usize, filesz: usize| {
        bytes[ph..ph + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
        bytes[ph + 8..ph + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 16..ph + 24].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 24..ph + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[ph + 32..ph + 40].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 40..ph + 48].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes());
        ph += 56;
    };
    if relro_in_rx {
        put_ph(elf::PT_LOAD, elf::PF_R | elf::PF_X, 0, relro_off + 16);
    } else {
        put_ph(elf::PT_LOAD, elf::PF_R | elf::PF_X, 0, relro_off);
        put_ph(elf::PT_LOAD, elf::PF_R, relro_off, 16);
    }
    put_ph(elf::PT_GNU_RELRO, elf::PF_R, relro_off, 16);
    bytes[text_off..text_off + 16].copy_from_slice(&[0x90; 16]);
    bytes
}

/// Unknown shape: a section table whose allocated entries all point
/// outside the file, with no data-naming program header to fall back
/// on. Nothing was evaluated, so nothing is proven.
fn rx_garbage_sections_elf() -> Vec<u8> {
    let phoff = 64usize;
    let text_off = phoff + 56;
    let shstr_off = text_off + 16;
    let shoff = shstr_off + 8;
    let mut bytes = vec![0u8; shoff + 4 * 64];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
    bytes[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&4u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&3u16.to_le_bytes());
    bytes[phoff..phoff + 4].copy_from_slice(&elf::PT_LOAD.to_le_bytes());
    bytes[phoff + 4..phoff + 8].copy_from_slice(&(elf::PF_R | elf::PF_X).to_le_bytes());
    bytes[phoff + 32..phoff + 40].copy_from_slice(&(text_off as u64 + 16).to_le_bytes());
    bytes[phoff + 40..phoff + 48].copy_from_slice(&(text_off as u64 + 16).to_le_bytes());
    bytes[phoff + 48..phoff + 56].copy_from_slice(&1u64.to_le_bytes());
    bytes[text_off..text_off + 16].copy_from_slice(&[0x90; 16]);
    let past_end = bytes.len() as u64 + 0x1000;
    let mut sh = shoff;
    let mut put_sh = |flags: u64, offset: u64, size: u64| {
        bytes[sh + 4..sh + 8].copy_from_slice(&elf::SHT_PROGBITS.to_le_bytes());
        bytes[sh + 8..sh + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[sh + 16..sh + 24].copy_from_slice(&offset.to_le_bytes());
        bytes[sh + 24..sh + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[sh + 32..sh + 40].copy_from_slice(&size.to_le_bytes());
        sh += 64;
    };
    put_sh(0, 0, 0);
    put_sh(elf::SHF_ALLOC as u64, past_end, 16);
    put_sh(
        (elf::SHF_ALLOC | elf::SHF_EXECINSTR) as u64,
        past_end + 16,
        16,
    );
    bytes[sh + 4..sh + 8].copy_from_slice(&elf::SHT_STRTAB.to_le_bytes());
    bytes[sh + 16..sh + 24].copy_from_slice(&(shstr_off as u64).to_le_bytes());
    bytes[sh + 24..sh + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
    bytes[sh + 32..sh + 40].copy_from_slice(&8u64.to_le_bytes());
    bytes
}

#[test]
fn executable_segment_holding_rodata_is_detected() {
    use RxSegmentProof::{CodeOnly, HoldsData, Unproven};
    let d = tmp("elf-rx-data-shapes");
    // ARM link shape: `.rodata` merged into the executable LOAD.
    assert_eq!(
        rx_shape_proof(&d, "arm-shape.so", &rx_shape_elf(true, true)),
        HoldsData,
        "a .rodata section inside RX file bytes must report unscanned data"
    );
    // x86-64 separate-code shape: `.rodata` in its own read-only LOAD.
    assert_eq!(
        rx_shape_proof(&d, "x86-shape.so", &rx_shape_elf(false, true)),
        CodeOnly,
        "pure-code RX must not report unscanned data"
    );
    // Stripped ARM shape: no sections, but the NOTE header inside the
    // executable LOAD proves data there from loader truth.
    assert_eq!(
        rx_shape_proof(&d, "arm-stripped.so", &rx_shape_elf(true, false)),
        HoldsData,
        "a NOTE header inside RX file bytes must report unscanned data"
    );
    // Stripped x86 shape: NOTE rides the read-only LOAD instead, and
    // no section truth exists — unproven, never verified absence.
    assert_eq!(
        rx_shape_proof(&d, "x86-stripped.so", &rx_shape_elf(false, false)),
        Unproven,
        "sectionless RX with no data header inside must fail closed"
    );
    // Stripped RELRO shape: relocated-then-read-only bytes inside the
    // executable LOAD are data by definition.
    assert_eq!(
        rx_shape_proof(&d, "relro-in-rx.so", &rx_relro_elf(true)),
        HoldsData,
        "a RELRO header inside RX file bytes must report unscanned data"
    );
    // Stripped RELRO-outside shape: nothing names the RX contents —
    // unproven, never verified absence.
    assert_eq!(
        rx_shape_proof(&d, "relro-outside-rx.so", &rx_relro_elf(false)),
        Unproven,
        "sectionless RX with RELRO elsewhere must fail closed"
    );
    // Unknown shape: allocated section headers all point outside the
    // file, with no data-header fallback — nothing was evaluated.
    assert_eq!(
        rx_shape_proof(&d, "garbage-sections.so", &rx_garbage_sections_elf()),
        Unproven,
        "unevaluated RX contents must fail closed"
    );
    // Touch-at-start shape: `.rodata` ends exactly where the
    // executable LOAD begins — touching is not overlapping.
    assert_eq!(
        rx_shape_proof(&d, "touching.so", &rodata_touching_rx_elf()),
        CodeOnly,
        "a .rodata section merely touching RX must not report unscanned data"
    );
    // Header-only file (the scan-fixture shape): no segments at all,
    // so vacuously no RX bytes to leave unscanned.
    let mut header = vec![0u8; 64];
    header[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    header[16..18].copy_from_slice(&3u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    assert_eq!(
        rx_shape_proof(&d, "header-only.so", &header),
        CodeOnly,
        "a file with no program headers holds no RX data"
    );
}

#[test]
fn executable_segment_detector_agrees_with_a_toolchain_layout() {
    let d = tmp("elf-rx-data-toolchain");
    let so = cc_so(
        &d,
        "const-table",
        "const unsigned long const_table[4] = { 2, 40, 1, 3 };\n\\
         unsigned long read_table(void) { return const_table[1]; }\n",
    );
    let bytes = std::fs::read(&so).unwrap();
    let object = object::File::parse(&*bytes).unwrap();
    // The LOAD covering `.rodata`, from the toolchain's own tables.
    let rodata = object
        .sections()
        .find(|section| section.name() == Ok(".rodata"))
        .map(|section| section.file_range().unwrap());
    let (load_flags, rodata_in_rx) = match rodata {
        Some((start, len)) => {
            let mut found = None;
            for segment in object.segments() {
                let (offset, size) = segment.file_range();
                if offset <= start && start + len <= offset + size {
                    found = Some(segment.permissions().executable());
                    break;
                }
            }
            (found, found == Some(true))
        }
        None => (None, false),
    };
    assert!(
        load_flags.is_some() || rodata.is_none(),
        "the toolchain .rodata must sit in a LOAD when present"
    );
    let path = d.join("layout.so");
    std::fs::write(&path, &bytes).unwrap();
    let file = p11scope_manifest::identity::open_object(&path).unwrap();
    let facts = read_raw_scan_facts_bounded(&file, &[], u64::MAX).unwrap();
    let expected = if rodata_in_rx {
        RxSegmentProof::HoldsData
    } else {
        RxSegmentProof::CodeOnly
    };
    assert_eq!(
        facts.rx_segment_proof, expected,
        "the detector must agree with the toolchain layout (rodata {rodata:?} in RX: {rodata_in_rx})"
    );
    // Forcing the rodata LOAD executable must report RX data on any host.
    if let Some((start, len)) = rodata {
        let mut patched = bytes.clone();
        let e_phoff = le_u64(&patched, 0x20) as usize;
        let e_phentsize = le_u16(&patched, 0x36) as usize;
        let e_phnum = le_u16(&patched, 0x38) as usize;
        let mut forced = false;
        for index in 0..e_phnum {
            let base = e_phoff + index * e_phentsize;
            let p_type = u32::from_le_bytes(patched[base..base + 4].try_into().unwrap());
            if p_type != elf::PT_LOAD {
                continue;
            }
            let p_offset = le_u64(&patched, base + 8);
            let p_filesz = le_u64(&patched, base + 32);
            if p_offset <= start && start + len <= p_offset + p_filesz {
                let flags = u32::from_le_bytes(patched[base + 4..base + 8].try_into().unwrap());
                patched[base + 4..base + 8].copy_from_slice(&(flags | elf::PF_X).to_le_bytes());
                forced = true;
            }
        }
        assert!(forced, "a LOAD must cover .rodata");
        let forced_path = d.join("layout-rx.so");
        std::fs::write(&forced_path, &patched).unwrap();
        let forced_file = p11scope_manifest::identity::open_object(&forced_path).unwrap();
        let forced_facts = read_raw_scan_facts_bounded(&forced_file, &[], u64::MAX).unwrap();
        assert_eq!(
            forced_facts.rx_segment_proof,
            RxSegmentProof::HoldsData,
            "an RX-forced .rodata LOAD must report unscanned data"
        );
    }
}

/// Overwrite one ELF64 section header field set in `bytes` (index
/// into the file's own section table; `None` leaves a field).
fn patch_section(
    bytes: &mut [u8],
    index: usize,
    flags: Option<u64>,
    offset: Option<u64>,
    size: Option<u64>,
) {
    let shoff = le_u64(bytes, 0x28) as usize;
    let shentsize = usize::from(le_u16(bytes, 0x3a));
    let base = shoff + index * shentsize;
    if let Some(flags) = flags {
        bytes[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
    }
    if let Some(offset) = offset {
        bytes[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
    }
    if let Some(size) = size {
        bytes[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
    }
}

/// Overwrite one ELF64 program header's file range in `bytes`.
fn patch_program(bytes: &mut [u8], index: usize, offset: u64, filesz: u64) {
    let phoff = le_u64(bytes, 0x20) as usize;
    let phentsize = usize::from(le_u16(bytes, 0x36));
    let base = phoff + index * phentsize;
    bytes[base + 8..base + 16].copy_from_slice(&offset.to_le_bytes());
    bytes[base + 32..base + 40].copy_from_slice(&filesz.to_le_bytes());
}

/// Overwrite one ELF64 program header's type in `bytes`.
fn patch_program_type(bytes: &mut [u8], index: usize, kind: u32) {
    let phoff = le_u64(bytes, 0x20) as usize;
    let phentsize = usize::from(le_u16(bytes, 0x36));
    let base = phoff + index * phentsize;
    bytes[base..base + 4].copy_from_slice(&kind.to_le_bytes());
}

/// Overwrite one ELF64 program header's virtual address in `bytes`.
fn patch_program_vaddr(bytes: &mut [u8], index: usize, vaddr: u64) {
    let phoff = le_u64(bytes, 0x20) as usize;
    let phentsize = usize::from(le_u16(bytes, 0x36));
    let base = phoff + index * phentsize;
    bytes[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
}

/// Overwrite one ELF64 section header's virtual address in `bytes`.
fn patch_section_addr(bytes: &mut [u8], index: usize, addr: u64) {
    let shoff = le_u64(bytes, 0x28) as usize;
    let shentsize = usize::from(le_u16(bytes, 0x3a));
    let base = shoff + index * shentsize;
    bytes[base + 16..base + 24].copy_from_slice(&addr.to_le_bytes());
}

#[test]
fn executable_segment_unevaluated_rx_fails_closed() {
    use RxSegmentProof::{CodeOnly, Unproven};
    let d = tmp("elf-rx-never-evaluated");
    // Shape (a): allocated sections exist, but only outside the
    // executable LOAD (the `.text` header below is moved out to the
    // read-only LOAD's bytes, so no evaluated section overlaps RX).
    // Nothing about the RX bytes was evaluated: unproven, never
    // code-only. (Deallocating `.text` in place no longer models
    // this: described non-code bytes in RX are positive data now,
    // pinned by `rx_hidden_nonalloc_data_in_rx_is_detected`.
    // Fixture adaptation ruling requested in the fix11 report; the
    // asserts are byte-identical to fix9.)
    let mut outside_only = rx_shape_elf(false, true);
    // 248 is the builder's rodata offset: inside the read-only LOAD,
    // outside the executable one.
    patch_section(&mut outside_only, 1, None, Some(248), None);
    assert_eq!(
        rx_shape_proof(&d, "outside-only.so", &outside_only),
        Unproven,
        "sections evaluated only outside RX must not prove code-only RX"
    );
    // Shape (b): valid `.text` in RX beside a corrupt section whose
    // claimed interval overlaps RX but runs past the end of the
    // file. Those RX bytes were never evaluated: unproven, even
    // beside valid code.
    let mut corrupt_beside_text = rx_shape_elf(false, true);
    let len = corrupt_beside_text.len() as u64;
    patch_section(&mut corrupt_beside_text, 2, None, Some(0), Some(len + 1));
    assert_eq!(
        rx_shape_proof(&d, "corrupt-beside-text.so", &corrupt_beside_text),
        Unproven,
        "a corrupt RX-overlapping section must poison code-only beside valid .text"
    );
    // Shape (b2): the same corruption overflowing the address space
    // instead of merely running past EOF — still an unreadable
    // RX-overlapping claim, still unproven.
    let mut overflow_beside_text = rx_shape_elf(false, true);
    patch_section(&mut overflow_beside_text, 2, None, Some(1), Some(u64::MAX));
    assert_eq!(
        rx_shape_proof(&d, "overflow-beside-text.so", &overflow_beside_text),
        Unproven,
        "an overflowed RX-overlapping section range must poison code-only"
    );
    // Control: corruption outside RX does not poison — the valid
    // `.text` still proves the executable bytes.
    let mut corrupt_outside_rx = rx_shape_elf(false, true);
    let len = corrupt_outside_rx.len() as u64;
    patch_section(&mut corrupt_outside_rx, 2, None, None, Some(len));
    assert_eq!(
        rx_shape_proof(&d, "corrupt-outside-rx.so", &corrupt_outside_rx),
        CodeOnly,
        "a corrupt section with no RX overlap must not poison valid .text"
    );
    // Shape (b3): no sections at fault — a data-naming NOTE header
    // claims RX bytes it cannot back (out-of-extent). Same class as
    // the corrupt section: unproven beside valid `.text`.
    let mut corrupt_note = rx_shape_elf(false, true);
    let len = corrupt_note.len() as u64;
    patch_program(&mut corrupt_note, 2, 0, len + 100);
    assert_eq!(
        rx_shape_proof(&d, "corrupt-note.so", &corrupt_note),
        Unproven,
        "a corrupt RX-overlapping data header must poison code-only"
    );
}

#[test]
fn rx_segment_proof_fold_and_gap_truth_table() {
    use RxSegmentProof::{CodeOnly, HoldsData, Unevaluated, Unproven};
    // All sixteen fold cells. Data seen on either side counts;
    // either evaluated side unproven withholds code-only; a
    // never-read side is silence (identity), never a verdict.
    assert_eq!(HoldsData.combine(HoldsData), HoldsData);
    assert_eq!(HoldsData.combine(Unproven), HoldsData);
    assert_eq!(HoldsData.combine(CodeOnly), HoldsData);
    assert_eq!(HoldsData.combine(Unevaluated), HoldsData);
    assert_eq!(Unproven.combine(HoldsData), HoldsData);
    assert_eq!(Unproven.combine(Unproven), Unproven);
    assert_eq!(Unproven.combine(CodeOnly), Unproven);
    assert_eq!(Unproven.combine(Unevaluated), Unproven);
    assert_eq!(CodeOnly.combine(HoldsData), HoldsData);
    assert_eq!(CodeOnly.combine(Unproven), Unproven);
    assert_eq!(CodeOnly.combine(CodeOnly), CodeOnly);
    assert_eq!(CodeOnly.combine(Unevaluated), CodeOnly);
    assert_eq!(Unevaluated.combine(HoldsData), HoldsData);
    assert_eq!(Unevaluated.combine(Unproven), Unproven);
    assert_eq!(Unevaluated.combine(CodeOnly), CodeOnly);
    assert_eq!(Unevaluated.combine(Unevaluated), Unevaluated);
    // Only proven code-only bytes skip the gap row.
    assert!(!CodeOnly.needs_rx_gap());
    assert!(HoldsData.needs_rx_gap());
    assert!(Unproven.needs_rx_gap());
    assert!(Unevaluated.needs_rx_gap());
}

/// Hidden data in RX: the ARM-merged `.rodata` with `SHF_ALLOC`
/// cleared and the RX-resident NOTE header nulled (valid ranges, no
/// data-typed header left — the loader still maps and runs the
/// file). Described non-code bytes in RX are data, however flagged:
/// positive evidence, never code-only.
#[test]
fn rx_hidden_nonalloc_data_in_rx_is_detected() {
    use RxSegmentProof::HoldsData;
    let d = tmp("elf-rx-hidden-data");
    let mut hidden = rx_shape_elf(true, true);
    patch_section(&mut hidden, 2, Some(0), None, None);
    patch_program_type(&mut hidden, 1, elf::PT_NULL);
    assert_eq!(
        rx_shape_proof(&d, "hidden-rodata.so", &hidden),
        HoldsData,
        "deallocated but described data in RX must report unscanned data"
    );
}

/// Corrupt section placed by address: valid `.text` in RX beside a
/// section whose file range runs past EOF (no file overlap with RX)
/// but whose virtual extent sits inside the executable LOAD. The
/// loader maps by program header, so those RX bytes are unevaluated:
/// unproven, even with unrelated valid sections.
#[test]
fn rx_vaddr_placed_corrupt_section_poisons() {
    use RxSegmentProof::Unproven;
    let d = tmp("elf-rx-vaddr-corrupt");
    let mut vaddr_corrupt = rx_shape_elf(false, true);
    let len = vaddr_corrupt.len() as u64;
    patch_section(&mut vaddr_corrupt, 2, None, Some(len + 100), None);
    patch_section_addr(&mut vaddr_corrupt, 2, 0);
    assert_eq!(
        rx_shape_proof(&d, "vaddr-corrupt.so", &vaddr_corrupt),
        Unproven,
        "a corrupt section addressed inside RX must poison beside valid .text"
    );
}

/// A data-naming header whose file range overflows the address space
/// claims unreadable RX bytes: unproven, never code-only. (The arm
/// predates the test; the RED side is a mutant deleting the poison
/// line — see the fix10 report.)
#[test]
fn rx_overflowed_data_header_range_poisons() {
    use RxSegmentProof::Unproven;
    let d = tmp("elf-rx-overflow-header");
    let mut overflow = rx_shape_elf(false, true);
    patch_program(&mut overflow, 2, 1, u64::MAX);
    assert_eq!(
        rx_shape_proof(&d, "overflow-note.so", &overflow),
        Unproven,
        "an overflowed RX-overlapping data header range must poison code-only"
    );
}

/// Corrupt non-data headers touching RX: readability is checked
/// before the data-type filter, so an unreadable claim overlapping
/// RX poisons whatever the type says — by file range or by virtual
/// extent. A valid non-data header never poisons.
#[test]
fn rx_corrupt_nondata_header_poisons() {
    use RxSegmentProof::{CodeOnly, Unproven};
    let d = tmp("elf-rx-nondata-header");
    let mut file_corrupt = rx_shape_elf(false, true);
    let len = file_corrupt.len() as u64;
    patch_program_type(&mut file_corrupt, 2, elf::PT_NULL);
    patch_program(&mut file_corrupt, 2, 0, len + 100);
    assert_eq!(
        rx_shape_proof(&d, "null-file-corrupt.so", &file_corrupt),
        Unproven,
        "a corrupt non-data header overlapping RX bytes must poison"
    );
    let mut vaddr_corrupt = rx_shape_elf(false, true);
    let len = vaddr_corrupt.len() as u64;
    patch_program_type(&mut vaddr_corrupt, 2, elf::PT_NULL);
    patch_program(&mut vaddr_corrupt, 2, len + 100, 16);
    patch_program_vaddr(&mut vaddr_corrupt, 2, 0);
    assert_eq!(
        rx_shape_proof(&d, "null-vaddr-corrupt.so", &vaddr_corrupt),
        Unproven,
        "a corrupt non-data header addressed inside RX must poison"
    );
    let mut valid = rx_shape_elf(false, true);
    patch_program_type(&mut valid, 2, elf::PT_NULL);
    assert_eq!(
        rx_shape_proof(&d, "null-valid.so", &valid),
        CodeOnly,
        "a valid non-data header must not poison valid .text"
    );
}

/// ELF carrying table-shaped bytes where structural metadata cannot
/// see them: version (2, 40) plus 68 pointers into `.text`
/// addresses. `in_text` embeds the table inside the executable
/// section (the provider-shaped case: real code bytes and table
/// bytes share `.text`); otherwise the table sits in a large
/// undescribed run past a small evaluated `.text` (linker-padding
/// trust).
fn structural_trust_elf(in_text: bool) -> Vec<u8> {
    let text_len: usize = if in_text { 640 } else { 64 };
    let table_off: usize = if in_text { 120 } else { 184 };
    let mut table = vec![0u8; 552];
    table[0] = 2;
    table[1] = 40;
    for i in 0..68usize {
        let addr = 120u64 + ((i * 8) % text_len) as u64;
        let slot = 8 + i * 8;
        table[slot..slot + 8].copy_from_slice(&addr.to_le_bytes());
    }
    // The RX LOAD covers exactly the trusted bytes (`.text`, plus
    // the undescribed table run in the padding shape); the string
    // table and section headers sit beyond it, as in real links, so
    // no described non-code range overlaps RX.
    let filesz = (120 + text_len).max(table_off + table.len());
    let shstr_off = filesz;
    let shstr = b"\0.text\0.shstrtab\0";
    let shoff = (shstr_off + shstr.len()).next_multiple_of(8);
    let mut bytes = vec![0u8; shoff + 3 * 64];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16] = 3;
    bytes[18] = 62;
    bytes[24..32].copy_from_slice(&1u64.to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    bytes[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&56u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0u64.to_le_bytes());
    bytes[88..96].copy_from_slice(&0u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(filesz as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(filesz as u64).to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[table_off..table_off + table.len()].copy_from_slice(&table);
    bytes[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    let mut put_sh = |index: usize, name: u32, flags: u64, offset: usize, size: usize| {
        let sh = shoff + index * 64;
        bytes[sh..sh + 4].copy_from_slice(&name.to_le_bytes());
        bytes[sh + 4..sh + 8].copy_from_slice(&1u32.to_le_bytes());
        bytes[sh + 8..sh + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[sh + 16..sh + 24].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[sh + 24..sh + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[sh + 32..sh + 40].copy_from_slice(&(size as u64).to_le_bytes());
    };
    put_sh(1, 1, 0x6, 120, text_len);
    put_sh(2, 7, 0x0, shstr_off, shstr.len());
    bytes[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
    bytes[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
    bytes[0x3e..0x40].copy_from_slice(&2u16.to_le_bytes());
    bytes
}

/// Accepted structural trust (controller ruling 12-16): a table
/// placed inside an executable section or in linker padding is
/// trusted as code and is not scanned. Both shapes below carry a
/// version-(2, 40) 68-pointer table in unscanned RX bytes and both
/// yield `CodeOnly` — pinning the acceptance so a later change of
/// this verdict is deliberate, never incidental.
#[test]
fn rx_accepted_structural_trust_case_is_code_only() {
    use RxSegmentProof::CodeOnly;
    let d = tmp("elf-rx-structural-trust");
    assert_eq!(
        rx_shape_proof(&d, "table-in-text.so", &structural_trust_elf(true)),
        CodeOnly,
        "table bytes inside .text are trusted as code (accepted)"
    );
    assert_eq!(
        rx_shape_proof(&d, "table-in-padding.so", &structural_trust_elf(false)),
        CodeOnly,
        "table bytes in undescribed RX padding are trusted as fill (accepted)"
    );
}

/// Both-flags code cover: an executable-flagged section that is not
/// allocated is described non-code, not code — its RX bytes are
/// data, never trusted, never merely unproven.
#[test]
fn rx_nonalloc_exec_section_in_rx_is_data() {
    use RxSegmentProof::HoldsData;
    let d = tmp("elf-rx-nonalloc-exec");
    let mut shape = rx_shape_elf(false, true);
    patch_section(&mut shape, 1, Some(0x4), None, None);
    assert_eq!(
        rx_shape_proof(&d, "nonalloc-exec.so", &shape),
        HoldsData,
        "executable-flagged but unallocated RX bytes must report unscanned data"
    );
}

/// Overflowed section range placed by address only: the claimed file
/// range overflows and starts past every executable byte (no file
/// overlap), but the virtual extent sits inside RX — unproven.
#[test]
fn rx_overflowed_section_range_with_vaddr_only_overlap_poisons() {
    use RxSegmentProof::Unproven;
    let d = tmp("elf-rx-section-overflow-vaddr");
    let mut shape = rx_shape_elf(false, true);
    let len = shape.len() as u64;
    patch_section(&mut shape, 2, None, Some(len + 100), Some(u64::MAX));
    patch_section_addr(&mut shape, 2, 0);
    assert_eq!(
        rx_shape_proof(&d, "section-overflow-vaddr.so", &shape),
        Unproven,
        "an overflowed section range addressed inside RX must poison"
    );
}

/// Overflowed non-data header range placed by address only: same
/// shape through a nulled header — unproven.
#[test]
fn rx_overflowed_header_range_with_vaddr_only_overlap_poisons() {
    use RxSegmentProof::Unproven;
    let d = tmp("elf-rx-header-overflow-vaddr");
    let mut shape = rx_shape_elf(false, true);
    let len = shape.len() as u64;
    patch_program_type(&mut shape, 2, elf::PT_NULL);
    patch_program(&mut shape, 2, len + 100, u64::MAX);
    patch_program_vaddr(&mut shape, 2, 0);
    assert_eq!(
        rx_shape_proof(&d, "header-overflow-vaddr.so", &shape),
        Unproven,
        "an overflowed header range addressed inside RX must poison"
    );
}

/// SFrame is unwinding data (the `.sframe` section's program-header
/// face): a valid range overlapping RX proves unscanned data, never
/// code-only — even with valid `.text` and no section describing it.
#[test]
fn rx_sframe_header_in_rx_is_data() {
    use RxSegmentProof::HoldsData;
    let d = tmp("elf-rx-sframe");
    let mut shape = rx_shape_elf(false, true);
    patch_program_type(&mut shape, 2, elf::PT_GNU_SFRAME);
    patch_program(&mut shape, 2, 0, 16);
    assert_eq!(
        rx_shape_proof(&d, "sframe-in-rx.so", &shape),
        HoldsData,
        "a valid SFrame range overlapping RX must report unscanned data"
    );
}

/// ARM exception index is unwinding data (the `EH_FRAME` analog on
/// the lane arch): same rule as SFrame.
#[test]
fn rx_arm_exidx_header_in_rx_is_data() {
    use RxSegmentProof::HoldsData;
    let d = tmp("elf-rx-exidx");
    let mut shape = rx_shape_elf(false, true);
    patch_program_type(&mut shape, 2, elf::PT_ARM_EXIDX);
    patch_program(&mut shape, 2, 0, 16);
    assert_eq!(
        rx_shape_proof(&d, "exidx-in-rx.so", &shape),
        HoldsData,
        "a valid ARM exidx range overlapping RX must report unscanned data"
    );
}

/// Valid non-data headers never poison or hold, even overlapping RX:
/// a null header's range is meaningless, so valid `.text` still
/// proves code-only beside it.
#[test]
fn rx_valid_null_header_in_rx_never_poisons() {
    use RxSegmentProof::CodeOnly;
    let d = tmp("elf-rx-null-in-rx");
    let mut shape = rx_shape_elf(false, true);
    patch_program_type(&mut shape, 2, elf::PT_NULL);
    patch_program(&mut shape, 2, 0, 16);
    assert_eq!(
        rx_shape_proof(&d, "null-in-rx.so", &shape),
        CodeOnly,
        "a valid null header overlapping RX must not disturb code-only"
    );
}

/// The detector names the claims that proved `HoldsData`: adjacent
/// section and header ranges merge into one sorted, disjoint list the
/// scan examines. Code-only shapes carry no ranges.
#[test]
fn rx_data_ranges_name_the_holds_data_claims() {
    let d = tmp("elf-rx-data-ranges");
    let facts = rx_shape_facts(&d, "ranges.so", &rx_shape_elf(true, true));
    assert_eq!(facts.rx_segment_proof, RxSegmentProof::HoldsData);
    // `.rodata` [0xc0, 0xd0) plus the adjacent NOTE header
    // [0xd0, 0xe0) merge into one range.
    assert_eq!(facts.rx_data_ranges, vec![(0xc0, 0xe0)]);
    let clean = rx_shape_facts(&d, "clean.so", &rx_shape_elf(false, true));
    assert_eq!(clean.rx_segment_proof, RxSegmentProof::CodeOnly);
    assert!(
        clean.rx_data_ranges.is_empty(),
        "code-only shapes carry no ranges: {:?}",
        clean.rx_data_ranges
    );
    // Overlapping claims merge: stretch `.rodata` over the note.
    let mut overlap = rx_shape_elf(true, true);
    patch_section(&mut overlap, 2, None, Some(0xc8), Some(0x10));
    let facts = rx_shape_facts(&d, "overlap.so", &overlap);
    assert_eq!(facts.rx_segment_proof, RxSegmentProof::HoldsData);
    assert_eq!(facts.rx_data_ranges, vec![(0xc8, 0xe0)]);
}

/// Examinable ranges are offered only when every other executable
/// byte is structurally proven: an unreadable RX claim (section or
/// data header; by file range or by virtual extent) beside readable
/// described data, or a sectionless file whose executable bytes no
/// section evaluated, keeps the verdict but carries no ranges, so the
/// scan files the gap instead of exonerating the unread claim.
#[test]
fn rx_data_ranges_are_withheld_beside_unproven_rx_bytes() {
    let d = tmp("elf-rx-ranges-withheld");
    // Healthy control: the held shape offers its merged range.
    let facts = rx_shape_facts(&d, "held.so", &rx_shape_elf(true, true));
    assert_eq!(facts.rx_segment_proof, RxSegmentProof::HoldsData);
    assert_eq!(facts.rx_data_ranges, vec![(0xc0, 0xe0)]);
    let len = rx_shape_elf(true, true).len() as u64;
    // Section poison by file range: `.rodata` runs past EOF over RX;
    // the NOTE header still holds.
    let mut section_file = rx_shape_elf(true, true);
    patch_section(&mut section_file, 2, None, Some(0), Some(len + 1));
    // Section poison by virtual extent: `.rodata` file range past EOF,
    // address inside the executable LOAD.
    let mut section_vaddr = rx_shape_elf(true, true);
    patch_section(&mut section_vaddr, 2, None, Some(len + 0x100), Some(16));
    patch_section_addr(&mut section_vaddr, 2, 0xc0);
    // Header poison by file range: the NOTE runs past EOF over RX;
    // `.rodata` still holds.
    let mut header_file = rx_shape_elf(true, true);
    patch_program(&mut header_file, 1, 0, len + 100);
    // Header poison by virtual extent: the NOTE file range past EOF,
    // its address (0xd0) inside the executable LOAD.
    let mut header_vaddr = rx_shape_elf(true, true);
    patch_program(&mut header_vaddr, 1, len + 0x100, 16);
    for (name, shape) in [
        ("section-file.so", section_file),
        ("section-vaddr.so", section_vaddr),
        ("header-file.so", header_file),
        ("header-vaddr.so", header_vaddr),
        // Sectionless: the NOTE header holds, but no section evaluated
        // the other executable bytes.
        ("sectionless.so", rx_shape_elf(true, false)),
        ("sectionless-relro.so", rx_relro_elf(true)),
    ] {
        let facts = rx_shape_facts(&d, name, &shape);
        assert_eq!(
            facts.rx_segment_proof,
            RxSegmentProof::HoldsData,
            "{name}: the readable claim still holds data"
        );
        assert!(
            facts.rx_data_ranges.is_empty(),
            "{name}: unproven RX bytes beside held data offer no examinable ranges: {:?}",
            facts.rx_data_ranges
        );
    }
}
