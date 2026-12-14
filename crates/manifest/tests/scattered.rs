//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scattered (ranged) inspections: tables past the prefix retention
//! prove from positioned reads instead of refusing.
use p11scope_manifest::elf::{
    MAX_BOUNDED_PROOF_BYTES, is_gate_refusal_reason, needed_libraries, read_export_facts,
    read_export_facts_bounded, read_raw_scan_facts_bounded,
};
use p11scope_manifest::identity::{
    IdentityKind, ProofGapReason, inspect_file_with_reader_bounded, inspect_scattered_with_reader,
    open_object, proof_gap_reason,
};
use std::cell::Cell;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

const WANTED: &[&str] = &["C_GetFunctionList"];
const VBASE: u64 = 0x400_000;
const CODE_OFF: u64 = 0x1000;
const DYN_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x1000;
const DYN_LEN: u64 = 128;
const SH_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x2000;
const SYM_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x3000;
const STR_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x3100;
const HASH_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x3200;
const FILE_LEN: u64 = MAX_BOUNDED_PROOF_BYTES + 0x4000;

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A sparse shared object in the libLLVM shape: headers up front, the
/// dynamic segment, section table, symbol/string tables and hash all
/// past the prefix retention. `dynamic` drops the `PT_DYNAMIC`
/// segment (and its section) for the static twin; `dynsym_size`
/// empties the section view for the decoy twin; `with_needed` adds a
/// `DT_NEEDED` entry for `libdep.so`.
fn write_scattered(
    dir: &Path,
    name: &str,
    dynamic: bool,
    dynsym_size: u64,
    with_needed: bool,
) -> PathBuf {
    let va = |off: u64| VBASE + off;
    let mut head = vec![0u8; 64 + 4 * 56];
    head[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut head, 16, 3); // ET_DYN
    put16(&mut head, 18, 62); // x86-64
    put32(&mut head, 20, 1);
    put64(&mut head, 32, 64); // phoff
    put64(&mut head, 40, SH_OFF);
    put16(&mut head, 52, 64); // ehsize
    put16(&mut head, 54, 56); // phentsize
    put16(&mut head, 56, if dynamic { 4 } else { 3 });
    put16(&mut head, 58, 64); // shentsize
    put16(&mut head, 60, if dynamic { 5 } else { 4 });
    // Two loads: headers and code execute, the far tables are
    // writable data (the loader refuses a dynamic segment that is
    // not writable, and an object without a stack note).
    put32(&mut head, 64, 1);
    put32(&mut head, 68, 5);
    put64(&mut head, 72, 0);
    put64(&mut head, 80, VBASE);
    put64(&mut head, 88, VBASE);
    put64(&mut head, 96, 0x2000);
    put64(&mut head, 104, 0x2000);
    put64(&mut head, 112, 0x1000);
    put32(&mut head, 120, 1);
    put32(&mut head, 124, 6);
    put64(&mut head, 128, MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 136, va(MAX_BOUNDED_PROOF_BYTES));
    put64(&mut head, 144, va(MAX_BOUNDED_PROOF_BYTES));
    put64(&mut head, 152, FILE_LEN - MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 160, FILE_LEN - MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 168, 0x1000);
    let gnu_stack = if dynamic {
        put32(&mut head, 176, 2); // PT_DYNAMIC
        put32(&mut head, 180, 6);
        put64(&mut head, 184, DYN_OFF);
        put64(&mut head, 192, va(DYN_OFF));
        put64(&mut head, 200, va(DYN_OFF));
        put64(&mut head, 208, DYN_LEN);
        put64(&mut head, 216, DYN_LEN);
        put64(&mut head, 224, 8);
        232
    } else {
        176
    };
    put32(&mut head, gnu_stack, 0x6474_e551); // PT_GNU_STACK
    put32(&mut head, gnu_stack + 4, 6);
    put64(&mut head, gnu_stack + 48, 0x10);
    let mut strtab = b"\0C_GetFunctionList\0printf\0".to_vec();
    assert_eq!(strtab.len(), 26);
    let needed_at = strtab.len() as u64;
    if with_needed {
        assert!(dynamic, "DT_NEEDED needs the dynamic segment");
        strtab.extend_from_slice(b"libdep.so\0");
    }
    let mut sections = vec![0u8; 5 * 64];
    let section =
        |sections: &mut [u8], index: usize, stype: u32, off: u64, size: u64, link: u32| {
            let at = index * 64;
            put32(sections, at + 4, stype);
            put64(sections, at + 16, va(off));
            put64(sections, at + 24, off);
            put64(sections, at + 32, size);
            put32(sections, at + 40, link);
        };
    section(&mut sections, 1, 11, SYM_OFF, dynsym_size, 2); // DYNSYM
    put32(&mut sections, 64 + 44, 1); // one local (the null symbol)
    put64(&mut sections, 64 + 56, 24); // entsize
    section(&mut sections, 2, 3, STR_OFF, strtab.len() as u64, 0); // STRTAB
    section(&mut sections, 3, 5, HASH_OFF, 24, 1); // HASH
    if dynamic {
        section(&mut sections, 4, 6, DYN_OFF, DYN_LEN, 2); // DYNAMIC
        put64(&mut sections, 4 * 64 + 56, 16);
    }
    let shnum = if dynamic { 5 } else { 4 };
    let mut dynamic_bytes = vec![0u8; DYN_LEN as usize];
    if dynamic {
        let mut entry = |at: usize, tag: i64, value: u64| {
            dynamic_bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            dynamic_bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        };
        entry(0, 6, va(SYM_OFF)); // DT_SYMTAB
        entry(16, 5, va(STR_OFF)); // DT_STRTAB
        entry(32, 10, strtab.len() as u64); // DT_STRSZ
        entry(48, 4, va(HASH_OFF)); // DT_HASH
        entry(64, 11, 24); // DT_SYMENT
        let mut null_at = 80;
        if with_needed {
            entry(80, 1, needed_at); // DT_NEEDED
            null_at = 96;
        }
        entry(null_at, 0, 0); // DT_NULL
    }
    let mut dynsym = vec![0u8; 72];
    // Null, one defined function, one undefined reference.
    dynsym[24..28].copy_from_slice(&1u32.to_le_bytes());
    dynsym[28] = 0x12;
    dynsym[30..32].copy_from_slice(&1u16.to_le_bytes());
    dynsym[32..40].copy_from_slice(&va(CODE_OFF).to_le_bytes());
    dynsym[40..48].copy_from_slice(&1u64.to_le_bytes());
    dynsym[48..52].copy_from_slice(&19u32.to_le_bytes());
    dynsym[52] = 0x10;
    // SysV hash: one bucket, three chains.
    let mut hash = vec![0u8; 24];
    put32(&mut hash, 0, 1);
    put32(&mut hash, 4, 3);
    put32(&mut hash, 8, 1);
    put32(&mut hash, 16, 2);
    let path = dir.join(name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.set_len(FILE_LEN).unwrap();
    file.write_at(&head, 0).unwrap();
    file.write_at(&[0xC3], CODE_OFF).unwrap();
    if dynamic {
        file.write_at(&dynamic_bytes, DYN_OFF).unwrap();
    }
    file.write_at(&sections[..shnum * 64], SH_OFF).unwrap();
    file.write_at(&dynsym, SYM_OFF).unwrap();
    file.write_at(&strtab, STR_OFF).unwrap();
    file.write_at(&hash, HASH_OFF).unwrap();
    path
}

/// Whether the loader resolves `C_GetFunctionList` in the fixture.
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

/// Whether the loader maps the fixture at all.
fn loads(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: a private fixture path, closed before return.
    unsafe {
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            return false;
        }
        libc::dlclose(handle);
        true
    }
}

#[test]
fn scattered_layout_proves_exports_past_the_retention() {
    let d = tmpdir("scattered-past-retention");
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    assert!(still_exports(&path), "the loader resolves the export");
    let file = open_object(&path).unwrap();
    let total = Cell::new(0u64);
    let past = Cell::new(0u64);
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| {
            let read = file.read_at(bytes, offset)?;
            total.set(total.get() + read as u64);
            if offset >= MAX_BOUNDED_PROOF_BYTES {
                past.set(past.get() + read as u64);
            }
            Ok(read)
        },
        WANTED,
    )
    .unwrap();
    assert!(bounded.scattered, "the scattered pass proved it");
    assert!(bounded.exports_authoritative);
    assert!(!bounded.grew);
    assert_eq!(
        bounded.inspected.exports,
        [("C_GetFunctionList".to_string(), CODE_OFF)]
    );
    assert_eq!(bounded.inspected.identity.kind, IdentityKind::Unavailable);
    let note = bounded.inspected.identity.note.as_deref().unwrap();
    assert!(
        note.contains("scattered proof"),
        "identity gap named: {note}"
    );
    assert_eq!(bounded.partial_reason(), None);
    // The pass went past the retention, but only for the tables: a
    // few hundred bytes, never a second copy of the file.
    assert!(past.get() > 0, "the proof read past the retention");
    assert!(
        past.get() < 64 * 1024,
        "past-retention reads stay tiny: {}",
        past.get()
    );
    assert!(
        total.get() < MAX_BOUNDED_PROOF_BYTES + 64 * 1024,
        "no second copy: {}",
        total.get()
    );
}

#[test]
fn scattered_decoy_dynsym_doubts_while_the_loader_exports() {
    let d = tmpdir("scattered-decoy");
    let path = write_scattered(&d, "libdecoy.so", true, 0, false);
    assert!(still_exports(&path), "the loader still resolves");
    let file = open_object(&path).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(bounded.scattered);
    assert!(bounded.inspected.exports.is_empty());
    assert!(
        !bounded.exports_authoritative,
        "an emptied section table over a live runtime table doubts"
    );
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("disagree"),
        "the gap names the disagreement: {reason}"
    );
}

#[test]
fn scattered_lowered_nchain_doubts_past_the_retention() {
    use std::io::{Seek as _, Write as _};
    let d = tmpdir("scattered-hash-decoy");
    let path = write_scattered(&d, "libhashdecoy.so", true, 72, false);
    // Lower nchain 3 -> 1 and truncate the section table to one
    // entry: bare nchain would bound the runtime at one symbol and
    // clear the blind walk, while the loader still resolves through
    // the live chains.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(std::io::SeekFrom::Start(HASH_OFF + 4)).unwrap();
    file.write_all(&1u32.to_le_bytes()).unwrap();
    file.seek(std::io::SeekFrom::Start(SH_OFF + 64 + 32))
        .unwrap();
    file.write_all(&24u64.to_le_bytes()).unwrap();
    drop(file);
    assert!(still_exports(&path), "the loader still resolves");
    let file = open_object(&path).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(bounded.scattered, "the scattered pass ran");
    assert!(bounded.inspected.exports.is_empty());
    assert!(
        !bounded.exports_authoritative,
        "a lowered nchain past the retention doubts"
    );
}

#[test]
fn scattered_static_layout_proves_its_negative() {
    let d = tmpdir("scattered-static");
    let path = write_scattered(&d, "libstatic.so", false, 0, false);
    assert!(!loads(&path), "the loader cannot use the static twin");
    let file = open_object(&path).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(bounded.scattered);
    assert!(bounded.inspected.exports.is_empty());
    assert!(
        bounded.exports_authoritative,
        "no dynamic segment means no dynamic exports by construction"
    );
}

#[test]
fn scattered_grown_file_refuses_as_torn() {
    let d = tmpdir("scattered-torn");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    let grown = Cell::new(false);
    // Deterministic growth: the first read extends the same inode, so
    // the fetch pin (taken before any read) mismatches at the first
    // check — the length alone proves the race, no timing involved.
    let error = inspect_scattered_with_reader(
        &file,
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            if !grown.get() {
                grown.set(true);
                file.set_len(50 * 1024 * 1024 * 1024).unwrap();
            }
            file.read_at(bytes, offset)
        },
        WANTED,
        16 * 1024,
    )
    .unwrap_err();
    assert!(
        error.contains("file changed during read"),
        "torn reads refuse by name: {error}"
    );
}

/// An over-cap prefix rewritten mid-read refuses as torn: the first
/// chunk retains the provider tables, then the head becomes a valid
/// non-provider ELF, and the closing pin — which runs before the
/// over-cap return too — refuses the mixed proof input by name
/// instead of proving exports from dead bytes.
#[test]
fn overcap_prefix_rewritten_mid_read_refuses_as_torn() {
    let d = tmpdir("overcap-rewritten");
    let build = |name: &str, source: &str| {
        let src = d.join(format!("{name}.c"));
        std::fs::write(&src, source).unwrap();
        let so = d.join(format!("{name}.so"));
        let ok = Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success();
        assert!(ok, "gcc failed for {name}");
        std::fs::read(&so).unwrap()
    };
    let provider = build(
        "provider",
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    );
    let plain = build("plain", "unsigned long nothing_here(void){return 1;}\n");
    let path = d.join("grown.so");
    std::fs::write(&path, &provider).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(MAX_BOUNDED_PROOF_BYTES + 1024).unwrap();
    let rewritten = Cell::new(false);
    let error = inspect_file_with_reader_bounded(
        &file,
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            // The bounds probe reads small headers up front; the
            // rewrite lands once the capped read reaches the second
            // megabyte chunk, so the retained first chunk holds the
            // provider tables the file no longer contains.
            if !rewritten.get() && offset >= 1024 * 1024 {
                rewritten.set(true);
                file.write_at(&plain, 0).unwrap();
            }
            file.read_at(bytes, offset)
        },
        WANTED,
    )
    .unwrap_err();
    assert!(rewritten.get(), "the rewrite landed mid-read");
    assert!(
        error.contains("file changed during read"),
        "torn reads refuse by name: {error}"
    );
}

/// Growth that settles keeps its prefix proof: the file extends
/// once mid-sweep, the closing pin trips, the retained head
/// re-validates byte for byte against the now-stable file, and the
/// prefix stands with `grew` set — the sectionless tables still
/// doubt, but the head itself is proven intact.
#[test]
fn overcap_growth_then_settled_keeps_prefix_proof() {
    let d = tmpdir("overcap-settled");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let path = d.join("sectionless-settling.so");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let original_len = file.metadata().unwrap().len();
    let grown = Cell::new(false);
    // The capped sweep reads offset zero with a megabyte buffer
    // once; the re-validation re-reads it once more. Two visits
    // prove the pin tripped mid-sweep and the head re-validated —
    // growth before the sweep would show one.
    let head_reads = Cell::new(0u32);
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            // Past the bounds probe (its reads end within the
            // original file): the capped sweep's first megabyte
            // buffer trips the pin once, then the file sits still
            // for the re-validation and the scattered pass.
            if offset == 0 && bytes.len() >= 1024 * 1024 {
                head_reads.set(head_reads.get() + 1);
            }
            if !grown.get() && offset.saturating_add(bytes.len() as u64) > original_len {
                grown.set(true);
                file.set_len(50 * 1024 * 1024 * 1024).unwrap();
            }
            file.read_at(bytes, offset)
        },
        WANTED,
    )
    .unwrap();
    assert!(grown.get(), "the growth landed mid-sweep");
    assert_eq!(
        head_reads.get(),
        2,
        "the sweep and its re-validation both read the head"
    );
    assert!(bounded.grew, "the settled growth keeps its marker");
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("prefix proof only:"),
        "the prefix story stands: {reason}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::ScatteredDoubt),
        "the settled scattered pass doubts the missing sections: {reason}"
    );
}

/// Growth that never settles refuses as torn: the file extends on
/// every read, so the retained head has no stable generation to
/// re-validate against — not even an intact head proves from a
/// file that will not sit still.
#[test]
fn overcap_perpetual_growth_refuses_as_torn() {
    let d = tmpdir("overcap-perpetual");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let path = d.join("perpetual.so");
    std::fs::write(&path, std::fs::read(&so).unwrap()).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let next_len = Cell::new(50 * 1024 * 1024 * 1024);
    let error = inspect_file_with_reader_bounded(
        &file,
        |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
            // Every read extends: the head bytes stay intact (pure
            // extension), but no two pins ever agree.
            file.set_len(next_len.get()).unwrap();
            next_len.set(next_len.get() + 1024 * 1024 * 1024);
            file.read_at(bytes, offset)
        },
        WANTED,
    )
    .unwrap_err();
    assert!(
        error.contains("file changed during read"),
        "perpetual motion refuses by name: {error}"
    );
}

/// A grown sectionless file doubts: the prefix parses but cannot
/// establish exports without sections, and the scattered mirror
/// doubts too — the loader resolves dynamic symbols without
/// sections, so the miss cannot clear as a negative (a stripped
/// provider must file a gap, never a silent negative). Pins the
/// parsed-but-unproven dispatch: without it no attempt is named.
#[test]
fn scattered_grown_sectionless_file_doubts_without_sections() {
    let d = tmpdir("scattered-grown-sectionless");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let grown = d.join("sectionless-grown.so");
    std::fs::write(&grown, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&grown)
        .unwrap()
        .set_len(FILE_LEN)
        .unwrap();
    let file = open_object(&grown).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(
        !bounded.scattered,
        "the examined-but-unproven prefix stands"
    );
    assert!(!bounded.exports_authoritative);
    let attempt = bounded
        .scattered_attempt
        .as_ref()
        .expect("the parsed-but-unproven arm names its scattered attempt");
    assert!(
        attempt.starts_with("scattered proof only:"),
        "the attempt carries the scattered verdict: {attempt}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::ScatteredDoubt),
        "a sectionless dynamic file files scattered doubt"
    );
}

#[test]
fn export_facts_prove_past_the_retention_without_mapping() {
    let d = tmpdir("scattered-export-facts");
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    let file = open_object(&path).unwrap();
    // Both the unreserved and the reserved queries prove from the
    // fetched tables; the charge is moved bytes, not the file.
    for facts in [
        read_export_facts(&file, WANTED).unwrap(),
        read_export_facts_bounded(&file, WANTED, u64::MAX).unwrap(),
    ] {
        assert_eq!(
            facts.1,
            [("C_GetFunctionList".to_string(), CODE_OFF)],
            "exports prove past the retention"
        );
        assert!(
            facts.2 < 64 * 1024,
            "the charge is moved tables, not the file: {}",
            facts.2
        );
    }
    // The decoy twin refuses instead of clearing as a negative.
    let path = write_scattered(&d, "libdecoy.so", true, 0, false);
    let file = open_object(&path).unwrap();
    let error = read_export_facts(&file, WANTED).unwrap_err();
    assert!(error.contains("disagree"), "decoys refuse by name: {error}");
}

#[test]
fn needed_libraries_prove_past_the_retention() {
    let d = tmpdir("scattered-needed");
    // No dlopen control here: the loader would fail the missing
    // `libdep.so`, which is exactly why the parse must name it.
    let path = write_scattered(&d, "libneeded.so", true, 72, true);
    let file = open_object(&path).unwrap();
    assert_eq!(needed_libraries(&file).unwrap(), ["libdep.so"]);
    // The decoy twin names nothing without agreement.
    let path = write_scattered(&d, "libdecoy.so", true, 0, true);
    let file = open_object(&path).unwrap();
    let error = needed_libraries(&file).unwrap_err();
    assert!(
        error.contains("needed libraries are unproven"),
        "decoy needs refuse by name: {error}"
    );
}

#[test]
fn raw_scan_facts_decline_past_tables_with_a_cacheable_gap() {
    let d = tmpdir("scattered-raw-scan-decline");
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    let file = open_object(&path).unwrap();
    // Tables past the retention: the anchors cannot prove, so the
    // scan declines with a gate-family refusal the scan caches per
    // file identity — a named gap, never a silent skip or a crash.
    let error = read_raw_scan_facts_bounded(&file, WANTED, u64::MAX).unwrap_err();
    assert!(
        error.starts_with("ELF tables are past the "),
        "the decline names the retention: {error}"
    );
    assert!(
        is_gate_refusal_reason(&error),
        "the scan caches the decline: {error}"
    );
}

#[test]
fn sparse_two_gig_provider_proves_without_following_stat() {
    let d = tmpdir("scattered-two-gig");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "#include <string.h>\nunsigned long C_GetFunctionList(void **p){return strlen((const char *)p);}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    // A small provider in a huge sparse file: every query must prove
    // from the small tables, never retain by the stat length (a
    // stat-sized retention dies under the RED's address-space cap).
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    file.set_len(2 * 1024 * 1024 * 1024).unwrap();
    let (abi, exports, charged) = read_export_facts(&file, WANTED).unwrap();
    assert_eq!(abi, p11scope_manifest::elf::ElfAbi::Lp64);
    assert!(
        exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
        "exports prove: {exports:?}"
    );
    assert!(charged < 1024 * 1024, "charge is tables: {charged}");
    let needed = needed_libraries(&file).unwrap();
    assert!(needed.iter().any(|name| name == "libc.so.6"), "{needed:?}");
    // Small tables in a huge file parse complete from the prefix.
    let facts = read_raw_scan_facts_bounded(&file, WANTED, u64::MAX).unwrap();
    assert!(
        facts
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetFunctionList"),
        "prefix-complete facts parse: {:?}",
        facts.exports
    );
}

/// The first defined dynamic symbol's name field, so the witness
/// test can make exactly one name unreadable.
fn first_defined_name_field(bytes: &[u8]) -> usize {
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    for index in 0..shnum {
        let entry = &bytes[shoff + index * 64..shoff + (index + 1) * 64];
        if u32::from_le_bytes(entry[4..8].try_into().unwrap()) != 11 {
            continue;
        }
        let off = u64::from_le_bytes(entry[24..32].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(entry[32..40].try_into().unwrap()) as usize;
        for symbol in 0..size / 24 {
            let shndx = u16::from_le_bytes(
                bytes[off + symbol * 24 + 6..off + symbol * 24 + 8]
                    .try_into()
                    .unwrap(),
            );
            if shndx != 0 && shndx < 0xff00 {
                return off + symbol * 24;
            }
        }
    }
    panic!("the provider defines a dynamic symbol");
}

/// Every gap name classifies from real proof output: a reworded
/// reason breaks here instead of silently misfiling its gaps.
#[test]
fn proof_gap_names_classify_from_real_proof_output() {
    let d = tmpdir("scattered-gap-names");
    // Past the retention with unestablished tables.
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    // A sectionless file (the prefix cannot establish exports
    // without sections), already past the retention and stable for
    // the capped sweep, then growing through the scattered fetch:
    // the sweep's pin matches (no re-validation runs), the
    // scattered pin tears on the moving size, and the prefix story
    // — tables past the retention unestablished — stands. Growth
    // starts on the fetch's first low re-read after the sweep and
    // never stops, so wherever the fetch pins, the tear lands
    // deterministically, all sparse.
    use std::cell::Cell;
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let grown = d.join("sectionless-growing.so");
    std::fs::write(&grown, &bytes).unwrap();
    // Read-write: the growing reader extends the same inode mid-read.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&grown)
        .unwrap();
    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
    let swept = Cell::new(0u64);
    let next_len = Cell::new(51 * 1024 * 1024 * 1024);
    let reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        let end = offset.saturating_add(bytes.len() as u64);
        if end <= 1024 * 1024 && swept.get() > 64 * 1024 * 1024 {
            file.set_len(next_len.get()).unwrap();
            next_len.set(next_len.get() + 1024 * 1024 * 1024);
        }
        swept.set(swept.get().max(end));
        file.read_at(bytes, offset)
    };
    let bounded = inspect_file_with_reader_bounded(&file, reader, WANTED).unwrap();
    assert!(
        next_len.get() > 51 * 1024 * 1024 * 1024,
        "the growth landed during the scattered fetch"
    );
    assert!(
        !bounded.grew,
        "nothing moved during the capped sweep itself"
    );
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("changed during read"),
        "the attempt tears: {reason}"
    );
    assert_eq!(
        proof_gap_reason(&format!("identify failed: {reason}")),
        ProofGapReason::PastRetention,
        "growing files file past-retention gaps: {reason}"
    );
    assert_eq!(bounded.gap_reason(), Some(ProofGapReason::PastRetention));
    // Disagreeing views doubt.
    let path = write_scattered(&d, "libdecoy.so", true, 0, false);
    let file = open_object(&path).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    let reason = bounded.partial_reason().unwrap();
    assert_eq!(
        proof_gap_reason(&reason),
        ProofGapReason::ScatteredDoubt,
        "decoys file scattered-doubt gaps: {reason}"
    );
    // A grown in-retention decoy: the prefix parses (valid tables
    // within the retention) but the views disagree, so the Ok arm
    // stands its prefix with a disagreement attempt. The front names
    // past-retention; only the attempt-first rule files scattered
    // doubt — a front-match classifier misfiles this case.
    let mut bytes = std::fs::read(&so).unwrap();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let shentsize = u16::from_le_bytes(bytes[62..64].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let mut dynsym = None;
    for index in 0..shnum {
        let at = shoff + index * shentsize;
        if u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == 11 {
            dynsym = Some(at);
            break;
        }
    }
    let at = dynsym.expect("the fixture links a dynsym section");
    bytes[at + 32..at + 40].copy_from_slice(&0u64.to_le_bytes());
    let grown_decoy = d.join("decoy-grown.so");
    std::fs::write(&grown_decoy, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&grown_decoy)
        .unwrap()
        .set_len(FILE_LEN)
        .unwrap();
    let file = open_object(&grown_decoy).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.starts_with("prefix proof only:"),
        "the standing prefix fronts the joined reason: {reason}"
    );
    assert_eq!(
        proof_gap_reason(&format!("identify failed: {reason}")),
        ProofGapReason::ScatteredDoubt,
        "grown in-retention decoys file scattered doubt from the attempt: {reason}"
    );
    assert_eq!(bounded.gap_reason(), Some(ProofGapReason::ScatteredDoubt));
    // An unreadable name faults the witness (the export still drops
    // out, so the miss cannot clear).
    let mut bytes = std::fs::read(&so).unwrap();
    let field = first_defined_name_field(&bytes);
    bytes[field..field + 4].copy_from_slice(&0x00ff_ffff_u32.to_le_bytes());
    let faulted = d.join("faulted.so");
    std::fs::write(&faulted, &bytes).unwrap();
    let file = open_object(&faulted).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(bounded.inspected.witness_fault);
    let reason = bounded.partial_reason().unwrap();
    assert_eq!(
        proof_gap_reason(&reason),
        ProofGapReason::WitnessFault,
        "faulted walks file witness gaps: {reason}"
    );
    // A grown faulted walk faults its scattered attempt too: the
    // witness fault names the gap, never the retention.
    let grown_faulted = d.join("faulted-grown.so");
    std::fs::write(&grown_faulted, &bytes).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&grown_faulted)
        .unwrap()
        .set_len(FILE_LEN)
        .unwrap();
    let file = open_object(&grown_faulted).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert_eq!(
        proof_gap_reason(&reason),
        ProofGapReason::WitnessFault,
        "grown faulted walks file witness gaps: {reason}"
    );
    // Refusals file refused gaps.
    let mut magic = vec![0u8; 128];
    magic[..4].copy_from_slice(b"\x7fELF");
    let refused = d.join("magic-only");
    std::fs::write(&refused, &magic).unwrap();
    let file = open_object(&refused).unwrap();
    let error = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap_err();
    assert_eq!(
        proof_gap_reason(&format!("identify failed: {error}")),
        ProofGapReason::Refused,
        "refusals file refused gaps: {error}"
    );
    // Authoritative proofs file nothing.
    let path = write_scattered(&d, "libpast.so", true, 72, false);
    let file = open_object(&path).unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        WANTED,
    )
    .unwrap();
    assert!(bounded.exports_authoritative);
    assert_eq!(bounded.gap_reason(), None);
}

#[test]
fn fifo_facts_refuse_without_reading() {
    use std::os::unix::ffi::OsStrExt as _;
    let d = tmpdir("scattered-fifo");
    let path = d.join("stream");
    let _ = std::fs::remove_file(&path);
    // SAFETY: mkfifo on a private path; checked before use.
    assert_eq!(
        unsafe {
            libc::mkfifo(
                std::ffi::CString::new(path.as_os_str().as_bytes())
                    .unwrap()
                    .as_ptr(),
                0o600,
            )
        },
        0
    );
    // RDWR opens without a writer present; positioned reads fail.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    read_export_facts(&file, WANTED).unwrap_err();
    needed_libraries(&file).unwrap_err();
    read_raw_scan_facts_bounded(&file, WANTED, u64::MAX).unwrap_err();
}
