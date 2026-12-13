//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scattered (ranged) inspections: tables past the prefix retention
//! prove from positioned reads instead of refusing.
use p11scope_manifest::elf::MAX_BOUNDED_PROOF_BYTES;
use p11scope_manifest::identity::{
    IdentityKind, inspect_file_with_reader_bounded, inspect_scattered_with_reader, open_object,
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
/// empties the section view for the decoy twin.
fn write_scattered(dir: &Path, name: &str, dynamic: bool, dynsym_size: u64) -> PathBuf {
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
    let strtab = b"\0C_GetFunctionList\0printf\0";
    assert_eq!(strtab.len(), 26);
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
        entry(80, 0, 0); // DT_NULL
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
    file.write_at(strtab, STR_OFF).unwrap();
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
    let path = write_scattered(&d, "libpast.so", true, 72);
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
    let path = write_scattered(&d, "libdecoy.so", true, 0);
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
fn scattered_static_layout_proves_its_negative() {
    let d = tmpdir("scattered-static");
    let path = write_scattered(&d, "libstatic.so", false, 0);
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
