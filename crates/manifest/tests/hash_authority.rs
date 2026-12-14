//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hash-authority decoys: malformed hash tables must never bound the
//! runtime extent behind an authoritative negative.
use object::elf;
use p11scope_manifest::identity::{
    inspect_file_with_reader_bounded, inspect_scattered_with_reader,
};
use std::path::{Path, PathBuf};
use std::process::Command;

fn plain_reader() -> impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize> {
    |file, bytes, offset| {
        use std::os::unix::fs::FileExt as _;
        file.read_at(bytes, offset)
    }
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cc_so_with(dir: &Path, name: &str, source: &str, extra: &[&str]) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("{name}.so"));
    std::fs::write(&c, source).unwrap();
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&c)
        .args(extra)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn section_table(bytes: &[u8]) -> (usize, usize, usize) {
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4], 2, "fixture must be ELF64");
    (
        le_u64(bytes, 0x28).try_into().unwrap(),
        usize::from(le_u16(bytes, 0x3A)),
        usize::from(le_u16(bytes, 0x3C)),
    )
}

fn section_index(bytes: &[u8], kind: u32) -> Option<usize> {
    let (start, size, count) = section_table(bytes);
    (0..count).find(|index| {
        let header = start + index * size;
        le_u32(bytes, header + 4) == kind
    })
}

/// `(header offset, file offset, file size, link)` of one section.
fn section_entry(bytes: &[u8], index: usize) -> (usize, u64, u64, u32) {
    let (start, size, _) = section_table(bytes);
    let at = start + index * size;
    (
        at,
        le_u64(bytes, at + 24),
        le_u64(bytes, at + 32),
        le_u32(bytes, at + 40),
    )
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// Whether the loader resolves `name` in the file at `path`.
fn loader_resolves(path: &Path, name: &str) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = std::ffi::CString::new(name).unwrap();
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

fn provider_source() -> &'static str {
    "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n\
     unsigned long NSC_GetFunctionList(void **p){(void)p;return 0;}\n"
}

/// Many exports, so hash tables carry live chains well past any
/// lowered count the decoys below patch in.
fn many_source() -> String {
    let mut source = String::from(provider_source());
    for n in 0..60 {
        source.push_str(&format!(
            "unsigned long dummy_export_{n:03}(void){{return {n};}}\n"
        ));
    }
    source
}

/// The highest-index defined global's name: a high-index real
/// export (the last entries can be section symbols, which the
/// loader never resolves by name).
fn last_dynsym_name(bytes: &[u8]) -> String {
    let dynsym = section_index(bytes, elf::SHT_DYNSYM).expect("a dynsym section");
    let (_, sym_off, sym_size, link) = section_entry(bytes, dynsym);
    let count = sym_size as usize / 24;
    assert!(count > 2, "the decoy needs symbols past index 1");
    let (_, str_off, _, _) = section_entry(bytes, link as usize);
    for index in (1..count).rev() {
        let at = sym_off as usize + index * 24;
        let info = bytes[at + 4];
        let shndx = u16::from_le_bytes(bytes[at + 6..at + 8].try_into().unwrap());
        let bind = info >> 4;
        if (bind == 1 || bind == 2) && shndx != 0 && shndx < 0xff00 {
            let name_off = le_u32(bytes, at) as usize;
            if name_off == 0 {
                continue;
            }
            let str_base = str_off as usize + name_off;
            let name_end = bytes[str_base..]
                .iter()
                .position(|byte| *byte == 0)
                .map(|len| str_base + len)
                .unwrap();
            assert!(index >= 2, "the export must sit past the truncated span");
            return std::str::from_utf8(&bytes[str_base..name_end])
                .unwrap()
                .to_string();
        }
    }
    panic!("no defined global past index 1");
}

/// A SysV fixture with `nchain` lowered to 2 and the section
/// table truncated to two entries: the loader still resolves
/// through the live higher chains. Returns the decoy path and a
/// high-index export name.
fn sysv_decoy(dir: &Path) -> (PathBuf, String) {
    let provider = cc_so_with(dir, "provider", &many_source(), &["-Wl,--hash-style=sysv"]);
    let original = std::fs::read(&provider).unwrap();
    let hash = section_index(&original, elf::SHT_HASH).expect("a SysV hash section");
    let (_, hash_off, _, _) = section_entry(&original, hash);
    let nchain = le_u32(&original, hash_off as usize + 4);
    assert!(nchain > 2, "the decoy needs live chains past 2");
    let dynsym = section_index(&original, elf::SHT_DYNSYM).expect("a dynsym section");
    let (entry, _, _, _) = section_entry(&original, dynsym);
    let last_name = last_dynsym_name(&original);
    let mut decoy = original.clone();
    decoy[hash_off as usize + 4..hash_off as usize + 8].copy_from_slice(&2u32.to_le_bytes());
    put64(&mut decoy, entry + 32, 48);
    let path = dir.join("decoy-sysv.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        loader_resolves(&path, &last_name),
        "the loader resolves past the lowered nchain"
    );
    (path, last_name)
}

/// A lowered SysV `nchain` over live higher chains doubts: the hash
/// span no longer proves the runtime extent. Bare `nchain` would
/// bound the runtime at 2 and clear the blind walk authoritatively.
#[test]
fn sysv_lowered_nchain_doubts_while_the_loader_resolves() {
    let d = tmp("elf-hash-sysv-decoy");
    let (path, last_name) = sysv_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &[last_name.as_str()]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "the truncated section walk is blind"
    );
    assert!(
        !bounded.exports_authoritative,
        "a lowered nchain over live chains doubts"
    );
}

/// The same decoy through the ranged proof: the fetched tables
/// doubt exactly like the contiguous bytes.
#[test]
fn sysv_lowered_nchain_doubts_through_the_ranged_proof() {
    let d = tmp("elf-hash-sysv-ranged");
    let (path, last_name) = sysv_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &[last_name.as_str()], file_len)
            .unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "the ranged walk is blind past the truncation"
    );
    assert!(
        !bounded.exports_authoritative,
        "the ranged proof doubts the lowered nchain"
    );
}

/// A both-hash fixture with the SysV `nchain` lowered to 2 and
/// the section table truncated: the GNU table stays intact with
/// live higher symbols.
fn both_decoy(dir: &Path) -> (PathBuf, String) {
    let provider = cc_so_with(dir, "provider", &many_source(), &["-Wl,--hash-style=both"]);
    let original = std::fs::read(&provider).unwrap();
    assert!(
        section_index(&original, elf::SHT_HASH).is_some(),
        "the fixture carries SysV"
    );
    assert!(
        section_index(&original, elf::SHT_GNU_HASH).is_some(),
        "the fixture carries GNU"
    );
    let hash = section_index(&original, elf::SHT_HASH).unwrap();
    let (_, hash_off, _, _) = section_entry(&original, hash);
    let dynsym = section_index(&original, elf::SHT_DYNSYM).expect("a dynsym section");
    let (entry, _, _, _) = section_entry(&original, dynsym);
    let last_name = last_dynsym_name(&original);
    let mut decoy = original.clone();
    decoy[hash_off as usize + 4..hash_off as usize + 8].copy_from_slice(&2u32.to_le_bytes());
    put64(&mut decoy, entry + 32, 48);
    let path = dir.join("decoy-both.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        loader_resolves(&path, &last_name),
        "the loader resolves through the intact GNU table"
    );
    (path, last_name)
}

/// With both hash styles present, a patched SysV table never bounds
/// the intact GNU table: the extent is the largest proven one.
#[test]
fn both_hash_sysv_patched_doubts_through_the_gnu_table() {
    let d = tmp("elf-hash-both-decoy");
    let (path, last_name) = both_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &[last_name.as_str()]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "the truncated section walk is blind"
    );
    assert!(
        !bounded.exports_authoritative,
        "SysV-alone would clear this miss; the GNU extent doubts"
    );
}

/// The same decoy through the ranged proof.
#[test]
fn both_hash_sysv_patched_doubts_through_the_ranged_proof() {
    let d = tmp("elf-hash-both-ranged");
    let (path, last_name) = both_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &[last_name.as_str()], file_len)
            .unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "the ranged walk is blind past the truncation"
    );
    assert!(
        !bounded.exports_authoritative,
        "the ranged proof doubts through the GNU extent"
    );
}

/// A GNU fixture with the section table truncated to the first
/// bucket's run: the loader still resolves later-bucket symbols.
fn gnu_decoy(dir: &Path) -> (PathBuf, String) {
    let provider = cc_so_with(dir, "provider", &many_source(), &["-Wl,--hash-style=gnu"]);
    let original = std::fs::read(&provider).unwrap();
    let gnu_hash = section_index(&original, elf::SHT_GNU_HASH).expect("a GNU hash section");
    let (_, gnu_off, _, _) = section_entry(&original, gnu_hash);
    let base = gnu_off as usize;
    let nbuckets = le_u32(&original, base);
    let symoffset = le_u32(&original, base + 4);
    let bloom_size = le_u32(&original, base + 8);
    assert!(
        nbuckets >= 2,
        "the decoy needs several buckets, found {nbuckets}"
    );
    // The first run's end: walk the chain from symoffset to the
    // first low-bit word, exactly as a first-run counter would.
    let chain_off = base + 16 + bloom_size as usize * 8 + nbuckets as usize * 4;
    let mut first_end = symoffset as usize;
    loop {
        let word = le_u32(&original, chain_off + (first_end - symoffset as usize) * 4);
        first_end += 1;
        if word & 1 == 1 {
            break;
        }
    }
    let dynsym = section_index(&original, elf::SHT_DYNSYM).expect("a dynsym section");
    let (entry, _, sym_size, _) = section_entry(&original, dynsym);
    let count = sym_size as usize / 24;
    assert!(
        first_end < count,
        "the first run must end before the table (end {first_end}, count {count})"
    );
    let last_name = last_dynsym_name(&original);
    let mut decoy = original.clone();
    put64(&mut decoy, entry + 32, first_end as u64 * 24);
    let path = dir.join("decoy-gnu.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        loader_resolves(&path, &last_name),
        "the loader resolves the later-bucket symbol {last_name}"
    );
    (path, last_name)
}

/// A section table covering only the first GNU bucket's run doubts
/// while the loader resolves a later-bucket symbol.
#[test]
fn gnu_first_run_section_doubts_while_the_loader_resolves() {
    let d = tmp("elf-hash-gnu-decoy");
    let (path, last_name) = gnu_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &[last_name.as_str()]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "the first-run section walk is blind to {last_name}"
    );
    assert!(
        !bounded.exports_authoritative,
        "a first-run count would clear this miss; the full extent doubts"
    );
}

/// The same decoy through the ranged proof.
#[test]
fn gnu_first_run_section_doubts_through_the_ranged_proof() {
    let d = tmp("elf-hash-gnu-ranged");
    let (path, last_name) = gnu_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &[last_name.as_str()], file_len)
            .unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "the ranged walk is blind past the first run"
    );
    assert!(
        !bounded.exports_authoritative,
        "the ranged proof doubts the first-run truncation"
    );
}
