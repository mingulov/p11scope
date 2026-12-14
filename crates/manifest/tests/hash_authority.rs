//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hash-authority decoys: malformed hash tables must never bound the
//! runtime extent behind an authoritative negative, and valid hash
//! tables must prove the providers they describe.
use object::elf;
use p11scope_manifest::elf::{read_export_facts, read_raw_scan_facts_bounded};
use p11scope_manifest::identity::{
    ProofGapReason, inspect_file_with_reader_bounded, inspect_scattered_with_reader,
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

/// A GNU fixture whose buckets all head at `symoffset` with the
/// section truncated to the chain start: the empty-chain exception
/// must not count `symoffset`, because the loader reads the chain
/// words past the section end and resolves through them. Returns the
/// decoy path and a high-index export name.
fn gnu_empty_chain_decoy(dir: &Path) -> (PathBuf, String) {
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
    let dynsym = section_index(&original, elf::SHT_DYNSYM).expect("a dynsym section");
    let (entry, _, sym_size, _) = section_entry(&original, dynsym);
    let count = sym_size as usize / 24;
    assert!(
        count as u32 > symoffset + 1,
        "the decoy needs hashed symbols past the head"
    );
    let buckets_off = base + 16 + bloom_size as usize * 8;
    let chain_off = buckets_off + nbuckets as usize * 4;
    let last_name = last_dynsym_name(&original);
    let mut decoy = original.clone();
    // Every bucket heads at symoffset, and the chain runs continuous
    // to the last symbol (low bits cleared but the final word's), so
    // the loader resolves every name through the headed chain while
    // the section claims the chain region is empty.
    for bucket in 0..nbuckets as usize {
        decoy[buckets_off + bucket * 4..buckets_off + bucket * 4 + 4]
            .copy_from_slice(&symoffset.to_le_bytes());
    }
    for index in symoffset as usize..count {
        let at = chain_off + (index - symoffset as usize) * 4;
        let mut word = le_u32(&decoy, at);
        if index + 1 == count {
            word |= 1;
        } else {
            word &= !1;
        }
        decoy[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    // Truncate only the section headers: the bytes stay loadable.
    let gnu_entry = section_entry(&original, gnu_hash).0;
    put64(&mut decoy, gnu_entry + 32, (chain_off - base) as u64);
    put64(&mut decoy, entry + 32, symoffset as u64 * 24);
    let path = dir.join("decoy-gnu-empty-chain.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        loader_resolves(&path, &last_name),
        "the loader resolves {last_name} past the truncated sections"
    );
    (path, last_name)
}

/// A headed-but-truncated GNU chain doubts: the loader reads chain
/// words past the section end, so the section-sized count would clear
/// a miss the loader resolves.
#[test]
fn gnu_headed_truncated_chain_doubts_while_the_loader_resolves() {
    let d = tmp("elf-hash-gnu-empty-decoy");
    let (path, last_name) = gnu_empty_chain_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &[last_name.as_str()]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "the truncated section walk is blind to {last_name}"
    );
    assert!(
        !bounded.exports_authoritative,
        "a headed chain past the section end doubts"
    );
}

/// The same decoy through the ranged proof.
#[test]
fn gnu_headed_truncated_chain_doubts_through_the_ranged_proof() {
    let d = tmp("elf-hash-gnu-empty-ranged");
    let (path, last_name) = gnu_empty_chain_decoy(&d);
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
        "the ranged proof doubts the headed truncated chain"
    );
}

/// The same decoy through the whole-file export facts: an unproven
/// miss refuses instead of clearing as an empty answer.
#[test]
fn gnu_headed_truncated_chain_refuses_through_read_export_facts() {
    let d = tmp("elf-hash-gnu-empty-facts");
    let (path, last_name) = gnu_empty_chain_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let error = read_export_facts(&file, &[last_name.as_str()]).unwrap_err();
    assert!(
        error.contains("unproven"),
        "the whole path refuses the unproven miss: {error}"
    );
}

/// A SysV fixture with every bucket zeroed: structurally terminating
/// (count 0 fits any section) but blind — the loader resolves
/// nothing through it while the section walk still finds the names.
fn blind_sysv_decoy(dir: &Path) -> (PathBuf, String) {
    let provider = cc_so_with(dir, "provider", &many_source(), &["-Wl,--hash-style=sysv"]);
    let original = std::fs::read(&provider).unwrap();
    let hash = section_index(&original, elf::SHT_HASH).expect("a SysV hash section");
    let (_, hash_off, _, _) = section_entry(&original, hash);
    let nbucket = le_u32(&original, hash_off as usize);
    assert!(nbucket > 0, "the decoy needs buckets to blind");
    let mut decoy = original.clone();
    for bucket in 0..nbucket as usize {
        let at = hash_off as usize + 8 + bucket * 4;
        decoy[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
    }
    let path = dir.join("decoy-sysv-blind.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader is blind past the zeroed buckets"
    );
    (path, "C_GetFunctionList".to_string())
}

/// A section-found export the hash cannot resolve is unproven, never
/// an authoritative positive: the loader cannot resolve it either.
#[test]
fn blind_sysv_hash_positive_is_unproven_while_the_loader_misses() {
    let d = tmp("elf-hash-sysv-blind");
    let (path, name) = blind_sysv_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &[name.as_str()]).unwrap();
    assert!(
        bounded.inspected.exports.iter().any(|(n, _)| n == &name),
        "the section walk still finds {name}"
    );
    assert!(
        !bounded.exports_authoritative,
        "a positive no hash form resolves doubts"
    );
}

/// The same decoy through the ranged proof.
#[test]
fn blind_sysv_hash_positive_is_unproven_through_the_ranged_proof() {
    let d = tmp("elf-hash-sysv-blind-ranged");
    let (path, name) = blind_sysv_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &[name.as_str()], file_len).unwrap();
    assert!(
        bounded.inspected.exports.iter().any(|(n, _)| n == &name),
        "the ranged walk still finds {name}"
    );
    assert!(
        !bounded.exports_authoritative,
        "the ranged proof doubts the blind positive"
    );
}

/// A GNU fixture with every bucket zeroed: the chain region is
/// intact, but no bucket heads a chain, so the loader resolves
/// nothing through it.
fn blind_gnu_decoy(dir: &Path) -> (PathBuf, String) {
    let provider = cc_so_with(dir, "provider", &many_source(), &["-Wl,--hash-style=gnu"]);
    let original = std::fs::read(&provider).unwrap();
    let gnu_hash = section_index(&original, elf::SHT_GNU_HASH).expect("a GNU hash section");
    let (_, gnu_off, _, _) = section_entry(&original, gnu_hash);
    let base = gnu_off as usize;
    let nbuckets = le_u32(&original, base);
    let bloom_size = le_u32(&original, base + 8);
    assert!(nbuckets > 0, "the decoy needs buckets to blind");
    let buckets_off = base + 16 + bloom_size as usize * 8;
    let mut decoy = original.clone();
    for bucket in 0..nbuckets as usize {
        let at = buckets_off + bucket * 4;
        decoy[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
    }
    let path = dir.join("decoy-gnu-blind.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader is blind past the zeroed GNU buckets"
    );
    (path, "C_GetFunctionList".to_string())
}

/// A GNU-blind positive doubts on the contiguous path.
#[test]
fn blind_gnu_hash_positive_is_unproven_while_the_loader_misses() {
    let d = tmp("elf-hash-gnu-blind");
    let (path, name) = blind_gnu_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &[name.as_str()]).unwrap();
    assert!(
        bounded.inspected.exports.iter().any(|(n, _)| n == &name),
        "the section walk still finds {name}"
    );
    assert!(
        !bounded.exports_authoritative,
        "a GNU-blind positive doubts"
    );
}

/// A GNU-blind positive doubts on the ranged path.
#[test]
fn blind_gnu_hash_positive_is_unproven_through_the_ranged_proof() {
    let d = tmp("elf-hash-gnu-blind-ranged");
    let (path, name) = blind_gnu_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &[name.as_str()], file_len).unwrap();
    assert!(
        bounded.inspected.exports.iter().any(|(n, _)| n == &name),
        "the ranged walk still finds {name}"
    );
    assert!(
        !bounded.exports_authoritative,
        "the ranged proof doubts the GNU-blind positive"
    );
}

/// A blind positive refuses through the whole-file export facts.
#[test]
fn blind_sysv_hash_positive_refuses_through_read_export_facts() {
    let d = tmp("elf-hash-sysv-blind-facts");
    let (path, name) = blind_sysv_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let error = read_export_facts(&file, &[name.as_str()]).unwrap_err();
    assert!(
        error.contains("unproven"),
        "the whole path refuses the blind positive: {error}"
    );
}

/// A blind positive refuses through the raw-scan facts.
#[test]
fn blind_sysv_hash_positive_refuses_through_raw_scan_facts() {
    let d = tmp("elf-hash-sysv-blind-rawscan");
    let (path, name) = blind_sysv_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let error = read_raw_scan_facts_bounded(&file, &[name.as_str()], u64::MAX).unwrap_err();
    assert!(
        error.contains("unproven"),
        "the raw-scan path refuses the blind positive: {error}"
    );
}

/// A valid provider sparsely extended past the retention: the
/// scattered proof reads the real hash arrays, so the loader's
/// provider proves instead of doubting on a truncated probe.
fn big_provider(dir: &Path, style: &str) -> PathBuf {
    let provider = cc_so_with(
        dir,
        &format!("big-{style}"),
        &many_source(),
        &[&format!("-Wl,--hash-style={style}")],
    );
    let bytes = std::fs::read(&provider).unwrap();
    // The control is vacuous unless the arrays exceed the old probe
    // clamp: real linker tables are hundreds of bytes.
    let kind = if style == "gnu" {
        elf::SHT_GNU_HASH
    } else {
        elf::SHT_HASH
    };
    let hash = section_index(&bytes, kind).expect("a hash section");
    let (_, hash_off, _, _) = section_entry(&bytes, hash);
    let base = hash_off as usize;
    let array_bytes = if style == "gnu" {
        le_u32(&bytes, base) as usize * 4
    } else {
        (le_u32(&bytes, base) + le_u32(&bytes, base + 4)) as usize * 4
    };
    assert!(
        array_bytes > 64,
        "the {style} fixture must carry arrays past the old 64-byte clamp, found {array_bytes}"
    );
    assert!(
        loader_resolves(&provider, "C_GetFunctionList"),
        "the fixture provider loads"
    );
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&provider)
        .unwrap();
    file.set_len(129 * 1024 * 1024).unwrap();
    provider
}

fn valid_big_provider_proves(style: &str) {
    let d = tmp(&format!("elf-hash-big-{style}"));
    let path = big_provider(&d, style);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    assert!(
        file_len > 128 * 1024 * 1024,
        "the fixture must sit past the retention"
    );
    let (_, exports, _) = read_export_facts(&file, &["C_GetFunctionList"])
        .expect("the scattered facts prove a valid large provider");
    assert!(
        exports.iter().any(|(n, _)| n == "C_GetFunctionList"),
        "the facts find the entry point"
    );
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len)
            .unwrap();
    assert!(
        bounded
            .inspected
            .exports
            .iter()
            .any(|(n, _)| n == "C_GetFunctionList"),
        "the ranged walk finds the entry point"
    );
    assert!(
        bounded.exports_authoritative,
        "a valid large {style} provider proves"
    );
}

#[test]
fn valid_big_sysv_provider_proves_through_the_ranged_proof() {
    valid_big_provider_proves("sysv");
}

#[test]
fn valid_big_gnu_provider_proves_through_the_ranged_proof() {
    valid_big_provider_proves("gnu");
}

#[test]
fn valid_big_both_provider_proves_through_the_ranged_proof() {
    valid_big_provider_proves("both");
}

/// Valid small providers prove their found exports on every path:
/// the resolution proof must never gap a file the loader resolves.
#[test]
fn valid_providers_prove_found_exports_on_every_path() {
    let d = tmp("elf-hash-valid-providers");
    for style in ["sysv", "gnu", "both"] {
        let path = cc_so_with(
            &d,
            &format!("valid-{style}"),
            &many_source(),
            &[&format!("-Wl,--hash-style={style}")],
        );
        assert!(
            loader_resolves(&path, "C_GetFunctionList"),
            "the {style} fixture provider loads"
        );
        let file = std::fs::File::open(&path).unwrap();
        let file_len = file.metadata().unwrap().len();
        let bounded =
            inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"])
                .unwrap();
        assert!(
            bounded
                .inspected
                .exports
                .iter()
                .any(|(n, _)| n == "C_GetFunctionList"),
            "the {style} walk finds the entry point"
        );
        assert!(
            bounded.exports_authoritative,
            "a valid {style} provider proves contiguous"
        );
        let bounded =
            inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len)
                .unwrap();
        assert!(
            bounded.exports_authoritative,
            "a valid {style} provider proves ranged"
        );
        let (_, exports, _) = read_export_facts(&file, &["C_GetFunctionList"])
            .unwrap_or_else(|error| panic!("a valid {style} provider proves its facts: {error}"));
        assert!(
            exports.iter().any(|(n, _)| n == "C_GetFunctionList"),
            "the {style} facts find the entry point"
        );
    }
}

/// A file rewritten between the table fetch and the hash-agreement
/// reads refuses as torn: the pin must bracket the agreement reads
/// too, not just the fetch.
#[test]
fn scattered_proof_refuses_a_rewrite_during_agreement_reads() {
    use std::cell::Cell;
    use std::os::unix::fs::FileExt as _;
    let d = tmp("elf-hash-pin-bracket");
    let path = cc_so_with(&d, "provider", &many_source(), &["-Wl,--hash-style=sysv"]);
    let bytes = std::fs::read(&path).unwrap();
    let hash = section_index(&bytes, elf::SHT_HASH).expect("a SysV hash section");
    let (_, hash_off, hash_size, _) = section_entry(&bytes, hash);
    let hash_end = hash_off + hash_size;
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    assert!(bytes.len() > 1001, "the fixture must cover the flip offset");
    // The fetch never reads hash bytes, so the first read inside the
    // hash span is an agreement read: rewrite one byte there.
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let fired = Cell::new(false);
    let mut reader = |file: &std::fs::File, buf: &mut [u8], offset: u64| {
        if !fired.get() && offset < hash_end && offset + buf.len() as u64 > hash_off {
            fired.set(true);
            writer.write_at(&[bytes[1000] ^ 0x01], 1000).unwrap();
        }
        file.read_at(buf, offset)
    };
    let error = inspect_scattered_with_reader(&file, &mut reader, &["C_GetFunctionList"], file_len)
        .unwrap_err();
    assert!(fired.get(), "the rewrite must land during agreement");
    assert!(
        error.contains("file changed during read"),
        "a move under the proof refuses as torn: {error}"
    );
}

/// The inverse: a provider truncated mid-proof refuses as torn
/// instead of reporting the stale positive.
#[test]
fn scattered_proof_refuses_a_truncation_during_agreement_reads() {
    use std::cell::Cell;
    use std::os::unix::fs::FileExt as _;
    let d = tmp("elf-hash-pin-bracket-truncate");
    let path = cc_so_with(&d, "provider", &many_source(), &["-Wl,--hash-style=sysv"]);
    let bytes = std::fs::read(&path).unwrap();
    let hash = section_index(&bytes, elf::SHT_HASH).expect("a SysV hash section");
    let (_, hash_off, hash_size, _) = section_entry(&bytes, hash);
    let hash_end = hash_off + hash_size;
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let fired = Cell::new(false);
    let mut reader = |file: &std::fs::File, buf: &mut [u8], offset: u64| {
        if !fired.get() && offset < hash_end && offset + buf.len() as u64 > hash_off {
            fired.set(true);
            writer.set_len(64).unwrap();
        }
        file.read_at(buf, offset)
    };
    let error = inspect_scattered_with_reader(&file, &mut reader, &["C_GetFunctionList"], file_len)
        .unwrap_err();
    assert!(fired.get(), "the truncation must land during agreement");
    assert!(
        error.contains("file changed during read"),
        "a truncation under the proof refuses as torn: {error}"
    );
}

/// File offset of the `.dynsym` entry naming `name` (64-bit
/// fixtures, first match).
fn dynsym_entry_at(bytes: &[u8], name: &str) -> Option<usize> {
    let dynsym = section_index(bytes, elf::SHT_DYNSYM)?;
    let (_, sym_off, sym_size, link) = section_entry(bytes, dynsym);
    let (_, str_off, _, _) = section_entry(bytes, link as usize);
    let count = sym_size as usize / 24;
    (1..count)
        .map(|index| sym_off as usize + index * 24)
        .find(|at| {
            let name_off = le_u32(bytes, *at) as usize;
            let base = str_off as usize + name_off;
            bytes.get(base..).is_some_and(|tail| {
                tail.iter()
                    .position(|byte| *byte == 0)
                    .is_some_and(|len| &tail[..len] == name.as_bytes())
            })
        })
}

/// A provider whose `C_GetFunctionList` entry carries `info`/`other`
/// (`None` keeps the linked byte): binding/visibility decoys for the
/// whitelist predicate. Returns the patched path.
fn binding_decoy(dir: &Path, file: &str, info: Option<u8>, other: Option<u8>) -> PathBuf {
    let provider = cc_so_with(dir, "provider", provider_source(), &[]);
    let original = std::fs::read(&provider).unwrap();
    let at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the entry point");
    let mut patched = original.clone();
    if let Some(info) = info {
        patched[at + 4] = info;
    }
    if let Some(other) = other {
        patched[at + 5] = other;
    }
    let path = dir.join(file);
    std::fs::write(&path, &patched).unwrap();
    path
}

/// Devin 2 (fix4 ruling A): a LOCAL entry point is loader-invisible,
/// so the export answer is UNPROVEN, never an authoritative
/// positive. The loader oracle anchors the shape.
#[test]
fn local_binding_entry_point_is_unproven() {
    let d = tmp("elf-hash-local-bind");
    let path = binding_decoy(&d, "local.so", Some(0x02), None);
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader does not resolve the LOCAL entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a LOCAL symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "a loader-invisible present name doubts, never a miss"
    );
}

/// Devin 2 (fix4 ruling A): a HIDDEN entry point is
/// loader-invisible: UNPROVEN, never authoritative.
#[test]
fn hidden_visibility_entry_point_is_unproven() {
    let d = tmp("elf-hash-hidden-vis");
    let path = binding_decoy(&d, "hidden.so", None, Some(2));
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader does not resolve the HIDDEN entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a HIDDEN symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "a loader-invisible present name doubts, never a miss"
    );
}

/// Devin 2 (fix4 ruling A): a zero-value entry point is
/// loader-invisible: UNPROVEN, never authoritative.
#[test]
fn zero_value_entry_point_is_unproven() {
    let d = tmp("elf-hash-zero-value");
    let provider = cc_so_with(&d, "provider", provider_source(), &[]);
    let original = std::fs::read(&provider).unwrap();
    let at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the entry point");
    let mut patched = original.clone();
    patched[at + 8..at + 16].copy_from_slice(&0u64.to_le_bytes());
    let path = d.join("zero-value.so");
    std::fs::write(&path, &patched).unwrap();
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader does not resolve the zero-value entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a zero-value symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "a loader-invisible present name doubts, never a miss"
    );
}

/// Positive control for the binding rule: WEAK resolves like
/// GLOBAL and stays an authoritative positive.
#[test]
fn weak_binding_entry_point_stays_authoritative() {
    let d = tmp("elf-hash-weak-bind");
    let path = binding_decoy(&d, "weak.so", Some(0x22), None);
    assert!(
        loader_resolves(&path, "C_GetFunctionList"),
        "the loader resolves the WEAK entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "a WEAK symbol counts as an export"
    );
    assert!(
        bounded.exports_authoritative,
        "a resolving WEAK entry point stays authoritative"
    );
}

/// Spark F1 (fix4 ruling D): an IFUNC entry point is a working
/// provider shape and counts as an export.
#[test]
fn ifunc_entry_point_counts_as_export() {
    let d = tmp("elf-hash-ifunc-counts");
    let provider = cc_so_with(
        &d,
        "provider",
        "static unsigned long impl(void) { return 0; }\n\
         static void *resolver(void) { return (void *)impl; }\n\
         unsigned long C_GetFunctionList(void) __attribute__((ifunc(\"resolver\")));\n",
        &[],
    );
    let original = std::fs::read(&provider).unwrap();
    let at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the entry point");
    assert_eq!(
        original[at + 4] & 0xf,
        10,
        "the fixture really exports an STT_GNU_IFUNC entry point"
    );
    assert!(
        loader_resolves(&provider, "C_GetFunctionList"),
        "the loader resolves the IFUNC entry point"
    );
    let file = std::fs::File::open(&provider).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "an IFUNC entry point counts as an export"
    );
    assert!(
        bounded.exports_authoritative,
        "a resolving IFUNC entry point is authoritative"
    );
}

/// Spark F1 (fix4 ruling D): a TLS entry-point-shaped symbol is
/// outside the whitelist, so the miss is UNPROVEN, never certain.
#[test]
fn tls_entry_point_miss_is_unproven() {
    let d = tmp("elf-hash-tls-shape");
    let provider = cc_so_with(
        &d,
        "provider",
        "__thread unsigned long C_GetFunctionList;\n",
        &[],
    );
    let original = std::fs::read(&provider).unwrap();
    let at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the TLS symbol");
    assert_eq!(
        original[at + 4] & 0xf,
        6,
        "the fixture really names an STT_TLS symbol"
    );
    let file = std::fs::File::open(&provider).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a TLS symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "an uncovered present name doubts, never a miss"
    );
}

/// Spark F1 (fix4 ruling D): an absolute entry-point-shaped symbol
/// is outside the whitelist: UNPROVEN, never a miss.
#[test]
fn absolute_entry_point_miss_is_unproven() {
    let d = tmp("elf-hash-abs-shape");
    let provider = cc_so_with(&d, "provider", provider_source(), &[]);
    let original = std::fs::read(&provider).unwrap();
    let at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the entry point");
    let mut patched = original.clone();
    patched[at + 6..at + 8].copy_from_slice(&0xfff1u16.to_le_bytes());
    let path = d.join("abs.so");
    std::fs::write(&path, &patched).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "an absolute symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "an uncovered present name doubts, never a miss"
    );
}

/// A both-hash fixture with the GNU bloom zeroed but every other
/// table intact: SysV-alone resolves, the loader's chosen (GNU)
/// table is blind.
fn gnu_blind_decoy(dir: &Path) -> PathBuf {
    let provider = cc_so_with(
        dir,
        "provider",
        provider_source(),
        &["-Wl,--hash-style=both"],
    );
    let original = std::fs::read(&provider).unwrap();
    assert!(
        section_index(&original, elf::SHT_HASH).is_some(),
        "the fixture carries SysV"
    );
    let gnu_hash = section_index(&original, elf::SHT_GNU_HASH).expect("the fixture carries GNU");
    let (_, gnu_off, _, _) = section_entry(&original, gnu_hash);
    let base = gnu_off as usize;
    let bloom_words = le_u32(&original, base + 8) as usize;
    assert!(bloom_words > 0, "the decoy needs bloom words");
    let mut decoy = original.clone();
    decoy[base + 16..base + 16 + bloom_words * 8].fill(0);
    let path = dir.join("decoy-gnu-blind.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader is blind with the bloom cleared"
    );
    path
}

/// Devin 3 (fix4 ruling A): the loader reads GNU when present, so a
/// blind GNU table doubts even with an intact SysV table beside it.
/// The found name stays visible; only authority is withheld.
#[test]
fn both_hash_gnu_blind_doubts_despite_intact_sysv() {
    let d = tmp("elf-hash-chosen-gnu-blind");
    let path = gnu_blind_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "the section walk still finds the name"
    );
    assert!(
        !bounded.exports_authoritative,
        "the chosen (GNU) table is blind: UNPROVEN, never a SysV-backed positive"
    );
}

/// The same decoy through the ranged proof.
#[test]
fn both_hash_gnu_blind_doubts_through_the_ranged_proof() {
    let d = tmp("elf-hash-chosen-gnu-blind-ranged");
    let path = gnu_blind_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len)
            .unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "the ranged walk still finds the name"
    );
    assert!(
        !bounded.exports_authoritative,
        "the ranged proof doubts the blind chosen table too"
    );
}

/// The reverse pin for the chosen-table rule: a broken SysV table
/// beside an intact GNU table (full section) stays authoritative —
/// the loader never consults SysV when GNU is present.
#[test]
fn sysv_broken_gnu_intact_stays_authoritative() {
    let d = tmp("elf-hash-sysv-broken");
    let provider = cc_so_with(
        &d,
        "provider",
        provider_source(),
        &["-Wl,--hash-style=both"],
    );
    let original = std::fs::read(&provider).unwrap();
    let hash = section_index(&original, elf::SHT_HASH).expect("the fixture carries SysV");
    let (_, hash_off, _, _) = section_entry(&original, hash);
    let mut decoy = original.clone();
    decoy[hash_off as usize..hash_off as usize + 4].copy_from_slice(&0u32.to_le_bytes());
    let path = d.join("decoy-sysv-broken.so");
    std::fs::write(&path, &decoy).unwrap();
    assert!(
        loader_resolves(&path, "C_GetFunctionList"),
        "the loader resolves through the intact GNU table"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "the walk still finds the name"
    );
    assert!(
        bounded.exports_authoritative,
        "the intact chosen (GNU) table carries the proof alone"
    );
}

/// Test-local GNU `dl_new_hash` for fixture blooms.
fn gnu_hash(name: &[u8]) -> u32 {
    let mut hash = 5381u32;
    for byte in name {
        hash = hash.wrapping_mul(33).wrapping_add(u32::from(*byte));
    }
    hash
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// A synthesized sparse object with a hostile GNU chain: one headed
/// bucket into a run of `2^20 + 64` zero words (a sparse tail, so
/// the disk cost stays ~0). No loader oracle runs on it — the chain
/// is loader-hostile by design; only the manifest proof reads it,
/// through positioned reads. Modeled on the scattered synth.
fn write_gnu_zero_chain(dir: &Path) -> PathBuf {
    use std::os::unix::fs::FileExt as _;
    const VBASE: u64 = 0x400_000;
    const CODE_OFF: u64 = 0x1000;
    const DYN_OFF: u64 = 0x2000;
    const DYN_LEN: u64 = 96;
    const SH_OFF: u64 = 0x2100;
    const SYM_OFF: u64 = 0x2300;
    const STR_OFF: u64 = 0x2400;
    const GNU_OFF: u64 = 0x2500;
    const CHAIN_WORDS: u64 = (1 << 20) + 64;
    const GNU_LEN: u64 = 16 + 8 + 4 + CHAIN_WORDS * 4;
    let va = |off: u64| VBASE + off;
    let file_len = GNU_OFF + GNU_LEN;
    let mut head = vec![0u8; 64 + 4 * 56];
    head[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut head, 16, 3); // ET_DYN
    put16(&mut head, 18, 62); // x86-64
    put32(&mut head, 20, 1);
    put64(&mut head, 32, 64); // phoff
    put64(&mut head, 40, SH_OFF);
    put16(&mut head, 52, 64); // ehsize
    put16(&mut head, 54, 56); // phentsize
    put16(&mut head, 56, 4); // phnum
    put16(&mut head, 58, 64); // shentsize
    put16(&mut head, 60, 5); // shnum
    put32(&mut head, 64, 1); // PT_LOAD R+E: headers and code
    put32(&mut head, 68, 5);
    put64(&mut head, 72, 0);
    put64(&mut head, 80, VBASE);
    put64(&mut head, 88, VBASE);
    put64(&mut head, 96, 0x2000);
    put64(&mut head, 104, 0x2000);
    put64(&mut head, 112, 0x1000);
    put32(&mut head, 120, 1); // PT_LOAD RW: tables and chain
    put32(&mut head, 124, 6);
    put64(&mut head, 128, DYN_OFF);
    put64(&mut head, 136, va(DYN_OFF));
    put64(&mut head, 144, va(DYN_OFF));
    put64(&mut head, 152, file_len - DYN_OFF);
    put64(&mut head, 160, file_len - DYN_OFF);
    put64(&mut head, 168, 0x1000);
    put32(&mut head, 176, 2); // PT_DYNAMIC
    put32(&mut head, 180, 6);
    put64(&mut head, 184, DYN_OFF);
    put64(&mut head, 192, va(DYN_OFF));
    put64(&mut head, 200, va(DYN_OFF));
    put64(&mut head, 208, DYN_LEN);
    put64(&mut head, 216, DYN_LEN);
    put64(&mut head, 224, 8);
    put32(&mut head, 232, 0x6474_e551); // PT_GNU_STACK
    put32(&mut head, 236, 6);
    put64(&mut head, 280, 0x10);
    let strtab = b"\0C_GetFunctionList\0".to_vec();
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
    section(&mut sections, 1, 11, SYM_OFF, 48, 2); // DYNSYM
    put32(&mut sections, 64 + 44, 1); // one local (the null symbol)
    put64(&mut sections, 64 + 56, 24); // entsize
    section(&mut sections, 2, 3, STR_OFF, strtab.len() as u64, 0); // STRTAB
    section(&mut sections, 3, 0x6fff_fff6, GNU_OFF, GNU_LEN, 1); // GNU_HASH
    section(&mut sections, 4, 6, DYN_OFF, DYN_LEN, 2); // DYNAMIC
    put64(&mut sections, 4 * 64 + 56, 16);
    let mut dynamic_bytes = vec![0u8; DYN_LEN as usize];
    let mut entry = |at: usize, tag: i64, value: u64| {
        dynamic_bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        dynamic_bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    };
    entry(0, 6, va(SYM_OFF)); // DT_SYMTAB
    entry(16, 5, va(STR_OFF)); // DT_STRTAB
    entry(32, 10, strtab.len() as u64); // DT_STRSZ
    entry(48, 0x6fff_fef5, va(GNU_OFF)); // DT_GNU_HASH
    entry(64, 11, 24); // DT_SYMENT
    entry(80, 0, 0); // DT_NULL
    let mut dynsym = vec![0u8; 48];
    dynsym[24..28].copy_from_slice(&1u32.to_le_bytes());
    dynsym[28] = 0x12;
    dynsym[30..32].copy_from_slice(&1u16.to_le_bytes());
    dynsym[32..40].copy_from_slice(&va(CODE_OFF).to_le_bytes());
    dynsym[40..48].copy_from_slice(&1u64.to_le_bytes());
    // GNU hash: one bucket heading symbol 1, the wanted name's bloom
    // bits set (the walk must reach the chain, not bloom-reject),
    // then the zero run — a sparse tail, never written.
    let hash = gnu_hash(b"C_GetFunctionList");
    let bloom = (1u64 << (u64::from(hash) & 63)) | (1u64 << (u64::from(hash >> 5) & 63));
    let mut gnu_head = vec![0u8; 28];
    put32(&mut gnu_head, 0, 1); // nbuckets
    put32(&mut gnu_head, 4, 1); // symoffset
    put32(&mut gnu_head, 8, 1); // bloom_size
    put32(&mut gnu_head, 12, 5); // shift
    gnu_head[16..24].copy_from_slice(&bloom.to_le_bytes());
    put32(&mut gnu_head, 24, 1); // bucket heads symbol 1
    let path = dir.join("decoy-zero-chain.so");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.set_len(file_len).unwrap();
    file.write_at(&head, 0).unwrap();
    file.write_at(&[0xC3], CODE_OFF).unwrap();
    file.write_at(&dynamic_bytes, DYN_OFF).unwrap();
    file.write_at(&sections, SH_OFF).unwrap();
    file.write_at(&dynsym, SYM_OFF).unwrap();
    file.write_at(&strtab, STR_OFF).unwrap();
    file.write_at(&gnu_head, GNU_OFF).unwrap();
    path
}

/// Devin 1 / savant F1 (fix4 ruling B): a hostile GNU chain (a headed
/// run of zeros past the chain-symbol cap) must not cost one
/// positioned read per word. The scattered proof batches chain reads
/// into chunks, finishes inside the per-open work budget, and yields
/// UNPROVEN — never a stall, never an authoritative answer.
#[test]
fn gnu_zero_chain_sparse_scattered_proof_is_batched_and_unproven() {
    use std::cell::Cell;
    use std::os::unix::fs::FileExt as _;
    let d = tmp("elf-hash-zero-chain");
    let path = write_gnu_zero_chain(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let calls = Cell::new(0u64);
    let four_byte = Cell::new(0u64);
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        calls.set(calls.get() + 1);
        if bytes.len() == 4 {
            four_byte.set(four_byte.get() + 1);
        }
        file.read_at(bytes, offset)
    };
    let bounded =
        inspect_scattered_with_reader(&file, &mut reader, &["C_GetFunctionList"], file_len)
            .unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "the section walk still finds the name"
    );
    assert!(
        !bounded.exports_authoritative,
        "the over-long chain exhausts the per-open budget: UNPROVEN"
    );
    // Batched into 4 KiB chunks the proof needs exactly 1032
    // reads: the fetch, one header-plus-buckets parse, and 1024
    // chunk reads for the 2^20-step count walk; resolution is
    // skipped once the extent is unproven. Word-at-a-time costs
    // 2,097,163; resolving past the failed agreement costs 3 more
    // reads (a second parse plus the bloom probe). The bound pins
    // both the batching and the skip.
    assert!(
        calls.get() <= 1033,
        "the chain walk is batched: {} calls ({} 4-byte)",
        calls.get(),
        four_byte.get()
    );
}

/// Spark F3 / savant 4 (fix4 S4): a contiguous proof whose views
/// agree but whose found export does not resolve must name the
/// resolution failure — not "no dynamic symbol table", when the
/// table is present and agreed.
#[test]
fn blind_hash_contiguous_gap_names_the_unresolved_export() {
    let d = tmp("elf-gap-blind-contiguous");
    let path = gnu_blind_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "the section walk still finds the name"
    );
    assert!(
        !bounded.exports_authoritative,
        "the blind chosen table doubts"
    );
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("not loader-resolvable"),
        "the gap names the failing conjunct: {reason}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::Refused),
        "a contiguous doubt files a refused gap: {reason}"
    );
}

/// Spark F3 / savant 4 (fix4 S4), scattered path: agreeing views
/// with an unresolving found export must not report a view
/// disagreement.
#[test]
fn blind_hash_scattered_gap_names_the_unresolved_export() {
    let d = tmp("elf-gap-blind-scattered");
    let path = gnu_blind_decoy(&d);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(129 * 1024 * 1024).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded =
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len)
            .unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "the ranged walk still finds the name"
    );
    assert!(
        !bounded.exports_authoritative,
        "the blind chosen table doubts"
    );
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.starts_with("scattered proof only:"),
        "the scattered prefix stands for classification: {reason}"
    );
    assert!(
        reason.contains("not loader-resolvable"),
        "the gap names the failing conjunct: {reason}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::ScatteredDoubt),
        "a scattered doubt files a scattered gap: {reason}"
    );
}

/// S4 reason ladder: a present-but-uncovered name (agreeing views,
/// nothing found) must name the whitelist — not "no dynamic symbol
/// table", when the table is present and agreed.
#[test]
fn uncovered_contiguous_gap_names_the_whitelist() {
    let d = tmp("elf-gap-uncovered");
    let provider = cc_so_with(
        &d,
        "provider",
        "__thread unsigned long C_GetFunctionList;\n",
        &[],
    );
    let file = std::fs::File::open(&provider).unwrap();
    let bounded =
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"]).unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a TLS symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "an uncovered present name doubts"
    );
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("outside the export whitelist"),
        "the gap names the failing conjunct: {reason}"
    );
}
