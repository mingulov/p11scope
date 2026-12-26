//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Chosen-table, budget, and reason pins for the export proof:
//! the whitelist counts, the loader-chosen hash table alone
//! carries extent and resolution, chain walks batch under one
//! per-open account, and gap reasons name the failing half.
use super::*;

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
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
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
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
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
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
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
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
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
    let bounded = metered(|m| {
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len, m)
    })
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
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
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
    let bounded = metered(|m| {
        inspect_scattered_with_reader(&file, &mut reader, &["C_GetFunctionList"], file_len, m)
    })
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
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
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
        Some(ProofGapReason::Refused(
            p11scope_manifest::identity::RefusalCause::Unresolvable
        )),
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
    let bounded = metered(|m| {
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len, m)
    })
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
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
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

/// A mixed-twin fixture: `C_GetFunctionList` appears twice in
/// `.dynsym` — once as the plain whitelist FUNC and once as a TLS
/// twin (the `NSC_GetFunctionList` entry retargeted at the same
/// string). Authority exists only in the exact whitelisted plain
/// case, so the uncovered twin must doubt the answer even though
/// the Count twin is found and resolves.
fn mixed_twin_decoy(dir: &Path) -> PathBuf {
    let provider = cc_so_with(dir, "provider", provider_source(), &[]);
    let original = std::fs::read(&provider).unwrap();
    let func_at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the FUNC twin");
    let twin_at = dynsym_entry_at(&original, "NSC_GetFunctionList").expect("the second entry");
    assert_eq!(
        original[func_at + 4] & 0xf,
        2,
        "the fixture FUNC is STT_FUNC"
    );
    let mut patched = original.clone();
    patched[twin_at..twin_at + 4].copy_from_slice(&original[func_at..func_at + 4]);
    patched[twin_at + 4] = 0x16; // STB_GLOBAL | STT_TLS
    let path = dir.join("mixed-twin.so");
    std::fs::write(&path, &patched).unwrap();
    path
}

#[test]
fn counted_twin_does_not_suppress_uncovered_twin_contiguous() {
    let d = tmp("elf-mixed-twin-contiguous");
    let path = mixed_twin_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "the Count twin is still listed from the bytes"
    );
    assert!(
        !bounded.exports_authoritative,
        "an uncovered twin beside a counted twin doubts authority"
    );
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("outside the export whitelist"),
        "the gap names the whitelist: {reason}"
    );
}

#[test]
fn counted_twin_does_not_suppress_uncovered_twin_scattered() {
    let d = tmp("elf-mixed-twin-scattered");
    let path = mixed_twin_decoy(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded = metered(|m| {
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len, m)
    })
    .unwrap();
    assert_eq!(bounded.inspected.exports.len(), 1, "the Count twin lists");
    assert!(
        !bounded.exports_authoritative,
        "an uncovered twin beside a counted twin doubts authority"
    );
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("outside the export whitelist"),
        "the gap names the whitelist: {reason}"
    );
}

/// Savant 2: the scattered export-facts refusal must name the
/// whitelist for an uncovered-only cause, not borrow the
/// disagreement text.
#[test]
fn scattered_export_facts_uncovered_names_the_whitelist() {
    let d = tmp("elf-scattered-uncovered-reason");
    let provider = cc_so_with(
        &d,
        "provider",
        "__thread unsigned long C_GetFunctionList;\n",
        &[],
    );
    // Past the retention, so the scattered arm answers.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&provider)
        .unwrap();
    file.set_len(129 * 1024 * 1024).unwrap();
    drop(file);
    let file = std::fs::File::open(&provider).unwrap();
    let error = metered(|m| read_export_facts(&file, &["C_GetFunctionList"], m)).unwrap_err();
    assert!(
        error.contains("outside the export whitelist"),
        "the refusal names the whitelist cause: {error}"
    );
}

/// nb3: a chosen GNU hash section whose declared span extends past
/// end of file is outside the whitelist, even when the table bytes
/// themselves are readable and the count agrees.
#[test]
fn gnu_hash_section_past_eof_doubts_scattered() {
    let d = tmp("elf-gnu-hash-past-eof");
    let provider = cc_so_with(
        &d,
        "provider",
        provider_source(),
        &["-Wl,--hash-style=both"],
    );
    let original = std::fs::read(&provider).unwrap();
    let gnu_hash = section_index(&original, elf::SHT_GNU_HASH).expect("GNU hash section");
    let (header_at, _, _, _) = section_entry(&original, gnu_hash);
    let mut patched = original.clone();
    // sh_size (offset 32 in an ELF64 section header) past the file.
    let past_eof = patched.len() as u64 * 4;
    put64(&mut patched, header_at + 32, past_eof);
    let path = dir_join(&d, "gnu-past-eof.so");
    std::fs::write(&path, &patched).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let bounded = metered(|m| {
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len, m)
    })
    .unwrap();
    assert!(
        !bounded.agree,
        "the extent proof itself doubts a hash span past end of file"
    );
    assert!(
        !bounded.exports_authoritative,
        "a hash span past end of file doubts, never an authoritative answer"
    );
}

/// F3: `resolved` means one thing on both arms — every found export
/// resolved through the chosen table, vacuous when nothing was
/// found. A count-mismatched file with an empty find reads
/// `resolved == true` (vacuous) while authority stays false.
#[test]
fn empty_find_resolved_is_vacuous_on_both_arms() {
    let d = tmp("elf-empty-find-resolved");
    let provider = cc_so_with(&d, "provider", provider_source(), &[]);
    let original = std::fs::read(&provider).unwrap();
    let dynsym = section_index(&original, elf::SHT_DYNSYM).expect("dynsym section");
    let (header_at, _, size, _) = section_entry(&original, dynsym);
    let mut patched = original.clone();
    put64(&mut patched, header_at + 32, size + 24);
    let path = dir_join(&d, "count-mismatch.so");
    std::fs::write(&path, &patched).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let bounded =
        metered(|m| inspect_file_with_reader_bounded(&file, plain_reader(), &["NoSuchSymbol"], m))
            .unwrap();
    assert!(
        bounded.resolved,
        "an empty find resolves vacuously, like the scattered arm"
    );
    assert!(
        !bounded.exports_authoritative,
        "the count mismatch still doubts authority"
    );
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let scattered = metered(|m| {
        inspect_scattered_with_reader(&file, plain_reader(), &["NoSuchSymbol"], file_len, m)
    })
    .unwrap();
    assert!(scattered.resolved, "the scattered arm says the same");
    assert!(!scattered.exports_authoritative);
}

/// Savant 5: budget exhaustion is a named gap, not a borrowed
/// disagreement.
#[test]
fn budget_exhaustion_is_a_named_gap_scattered() {
    let d = tmp("elf-budget-gap");
    let path = write_gnu_zero_chain(&d);
    let file = std::fs::File::open(&path).unwrap();
    let file_len = file.metadata().unwrap().len();
    let (bounded, spend) = ProofMeter::tallied(|m| {
        inspect_scattered_with_reader(&file, plain_reader(), &["C_GetFunctionList"], file_len, m)
    });
    let bounded = bounded.unwrap();
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("hash-work budget was exhausted"),
        "the gap names the exhausted account: {reason}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::HashBudgetExhausted),
        "the scattered ladder files its own typed gap"
    );
    assert_eq!(
        (spend.steps, spend.exhausted),
        (CAP, true),
        "the scattered spend is the one open's whole allowance"
    );
}

fn dir_join(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

/// The one meter keeps the proof's spend on the refusal arm too: a
/// hostile chain that exhausts the account already moved its bytes
/// and steps before refusing, and the owner is charged exactly that
/// — the declined ranged attempt and the contiguous fallback
/// together spend exactly one allowance, never two.
#[test]
fn metered_rawscan_charges_hash_work_on_refusal() {
    let d = tmp("elf-metered-refusal");
    let path = write_gnu_zero_chain(&d);
    let file = std::fs::File::open(&path).unwrap();
    let (result, spend) = ProofMeter::tallied(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &["C_GetFunctionList"],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    });
    assert!(result.is_err(), "the hostile chain refuses: {result:?}");
    assert_eq!(
        (spend.steps, spend.exhausted),
        (CAP, true),
        "the refused proof spent exactly the one allowance"
    );
    assert!(
        spend.bytes > 1024 * 1024,
        "the refused proof's chunk reads stay charged: {}",
        spend.bytes
    );
}

/// The one per-open allowance in steps.
const CAP: u64 = scopekit_elf::MAX_HASH_CHAIN_SYMBOLS as u64;

/// A real linked provider whose GNU chain is headed into a zero
/// run past the step cap (sparse tail): the contiguous bounded
/// parse accepts it (unlike the synth zero-chain object), so the
/// whole-bytes ladder is reachable.
fn write_gnu_hostile_cc(dir: &Path) -> PathBuf {
    let provider = cc_so_with(dir, "hostile", provider_source(), &["-Wl,--hash-style=gnu"]);
    let mut bytes = std::fs::read(&provider).unwrap();
    let (entry, gnu_off, gnu_size, _) =
        section_entry(&bytes, section_index(&bytes, elf::SHT_GNU_HASH).unwrap());
    let gnu_off = gnu_off as usize;
    let gnu_size = gnu_size as usize;
    let symoffset = le_u32(&bytes, gnu_off + 4);
    let bloom_words = le_u32(&bytes, gnu_off + 8) as usize;
    let nbuckets = le_u32(&bytes, gnu_off) as usize;
    assert!(symoffset >= 1, "the provider heads a real chain");
    // Relocate the table past EOF under the last load: extending
    // the section in place would read the following sections'
    // bytes as chain words and terminate the walk early.
    let ext = 4 * 1024 * 1024usize;
    let new_off = (bytes.len() + 0xfff) & !0xfff;
    bytes.resize(new_off + gnu_size + ext, 0);
    bytes.copy_within(gnu_off..gnu_off + gnu_size, new_off);
    let new_buckets = new_off + 16 + bloom_words * 8;
    let new_chain = new_buckets + nbuckets * 4;
    bytes[new_buckets..new_buckets + 4].copy_from_slice(&symoffset.to_le_bytes());
    bytes[new_chain..new_off + gnu_size].fill(0);
    let (phoff, phnum) = (le_u64(&bytes, 0x20) as usize, le_u16(&bytes, 0x38) as usize);
    let mut last_load = None;
    for i in 0..phnum {
        let at = phoff + i * 56;
        if le_u32(&bytes, at) == 1 {
            let vaddr = le_u64(&bytes, at + 16);
            if last_load.is_none_or(|(_, v)| vaddr > v) {
                last_load = Some((at, vaddr));
            }
        }
    }
    let (load_at, load_vaddr) = last_load.expect("a load segment");
    let (load_off, load_filesz, load_memsz) = (
        le_u64(&bytes, load_at + 8),
        le_u64(&bytes, load_at + 32),
        le_u64(&bytes, load_at + 40),
    );
    let new_vaddr = load_vaddr + (new_off as u64 - load_off);
    let grown = (new_off as u64 - load_off) + gnu_size as u64 + ext as u64;
    bytes[load_at + 32..load_at + 40].copy_from_slice(&grown.to_le_bytes());
    bytes[load_at + 40..load_at + 48]
        .copy_from_slice(&(load_memsz + (grown - load_filesz)).to_le_bytes());
    bytes[entry + 16..entry + 24].copy_from_slice(&new_vaddr.to_le_bytes());
    bytes[entry + 24..entry + 32].copy_from_slice(&(new_off as u64).to_le_bytes());
    bytes[entry + 32..entry + 40].copy_from_slice(&(gnu_size as u64 + ext as u64).to_le_bytes());
    // DT_GNU_HASH (tag 0x6ffffef5) now names the relocated table.
    let (_, dyn_off, dyn_size, _) =
        section_entry(&bytes, section_index(&bytes, elf::SHT_DYNAMIC).unwrap());
    for at in (dyn_off as usize..dyn_off as usize + dyn_size as usize).step_by(16) {
        if le_u32(&bytes, at) == 0x6fff_fef5 {
            bytes[at + 8..at + 16].copy_from_slice(&new_vaddr.to_le_bytes());
        }
        if le_u32(&bytes, at) == 0 {
            break;
        }
    }
    let path = dir.join("hostile-cc.so");
    std::fs::write(&path, &bytes).unwrap();
    path
}

/// DS F4/F3: exhaustion is named (never borrowed disagreement text)
/// and the spend stays on the one meter on every arm — contiguous
/// bounded ladder, typed gap reason, raw scan, export facts, and the
/// needed gate, whole-bytes and scattered.
#[test]
fn exhaustion_named_and_metered_on_every_arm() {
    let d = tmp("elf-budget-arms");
    let path = write_gnu_hostile_cc(&d);
    let exhausted_once = |spend: ProofSpend, arm: &str| {
        assert_eq!(
            (spend.steps, spend.exhausted),
            (CAP, true),
            "{arm}: the open spent exactly its one allowance"
        );
    };
    let file = std::fs::File::open(&path).unwrap();
    let (bounded, spend) = ProofMeter::tallied(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    });
    let bounded = bounded.unwrap();
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("hash-work budget was exhausted"),
        "the contiguous ladder names exhaustion: {reason} (exhausted={}, agree={})",
        bounded.hash_exhausted,
        bounded.agree
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::HashBudgetExhausted),
        "exhaustion files under its own typed gap"
    );
    exhausted_once(spend, "bounded inspection");
    // The raw-scan arm on the same parseable fixture names
    // exhaustion and shares the one meter across its fallback.
    let (raw, spend) = ProofMeter::tallied(|m| {
        read_raw_scan_facts_bounded(
            &file,
            &["C_GetFunctionList"],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m,
        )
    });
    let raw_error = raw.unwrap_err();
    assert!(
        raw_error.contains("hash-work budget was exhausted"),
        "the raw-scan refusal names exhaustion: {raw_error}"
    );
    exhausted_once(spend, "raw scan");
    let (result, spend) =
        ProofMeter::tallied(|m| read_export_facts(&file, &["C_GetFunctionList"], m));
    let error = result.unwrap_err();
    assert!(
        error.contains("hash-work budget was exhausted"),
        "export facts name exhaustion: {error}"
    );
    exhausted_once(spend, "export facts");
    let (result, spend) = ProofMeter::tallied(|m| needed_libraries(&file, m));
    let error = result.unwrap_err();
    assert!(
        error.contains("hash-work budget was exhausted"),
        "the needed gate names exhaustion: {error}"
    );
    exhausted_once(spend, "needed gate");
    // The scattered arms (past-retention sparse copy) name
    // exhaustion too, with the spend kept on the meter.
    let sparse = d.join("zero-chain-sparse.so");
    std::fs::copy(&path, &sparse).unwrap();
    let sparse_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&sparse)
        .unwrap();
    sparse_file.set_len(129 * 1024 * 1024).unwrap();
    drop(sparse_file);
    let sparse_file = std::fs::File::open(&sparse).unwrap();
    let (result, spend) =
        ProofMeter::tallied(|m| read_export_facts(&sparse_file, &["C_GetFunctionList"], m));
    let error = result.unwrap_err();
    assert!(
        error.contains("hash-work budget was exhausted"),
        "scattered export facts name exhaustion: {error}"
    );
    exhausted_once(spend, "scattered export facts");
    let (result, spend) = ProofMeter::tallied(|m| needed_libraries(&sparse_file, m));
    assert_eq!(
        result,
        Err("scattered proof only: the hash-work budget was exhausted; needed libraries are unproven"
            .to_string()),
        "the scattered needed arm names exhaustion, never disagreement"
    );
    exhausted_once(spend, "scattered needed");
}
