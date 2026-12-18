//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Ranged-walk tests: real-file parity with the object walk,
//! flood bounds, and NEEDED agreement gates.
use super::*;
use crate::elf::ElfAbi;
use crate::ranged::*;
use object::{Object as _, ObjectSymbol as _};
use std::os::unix::fs::FileExt as _;
use std::sync::atomic::{AtomicU64, Ordering};

fn plain_reader(file: &std::fs::File, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
    file.read_at(bytes, offset)
}

fn scratch(name: &str) -> std::path::PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "p11scope-ranged-{}-{}-{name}",
        std::process::id(),
        id
    ))
}

#[test]
fn fetch_decodes_a_real_object() {
    let file = std::fs::File::open("/bin/true").unwrap();
    let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
    assert!(ranged.class64);
    assert_eq!(ranged.abi, ElfAbi::Lp64);
    assert!(!ranged.loads.is_empty());
    assert!(!ranged.sections.is_empty());
    assert!(!ranged.dynamic_bytes.is_empty());
    assert_eq!(ranged.dynsym_table, RangedTable::Complete);
    assert!(!ranged.dynsym.is_empty());
    assert_eq!(ranged.dynstr_table, RangedTable::Complete);
    assert!(!ranged.executable_ranges.is_empty());
    assert!(ranged_defined_complete(&ranged));
    // The interpreter is the loader path, fetched whole.
    assert!(!ranged.interp.is_empty());
}

#[test]
fn ranged_walks_match_object_on_real_files() {
    // The mirror proof: every ranged walk agrees with the
    // `object`-based original over real binaries, across defined
    // and undefined dynamic symbols plus static ones.
    for path in ["/bin/true", "/bin/sh"] {
        let bytes = std::fs::read(path).unwrap();
        let object = crate::elf::classified_object(&bytes).unwrap().0;
        let names: Vec<String> = object
            .dynamic_symbols()
            .chain(object.symbols())
            .filter_map(|symbol| symbol.name().ok().map(str::to_string))
            .take(200)
            .collect();
        let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
        let file = std::fs::File::open(path).unwrap();
        let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
        let expected = crate::elf::exports_matching_in_object(&object, &wanted);
        let seen = ranged_export_walk(&ranged, &wanted);
        assert_eq!(seen.exports, expected.exports, "{path}: exports");
        assert_eq!(
            seen.getter_present, expected.getter_present,
            "{path}: getter"
        );
        assert_eq!(
            seen.witness_fault, expected.witness_fault,
            "{path}: witness fault"
        );
        let snapshot = crate::elf::ElfSnapshot::read(&file).unwrap();
        for name in names.iter().take(50) {
            assert_eq!(
                ranged_defined_symbol(&ranged, name).unwrap(),
                snapshot.defined_symbol(name).unwrap(),
                "{path}: defined {name}"
            );
            assert_eq!(
                ranged_defined_symbol_virtual_address(&ranged, name, 8).unwrap(),
                snapshot.defined_symbol_virtual_address(name, 8).unwrap(),
                "{path}: address {name}"
            );
        }
        let missing = "no_such_symbol_xyz_ranged";
        assert_eq!(
            ranged_defined_symbol(&ranged, missing).unwrap(),
            None,
            "{path}: missing is None"
        );
        let object_ranges =
            crate::elf::validated_segment_ranges(&object, bytes.len() as u64).unwrap();
        assert_eq!(ranged.executable_ranges, object_ranges, "{path}: ranges");
    }
}

#[test]
fn fetch_refuses_corrupt_headers() {
    let path = scratch("corrupt");
    std::fs::write(&path, [0x7fu8, b'E', b'L', b'F']).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert!(fetch_ranged_elf(&file, plain_reader).is_err());
    std::fs::remove_file(&path).unwrap();
    // Big-endian and machine-mismatched headers refuse like the
    // contiguous gate.
    for mutate in [
        |header: &mut [u8]| header[5] = 2,
        |header: &mut [u8]| header[18] = 8,
    ] {
        let mut bytes = std::fs::read("/bin/true").unwrap();
        mutate(&mut bytes);
        let path = scratch("corrupt");
        std::fs::write(&path, &bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(fetch_ranged_elf(&file, plain_reader).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn over_cap_spans_truncate_into_doubt() {
    // A 1 GiB dynsym claim fetches the capped prefix and faults
    // the walk; a section table past EOF refuses.
    let mut bytes = std::fs::read("/bin/true").unwrap();
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let mut dynsym = None;
    for index in 0..shnum {
        let at = shoff + index * 64;
        if u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == elf::SHT_DYNSYM {
            dynsym = Some(at);
            break;
        }
    }
    let at = dynsym.expect("a dynsym section");
    bytes[at + 32..at + 40].copy_from_slice(&(1024 * 1024 * 1024u64).to_le_bytes());
    let path = scratch("wide");
    std::fs::write(&path, &bytes).unwrap();
    // Sparse-room past the cap: the span is over-cap, not past
    // EOF, so the fetch truncates instead of refusing corrupt.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(100 * 1024 * 1024)
        .unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
    assert_eq!(ranged.dynsym_table, RangedTable::Truncated);
    assert_eq!(ranged.dynsym.len() as u64, RANGED_SYMBOL_SPAN_BYTES);
    assert!(!ranged_defined_complete(&ranged));
    let walk = ranged_export_walk(&ranged, &["main"]);
    assert!(walk.witness_fault, "a truncated span faults");
    std::fs::remove_file(&path).unwrap();

    // A section table wholly past EOF refuses (corrupt), exactly
    // as the contiguous parse refuses out-of-range tables.
    let mut bytes = std::fs::read("/bin/true").unwrap();
    bytes[40..48].copy_from_slice(&(1024 * 1024 * 1024u64).to_le_bytes());
    let path = scratch("past-eof");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert!(fetch_ranged_elf(&file, plain_reader).is_err());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn ranged_agreement_matches_the_verifier_on_real_files() {
    // The same agreement core answers identically over fetched
    // ranges and over contiguous bytes.
    for path in ["/bin/true", "/bin/sh"] {
        let bytes = std::fs::read(path).unwrap();
        let file = std::fs::File::open(path).unwrap();
        let ranged = fetch_ranged_elf(&file, plain_reader).unwrap();
        let read_at = |off: u64, len: usize| {
            let at = usize::try_from(off).ok()?;
            bytes.get(at..at.checked_add(len)?).map(<[u8]>::to_vec)
        };
        assert_eq!(
            ranged_dynamic_agreement(
                &ranged,
                &mut crate::elf_hash::HashReads::probed(
                    &read_at,
                    &mut crate::elf_hash::ProofMeter::for_test()
                )
            ),
            crate::elf::exports_proof_within_prefix(
                &bytes,
                &mut crate::elf_hash::ProofMeter::for_test()
            ),
            "{path}: agreement parity"
        );
    }
}

#[test]
fn fetch_refuses_a_file_changed_mid_fetch() {
    // Growth between the pin and the last range refuses as torn
    // instead of mixing generations.
    let path = scratch("torn");
    std::fs::write(&path, std::fs::read("/bin/true").unwrap()).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let grown = std::cell::Cell::new(false);
    let mut reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        let read = file.read_at(bytes, offset)?;
        if !grown.get() && offset > 0 {
            grown.set(true);
            file.set_len(100 * 1024 * 1024 * 1024).unwrap();
        }
        Ok(read)
    };
    let error = fetch_ranged_elf(&file, &mut reader).unwrap_err();
    assert!(grown.get(), "the growth landed mid-fetch");
    assert!(
        error.contains("changed during read"),
        "a torn fetch names itself: {error}"
    );
    std::fs::remove_file(&path).unwrap();
}

/// The ranged fetch reads positioned, never a mapping (see the
/// entry-body pin in `elf.rs`).
#[test]
fn ranged_fetch_reads_positioned_never_a_mapping() {
    let source = include_str!("ranged.rs");
    for entry in ["fn fetch_ranged_elf(", "fn fetch_ranged_elf_with_proof("] {
        let body = source
            .split_once(entry)
            .unwrap_or_else(|| panic!("the entry keeps its name: {entry}"))
            .1
            .split_once("\n}\n")
            .expect("top-level fns close at column 0")
            .0;
        for token in ["memmap2", "Mmap", "Mmap::map"] {
            assert!(
                !body.contains(token),
                "the {entry} body must not map: found {token:?}"
            );
        }
    }
}

/// DT_NEEDED names resolve against the agreed strings with the
/// contiguous caps and messages; disagreement and over-cap
/// tables refuse instead of naming decoy libraries.
#[derive(Debug, Clone, Copy)]
enum Shift {
    NoLoad,
    Section,
    PastLoad,
    /// A second `PT_DYNAMIC`: the file's own view doubts every range.
    SecondDynamic,
}

#[test]
fn ranged_needed_libraries_mirror_the_contiguous_caps() {
    fn ranged(dynamic: Vec<u8>, dynstr: Vec<u8>) -> RangedElf {
        // Parseable tags first (DT_SYMTAB/DT_STRTAB/DT_STRSZ): the
        // loader-string range is bounded by DT_STRSZ, never the
        // whole section span (the unparseable-tags refusal pin
        // below covers the None arm).
        let mut with_tags = entry(6, 0x1000);
        with_tags.extend(entry(5, 0x2000));
        with_tags.extend(entry(10, dynstr.len() as u64));
        with_tags.extend(dynamic);
        let dynstr_span = (0x2000, dynstr.len() as u64);
        RangedElf {
            class64: true,
            abi: ElfAbi::Lp64,
            dynamic_count: 1,
            // One load maps the strings at their own file offset, so
            // the loader view lands `[DT_STRTAB, + DT_STRSZ)` on them.
            loads: vec![RangedLoad {
                vaddr: 0x1000,
                offset: 0x1000,
                filesz: 0x1_0000,
                memsz: 0x1_0000,
                flags: 4,
            }],
            sections: Vec::new(),
            dynamic_bytes: with_tags,
            has_dynamic_segment: true,
            dynamic_table: RangedTable::Complete,
            dynsym: Vec::new(),
            dynsym_span: (0, 0),
            dynsym_table: RangedTable::Absent,
            dynstr,
            dynstr_span,
            dynstr_table: RangedTable::Complete,
            symtab: Vec::new(),
            symtab_table: RangedTable::Absent,
            symtab_strtab: Vec::new(),
            symtab_strtab_table: RangedTable::Absent,
            interp: Vec::new(),
            executable_ranges: Vec::new(),
            shstrtab: Vec::new(),
            shstrtab_table: RangedTable::Absent,
            ehdr_len: 64,
            phoff: 64,
            phdr_bytes: 0,
            phnum: 0,
            file_len: 0,
        }
    }
    fn entry(tag: i64, value: u64) -> Vec<u8> {
        let mut bytes = tag.to_le_bytes().to_vec();
        bytes.extend_from_slice(&value.to_le_bytes());
        bytes
    }
    let dynamic = [
        entry(1, 1),  // DT_NEEDED -> "libdep.so"
        entry(1, 11), // DT_NEEDED -> "libother.so"
        entry(0, 0),
    ]
    .concat();
    let dynstr = b"\0libdep.so\0libother.so\0".to_vec();
    assert_eq!(
        needed_libraries_in_ranged(&ranged(dynamic.clone(), dynstr.clone()), true).unwrap(),
        ["libdep.so", "libother.so"]
    );
    // Disagreement names decoy libraries nothing.
    let error =
        needed_libraries_in_ranged(&ranged(dynamic.clone(), dynstr.clone()), false).unwrap_err();
    assert!(error.contains("disagree"), "decoys refuse: {error}");
    // Ruling (b): strings the loader view does not land
    // `[DT_STRTAB, + DT_STRSZ)` on refuse even under a caller-asserted
    // agreement — no load, a moved section, a range past the load, or a
    // second `PT_DYNAMIC` carried by the `RangedElf` itself.
    for shift in [
        Shift::NoLoad,
        Shift::Section,
        Shift::PastLoad,
        Shift::SecondDynamic,
    ] {
        let mut moved = ranged(dynamic.clone(), dynstr.clone());
        match shift {
            Shift::NoLoad => moved.loads.clear(),
            Shift::Section => moved.dynstr_span.0 += 1,
            Shift::PastLoad => moved.loads[0].filesz = 0x1000 + 4,
            Shift::SecondDynamic => moved.dynamic_count = 2,
        }
        let error = needed_libraries_in_ranged(&moved, true).unwrap_err();
        assert_eq!(error, "invalid DT_NEEDED string", "{shift:?}");
    }
    // Unparseable tags refuse even under a caller-asserted
    // agreement: no fallback widens strings to the section span.
    let mut tagless = ranged(dynamic.clone(), dynstr.clone());
    tagless.dynamic_bytes = [entry(1, 1), entry(0, 0)].concat();
    let error = needed_libraries_in_ranged(&tagless, true).unwrap_err();
    assert_eq!(error, "invalid DT_NEEDED string", "no unbounded fallback");
    // A truncated string table refuses with the span-cap family.
    let mut truncated = ranged(dynamic.clone(), dynstr.clone());
    truncated.dynstr_table = RangedTable::Truncated;
    let error = needed_libraries_in_ranged(&truncated, true).unwrap_err();
    assert!(
        error.starts_with("ELF dynamic-string table is "),
        "truncation is a table-cap refusal: {error}"
    );
    // The contiguous caps and messages, byte for byte.
    let flood = (0..MAX_DT_NEEDED_ENTRIES + 1)
        .flat_map(|_| entry(1, 1))
        .chain(entry(0, 0))
        .collect::<Vec<_>>();
    let error = needed_libraries_in_ranged(&ranged(flood, dynstr.clone()), true).unwrap_err();
    assert_eq!(
        error,
        format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}")
    );
    let long = vec![b'x'; MAX_DT_NEEDED_NAME_BYTES + 1];
    let mut dynstr = b"\0".to_vec();
    dynstr.extend_from_slice(&long);
    dynstr.push(0);
    let long_dynamic = [entry(1, 1), entry(0, 0)].concat();
    let error = needed_libraries_in_ranged(&ranged(long_dynamic, dynstr), true).unwrap_err();
    assert_eq!(
        error,
        format!("DT_NEEDED name exceeds {MAX_DT_NEEDED_NAME_BYTES} bytes")
    );
    assert_eq!(
        needed_libraries_in_ranged(
            &ranged(
                [entry(0, 0), vec![0u8; 7]].concat(),
                b"\0libdep.so\0".to_vec()
            ),
            true
        )
        .unwrap_err(),
        "invalid ELF dynamic table"
    );
}

#[test]
fn ranged_fetch_fails_a_hundred_first_consecutive_interrupts() {
    // Valid bytes wait behind the storm: without the budget the
    // fetch reads through and succeeds, so a removed counter
    // fails here instead of hanging.
    let file = std::fs::File::open("/bin/true").unwrap();
    let mut faults = 101u32;
    let error = fetch_ranged_elf(&file, |file, bytes, offset| {
        if faults > 0 {
            faults -= 1;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "hostile",
            ));
        }
        file.read_at(bytes, offset)
    })
    .unwrap_err();
    assert!(
        error.contains("read failed"),
        "a hundred consecutive interrupts fail the fetch: {error}"
    );
}

#[test]
fn loop_pread_pin_is_a_hundred_first_consecutive_interrupts() {
    let mut faults = 101u32;
    let mut reader = |bytes: &mut [u8], _: u64| {
        if faults > 0 {
            faults -= 1;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "hostile",
            ));
        }
        bytes.fill(0xA5);
        Ok(bytes.len())
    };
    let error = loop_pread(&mut reader, &mut [0u8; 8], 0).unwrap_err();
    assert!(error.contains("read failed"), "the pin names it: {error}");
    // A hundred storms still read.
    let mut faults = 100u32;
    let mut reader = |bytes: &mut [u8], _: u64| {
        if faults > 0 {
            faults -= 1;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "hostile",
            ));
        }
        bytes.fill(0xA5);
        Ok(bytes.len())
    };
    assert_eq!(loop_pread(&mut reader, &mut [0u8; 8], 0).unwrap(), 8);
}

#[test]
fn agreement_probe_pin_is_a_hundred_first_consecutive_interrupts() {
    use std::cell::RefCell;
    let file = std::fs::File::open("/bin/true").unwrap();
    let mut faults = 101u32;
    let reader = RefCell::new(|file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if faults > 0 {
            faults -= 1;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "hostile",
            ));
        }
        file.read_at(bytes, offset)
    });
    assert!(
        agreement_probe_at(&file, 0, 16, &reader).is_none(),
        "the 101st consecutive interrupt doubts the probe"
    );
    // A hundred storms still probe.
    let mut faults = 100u32;
    let reader = RefCell::new(|file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if faults > 0 {
            faults -= 1;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "hostile",
            ));
        }
        file.read_at(bytes, offset)
    });
    assert!(
        agreement_probe_at(&file, 0, 16, &reader).is_some(),
        "a hundred interrupts still probe"
    );
}

#[test]
fn agreement_probe_returns_the_requested_bytes_or_none() {
    use std::cell::RefCell;
    let dir = std::env::temp_dir().join("p11scope-probe-exact");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("probe.bin");
    let bytes: Vec<u8> = (0..812u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let reader = RefCell::new(|file: &std::fs::File, slot: &mut [u8], offset: u64| {
        file.read_at(slot, offset)
    });
    // A real hash-array read is hundreds of bytes: the probe
    // honors the exact bounded request, never a silent prefix.
    assert_eq!(
        agreement_probe_at(&file, 0, 812, &reader).as_deref(),
        Some(bytes.as_slice()),
        "the probe returns the full requested array"
    );
    // Short of the request doubts: past-EOF bytes are `None`,
    // never a truncated prefix the validators could misread.
    assert!(
        agreement_probe_at(&file, 0, 813, &reader).is_none(),
        "a short read doubts instead of truncating"
    );
    assert!(
        agreement_probe_at(&file, 800, 16, &reader).is_none(),
        "a tail overrun doubts instead of truncating"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ranged_export_walk_floods_past_the_per_name_bound() {
    fn walk_with_twins(twins: usize) -> crate::elf::ExportWalk {
        let mut dynsym = Vec::new();
        for _ in 0..twins {
            // st_name = 1 ("x"), FUNC|GLOBAL, shndx 1, value 0x1000.
            dynsym.extend_from_slice(&1u32.to_le_bytes());
            dynsym.push(0x12);
            dynsym.push(0);
            dynsym.extend_from_slice(&1u16.to_le_bytes());
            dynsym.extend_from_slice(&0x1000u64.to_le_bytes());
            dynsym.extend_from_slice(&0u64.to_le_bytes());
        }
        let ranged = RangedElf {
            class64: true,
            abi: ElfAbi::Lp64,
            dynamic_count: 1,
            loads: vec![RangedLoad {
                vaddr: 0,
                offset: 0,
                filesz: 0x10000,
                memsz: 0x10000,
                flags: 5,
            }],
            sections: Vec::new(),
            dynamic_bytes: Vec::new(),
            has_dynamic_segment: false,
            dynamic_table: RangedTable::Absent,
            dynsym,
            dynsym_span: (0, 0),
            dynsym_table: RangedTable::Complete,
            dynstr: b"\0x\0".to_vec(),
            dynstr_span: (0, 0),
            dynstr_table: RangedTable::Complete,
            symtab: Vec::new(),
            symtab_table: RangedTable::Absent,
            symtab_strtab: Vec::new(),
            symtab_strtab_table: RangedTable::Absent,
            interp: Vec::new(),
            executable_ranges: Vec::new(),
            shstrtab: Vec::new(),
            shstrtab_table: RangedTable::Absent,
            ehdr_len: 64,
            phoff: 64,
            phdr_bytes: 0,
            phnum: 0,
            file_len: 0,
        };
        ranged_export_walk(&ranged, &["x"])
    }
    let kept = walk_with_twins(16);
    assert_eq!(kept.exports.len(), 16);
    assert!(!kept.duplicate_flood, "16 twins are within the bound");
    let flood = walk_with_twins(17);
    assert!(flood.duplicate_flood, "the 17th twin floods");
    assert!(flood.witness_fault, "a flood faults the witness too");
    assert_eq!(flood.exports.len(), 16, "the walk keeps the bound");
}

#[test]
fn ranged_export_walk_separates_ifunc_from_definitions() {
    // One FUNC twin (info 0x12) and one IFUNC twin (info 0x1a) of "x":
    // both count as exports, but only the FUNC offset may witness.
    let mut dynsym = Vec::new();
    for (info, value) in [(0x12u8, 0x1000u64), (0x1a, 0x2000)] {
        dynsym.extend_from_slice(&1u32.to_le_bytes());
        dynsym.push(info);
        dynsym.push(0);
        dynsym.extend_from_slice(&1u16.to_le_bytes());
        dynsym.extend_from_slice(&value.to_le_bytes());
        dynsym.extend_from_slice(&0u64.to_le_bytes());
    }
    let ranged = RangedElf {
        class64: true,
        abi: ElfAbi::Lp64,
        dynamic_count: 1,
        loads: vec![RangedLoad {
            vaddr: 0,
            offset: 0,
            filesz: 0x10000,
            memsz: 0x10000,
            flags: 5,
        }],
        sections: Vec::new(),
        dynamic_bytes: Vec::new(),
        has_dynamic_segment: false,
        dynamic_table: RangedTable::Absent,
        dynsym,
        dynsym_span: (0, 0),
        dynsym_table: RangedTable::Complete,
        dynstr: b"\0x\0".to_vec(),
        dynstr_span: (0, 0),
        dynstr_table: RangedTable::Complete,
        symtab: Vec::new(),
        symtab_table: RangedTable::Absent,
        symtab_strtab: Vec::new(),
        symtab_strtab_table: RangedTable::Absent,
        interp: Vec::new(),
        executable_ranges: Vec::new(),
        shstrtab: Vec::new(),
        shstrtab_table: RangedTable::Absent,
        ehdr_len: 64,
        phoff: 64,
        phdr_bytes: 0,
        phnum: 0,
        file_len: 0,
    };
    let walk = ranged_export_walk(&ranged, &["x"]);
    assert_eq!(walk.exports.len(), 2, "FUNC and IFUNC both count");
    assert_eq!(
        walk.definition_exports,
        [("x".to_string(), 0x1000)],
        "only the FUNC twin witnesses: the IFUNC offset is its resolver"
    );
}

#[test]
fn whitelist_classifier_admits_only_plain_entry_points() {
    use WhitelistClass::{Absent, Count, PresentUncovered};
    // (info, other, shndx, value) -> class.
    let cases: &[(u8, u8, u16, u64, WhitelistClass)] = &[
        (0x12, 0, 1, 0x1000, Count),                 // GLOBAL FUNC, default vis
        (0x22, 0, 1, 0x1000, Count),                 // WEAK FUNC
        (0x1a, 0, 1, 0x1000, Count),                 // GLOBAL IFUNC
        (0x2a, 3, 1, 0x1000, Count),                 // WEAK IFUNC, protected vis
        (0x12, 3, 1, 0x1000, Count),                 // GLOBAL FUNC, protected vis
        (0x12, 0, 0, 0x1000, Absent),                // UNDEF import
        (0x02, 0, 1, 0x1000, PresentUncovered),      // LOCAL FUNC
        (0x12, 2, 1, 0x1000, PresentUncovered),      // HIDDEN
        (0x12, 1, 1, 0x1000, PresentUncovered),      // INTERNAL
        (0x12, 0, 1, 0, PresentUncovered),           // zero value
        (0x11, 0, 1, 0x1000, PresentUncovered),      // OBJECT
        (0x10, 0, 1, 0x1000, PresentUncovered),      // NOTYPE
        (0x16, 0, 1, 0x1000, PresentUncovered),      // TLS
        (0x12, 0, 0xfff1, 0x1000, PresentUncovered), // ABS
        (0x12, 0, 0xfff2, 0x1000, PresentUncovered), // COMMON
        (0xa2, 0, 1, 0x1000, PresentUncovered),      // GNU_UNIQUE
    ];
    for (info, other, shndx, value, expected) in cases {
        assert_eq!(
            classify_dynsym(*info, *other, *shndx, *value),
            *expected,
            "info={info:#x} other={other} shndx={shndx:#x} value={value:#x}"
        );
    }
}

/// The two data models and both name-index formats must drive the
/// same positioned fetch in the same order. No target mappings.
#[test]
fn span_selection_keeps_both_classes_and_every_payload_distinct() {
    for wide in [false, true] {
        for extended in [false, true] {
            use crate::elf::file_build::fixture::{Model, NAMES, SECTIONS};
            let ph = if wide { 56 } else { 32 };
            let sh = if wide { 64 } else { 40 };
            let sym = if wide { 24 } else { 16 };
            let dy = if wide { 96 } else { 48 };
            let elf = Model::new(wide, extended, false).data;
            let path = scratch("distinct-payloads");
            std::fs::write(&path, elf).unwrap();
            let file = std::fs::File::open(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let mut requests = vec![];
            let data = fetch_ranged_elf(&file, |file, buf, off| {
                requests.push((off, buf.len()));
                plain_reader(file, buf, off)
            })
            .unwrap();
            let mut expected = vec![(0, 64)];
            if extended {
                expected.push((SECTIONS as u64, sh));
            }
            expected.extend([
                (64, ph * 3),
                (SECTIONS as u64, sh * 11),
                (704, sym * 2),
                (800, 19),
                (904, sym * 2),
                (1000, 7),
                (1100, NAMES.len()),
                (1200, dy),
                (1300, 12),
            ]);
            assert_eq!(requests, expected);
            assert_eq!(data.abi, if wide { ElfAbi::Lp64 } else { ElfAbi::Ilp32 });
            assert_eq!(data.loads.len(), 1);
            assert_eq!(data.executable_ranges, [(0, 4096)]);
            assert_eq!(
                (data.phnum, data.phoff, data.phdr_bytes),
                (3, 64, (ph * 3) as u64)
            );
            assert_eq!(
                (data.dynsym_span, data.dynstr_span),
                ((704, (sym * 2) as u64), (800, 19))
            );
            assert_eq!(data.dynamic_count, 1);
            assert!(data.has_dynamic_segment);
            assert_eq!((data.dynsym[sym], data.symtab[sym]), (1, 0));
            assert_eq!(data.dynstr, b"\0C_GetFunctionList\0");
            assert_eq!(data.symtab_strtab, b"\0other\0");
            assert_eq!(data.shstrtab, NAMES);
            assert_eq!(data.dynamic_bytes[0], 6);
            assert_eq!(data.interp, b"/lib/loader\0");
        }
    }
}
