//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Walks over fetched ranges: export matching, defined-symbol
//! lookup, the section/dynamic agreement, and the ranged
//! `DT_NEEDED` read. The walks mirror `object`'s section-driven
//! semantics exactly; the fetch lives in [`crate::ranged`], which
//! re-exports these so callers keep their paths.

// The defined-side walkers stay unit-tested until the defined-side
// dispatch lands.
#![allow(dead_code)]

use crate::elf::{
    MAX_DT_NEEDED_ENTRIES, MAX_DT_NEEDED_NAME_BYTES, MAX_DT_NEEDED_TOTAL_BYTES,
    MAX_DYNAMIC_ENTRIES_SCANNED, MAX_EXPORT_DUPLICATES_PER_NAME, SymbolFact, SymbolViewSpans,
    SymbolViews, dynamic_symbol_views_agree, found_names_resolve,
};
use crate::ranged::{
    RANGED_DYNAMIC_BYTES, RANGED_SYMBOL_SPAN_BYTES, RangedElf, RangedLoad, RangedTable,
};
use object::elf;

/// One parsed symbol: name offset, type/binding, section index and value.
pub(crate) struct RangedSymbol {
    pub(crate) name_off: u32,
    pub(crate) info: u8,
    pub(crate) shndx: u16,
    pub(crate) value: u64,
}

pub(crate) fn parse_symbol(entry: &[u8], class64: bool) -> Option<RangedSymbol> {
    if class64 {
        if entry.len() < 24 {
            return None;
        }
        Some(RangedSymbol {
            name_off: u32::from_le_bytes(entry[0..4].try_into().unwrap()),
            info: entry[4],
            shndx: u16::from_le_bytes(entry[6..8].try_into().unwrap()),
            value: u64::from_le_bytes(entry[8..16].try_into().unwrap()),
        })
    } else {
        if entry.len() < 16 {
            return None;
        }
        Some(RangedSymbol {
            name_off: u32::from_le_bytes(entry[0..4].try_into().unwrap()),
            info: entry[12],
            shndx: u16::from_le_bytes(entry[14..16].try_into().unwrap()),
            value: u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64,
        })
    }
}

/// `object`'s `is_definition`, over fetched bytes: not undefined and
/// not reserved (except the extended-index marker); functions,
/// objects and untyped symbols count, mapping symbols (`$`-prefixed
/// local untyped) do not — with an unreadable name counting as a
/// definition, exactly as the original (the caller faults the name
/// separately).
pub(crate) fn ranged_is_definition(symbol: &RangedSymbol, strings: &[u8]) -> bool {
    if symbol.shndx == elf::SHN_UNDEF
        || (symbol.shndx >= elf::SHN_LORESERVE && symbol.shndx != elf::SHN_XINDEX)
    {
        return false;
    }
    let symbol_type = symbol.info & 0xf;
    let bind = symbol.info >> 4;
    if symbol_type == elf::STT_NOTYPE && bind == elf::STB_LOCAL {
        let Ok(name) = ranged_name(symbol.name_off, strings) else {
            return true;
        };
        return !name.starts_with('$');
    }
    symbol_type == elf::STT_FUNC || symbol_type == elf::STT_OBJECT || symbol_type == elf::STT_NOTYPE
}

/// `object`'s NUL-and-UTF-8 name: bytes from the offset to the first
/// NUL inside the strings, valid UTF-8. Anything else faults the
/// walk, exactly as the original.
fn ranged_name(name_off: u32, strings: &[u8]) -> Result<&str, ()> {
    let at = name_off as usize;
    if at >= strings.len() {
        return Err(());
    }
    let end = strings[at..].iter().position(|byte| *byte == 0).ok_or(())?;
    std::str::from_utf8(&strings[at..at + end]).map_err(|_| ())
}

/// `file_offset` over ranged loads: the first segment in program
/// order whose memory range contains the address with the delta
/// inside its file range.
fn ranged_file_offset(loads: &[RangedLoad], address: u64) -> Option<u64> {
    loads.iter().find_map(|load| {
        let end = load.vaddr.checked_add(load.memsz)?;
        if !(load.vaddr..end).contains(&address) {
            return None;
        }
        let delta = address - load.vaddr;
        (delta < load.filesz).then(|| load.offset.checked_add(delta))?
    })
}

/// `load_memory_contains` over ranged loads: a PT_LOAD memory range
/// covering the whole `[address, end)`.
fn ranged_load_memory_contains(loads: &[RangedLoad], address: u64, end: u64) -> bool {
    loads.iter().any(|load| {
        load.vaddr <= address
            && load
                .vaddr
                .checked_add(load.memsz)
                .is_some_and(|segment_end| end <= segment_end)
    })
}

/// The exports walk over fetched bytes, mirroring
/// `exports_matching_in_object`: dynamic symbols in table order,
/// unreadable names fault, getter names record whatever their type,
/// wanted definitions translate (untranslatable ones fault), and the
/// match cap faults past it while the walk continues. Truncated
/// spans fault up front: found positives stay sound, misses doubt.
pub(crate) fn ranged_export_walk(ranged: &RangedElf, wanted: &[&str]) -> crate::elf::ExportWalk {
    let mut found = Vec::new();
    let mut getter_present = false;
    let mut duplicate_flood = false;
    let mut witness_fault = ranged.dynsym_table == RangedTable::Truncated
        || ranged.dynstr_table == RangedTable::Truncated;
    let mut twins: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let stride = if ranged.class64 { 24 } else { 16 };
    for entry in ranged.dynsym.chunks_exact(stride) {
        let Some(symbol) = parse_symbol(entry, ranged.class64) else {
            witness_fault = true;
            continue;
        };
        let Ok(name) = ranged_name(symbol.name_off, &ranged.dynstr) else {
            witness_fault = true;
            continue;
        };
        if name == "C_GetInterface" || name == "C_GetInterfaceList" {
            getter_present = true;
        }
        if !wanted.contains(&name) || !ranged_is_definition(&symbol, &ranged.dynstr) {
            continue;
        }
        if let Some(offset) = ranged_file_offset(&ranged.loads, symbol.value) {
            let twins = twins.entry(name).or_insert(0);
            *twins += 1;
            if *twins > MAX_EXPORT_DUPLICATES_PER_NAME {
                duplicate_flood = true;
                witness_fault = true;
            } else {
                found.push((name.to_string(), offset));
            }
        } else {
            witness_fault = true;
        }
    }
    crate::elf::ExportWalk {
        exports: found,
        getter_present,
        witness_fault,
        duplicate_flood,
    }
}

/// `defined_symbol` over fetched bytes: dynamic then static symbols
/// in table order, first file-offset translation wins, differing
/// duplicates refuse. A truncated static table walks what's there;
/// the caller doubts the miss through `defined_complete`.
pub(crate) fn ranged_defined_symbol(
    ranged: &RangedElf,
    name: &str,
) -> Result<Option<SymbolFact>, String> {
    let stride = if ranged.class64 { 24 } else { 16 };
    let mut found = None;
    for (table, strings) in [
        (&ranged.dynsym, &ranged.dynstr),
        (&ranged.symtab, &ranged.symtab_strtab),
    ] {
        for entry in table.chunks_exact(stride) {
            let Some(symbol) = parse_symbol(entry, ranged.class64) else {
                continue;
            };
            if ranged_name(symbol.name_off, strings) != Ok(name)
                || !ranged_is_definition(&symbol, strings)
            {
                continue;
            }
            let Some(file_offset) = ranged_file_offset(&ranged.loads, symbol.value) else {
                continue;
            };
            let fact = SymbolFact {
                virtual_address: symbol.value,
                file_offset,
            };
            match found {
                None => found = Some(fact),
                Some(previous) if previous == fact => {}
                Some(_) => {
                    return Err(format!(
                        "ELF contains duplicate definitions of symbol {name:?}"
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// `defined_symbol_virtual_address` over fetched bytes: like
/// `ranged_defined_symbol` but the complete value must lie in
/// `PT_LOAD` memory (zero-filled BSS accepted).
pub(crate) fn ranged_defined_symbol_virtual_address(
    ranged: &RangedElf,
    name: &str,
    size: usize,
) -> Result<Option<u64>, String> {
    let size = u64::try_from(size).map_err(|_| "symbol size does not fit u64")?;
    let stride = if ranged.class64 { 24 } else { 16 };
    let mut found = None;
    for (table, strings) in [
        (&ranged.dynsym, &ranged.dynstr),
        (&ranged.symtab, &ranged.symtab_strtab),
    ] {
        for entry in table.chunks_exact(stride) {
            let Some(symbol) = parse_symbol(entry, ranged.class64) else {
                continue;
            };
            if ranged_name(symbol.name_off, strings) != Ok(name)
                || !ranged_is_definition(&symbol, strings)
            {
                continue;
            }
            let address = symbol.value;
            let end = address
                .checked_add(size)
                .ok_or_else(|| format!("symbol {name:?} memory range overflows u64"))?;
            if !ranged_load_memory_contains(&ranged.loads, address, end) {
                continue;
            }
            match found {
                None => found = Some(address),
                Some(previous) if previous == address => {}
                Some(_) => {
                    return Err(format!(
                        "ELF contains duplicate definitions of symbol {name:?}"
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// The loader triples and section spans the ranged agreement
/// proofs share: one view feeds the extent proof and the resolution
/// proof, so the two verdicts can never read different tables.
fn ranged_symbol_view_inputs(ranged: &RangedElf) -> (Vec<(u64, u64, u64)>, SymbolViewSpans) {
    let loads: Vec<(u64, u64, u64)> = ranged
        .loads
        .iter()
        .map(|load| (load.vaddr, load.offset, load.filesz))
        .collect();
    let span_of = |wanted: u32| {
        ranged
            .sections
            .iter()
            .find(|section| section.section_type == wanted)
            .map(|section| (section.offset, section.size))
    };
    (
        loads,
        SymbolViewSpans {
            dynsym: ranged.dynsym_span,
            strtab: ranged.dynstr_span,
            hash: span_of(elf::SHT_HASH),
            gnu_hash: span_of(elf::SHT_GNU_HASH),
        },
    )
}

/// Section/dynamic agreement over fetched ranges: the same
/// [`dynamic_symbol_views_agree`] the contiguous path runs, with
/// hash bytes read at their offsets. The spans are the original
/// section claims (not the fetched bytes): truncated spans fault
/// the walk separately, so the agreement compares claims to claims.
pub(crate) fn ranged_dynamic_agreement(
    ranged: &RangedElf,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> bool {
    let (loads, spans) = ranged_symbol_view_inputs(ranged);
    dynamic_symbol_views_agree(
        &loads,
        spans,
        &ranged.dynamic_bytes,
        ranged.class64,
        read_at,
    )
}

/// Found-name resolution over fetched ranges: the same
/// [`found_names_resolve`] the contiguous path runs, with hash
/// bytes read at their offsets and the fetched symbol bytes for
/// name compares. Every found export must resolve through a
/// present hash form, else the positive is unproven.
pub(crate) fn ranged_found_exports_resolve(
    ranged: &RangedElf,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    names: &[&str],
) -> bool {
    let (loads, spans) = ranged_symbol_view_inputs(ranged);
    let views = SymbolViews {
        loads: &loads,
        spans,
        dynamic: &ranged.dynamic_bytes,
        class64: ranged.class64,
        dynsym: &ranged.dynsym,
        dynstr: &ranged.dynstr,
    };
    found_names_resolve(&views, read_at, names)
}

/// Whether defined-symbol answers over these ranges are complete:
/// every present table fetched whole. Absent tables are complete
/// (nothing to see); truncated ones are not.
pub(crate) fn ranged_defined_complete(ranged: &RangedElf) -> bool {
    for table in [
        ranged.dynsym_table,
        ranged.dynstr_table,
        ranged.symtab_table,
        ranged.symtab_strtab_table,
    ] {
        if table == RangedTable::Truncated {
            return false;
        }
    }
    true
}

/// Whether an exports answer walked from these ranges is
/// authoritative: the exact mirror of the contiguous prefix rule.
/// Truncated spans and faulted walks doubt; without a dynamic segment
/// the loader resolves nothing further, so a clean miss is a certain
/// negative. A dynamic segment without a symbol table doubts: the
/// loader resolves dynamic symbols without sections (stripped
/// libraries still load), so the section-driven miss cannot clear —
/// and without a section view there is nothing for agreement to
/// check. Otherwise the section view must agree with the
/// dynamic-segment view.
pub(crate) fn ranged_exports_authoritative(
    ranged: &RangedElf,
    agree: bool,
    witness_fault: bool,
) -> bool {
    let whole = !matches!(ranged.dynsym_table, RangedTable::Truncated)
        && !matches!(ranged.dynstr_table, RangedTable::Truncated);
    let dynsym_present = !matches!(ranged.dynsym_table, RangedTable::Absent);
    if !whole || witness_fault {
        false
    } else if !ranged.has_dynamic_segment {
        true
    } else if !dynsym_present {
        false
    } else {
        agree
    }
}

/// DT_NEEDED names from fetched ranges: the dynamic array's
/// `DT_NEEDED` entries resolved against the fetched dynamic
/// strings. Runs only when the section and dynamic views agree —
/// the agreement establishes the fetched strings ARE the loader's
/// `DT_STRTAB` — so a decoy string table refuses instead of naming
/// decoy libraries. Every allocation mirrors the contiguous caps
/// with the same messages: scanned entries, kept names, each name's
/// length, and their total, plus UTF-8. Over-cap tables refuse with
/// the table-cap family's named reasons; a short dynamic array never
/// reaches here (the fetch refuses it as corrupt).
pub(crate) fn needed_libraries_in_ranged(
    ranged: &RangedElf,
    agree: bool,
) -> Result<Vec<String>, String> {
    if !ranged.has_dynamic_segment {
        return Ok(Vec::new());
    }
    if !agree {
        return Err(
            "scattered proof only: the section and dynamic-segment views disagree; needed libraries are unproven"
                .to_string(),
        );
    }
    if ranged.dynamic_table == RangedTable::Truncated {
        return Err(format!(
            "ELF dynamic table is past the {RANGED_DYNAMIC_BYTES}-byte cap; needed libraries are unproven"
        ));
    }
    if ranged.dynstr_table == RangedTable::Truncated {
        return Err(format!(
            "ELF dynamic-string table is past the {RANGED_SYMBOL_SPAN_BYTES}-byte span cap; needed libraries are unproven"
        ));
    }
    if ranged.dynstr_table != RangedTable::Complete {
        return Err("invalid DT_NEEDED string".to_string());
    }
    let entry_size = if ranged.class64 { 16usize } else { 8usize };
    if !ranged.dynamic_bytes.len().is_multiple_of(entry_size) {
        return Err("invalid ELF dynamic table".to_string());
    }
    let mut needed = Vec::new();
    let mut scanned = 0usize;
    let mut total_name_bytes = 0usize;
    for chunk in ranged.dynamic_bytes.chunks_exact(entry_size) {
        scanned += 1;
        if scanned > MAX_DYNAMIC_ENTRIES_SCANNED {
            return Err(format!(
                "ELF dynamic table exceeds {MAX_DYNAMIC_ENTRIES_SCANNED} entries"
            ));
        }
        let (tag, value) = if ranged.class64 {
            (
                i64::from_le_bytes(chunk[0..8].try_into().unwrap()),
                u64::from_le_bytes(chunk[8..16].try_into().unwrap()),
            )
        } else {
            (
                i32::from_le_bytes(chunk[0..4].try_into().unwrap()) as i64,
                u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as u64,
            )
        };
        if tag != elf::DT_NEEDED {
            continue;
        }
        if needed.len() >= MAX_DT_NEEDED_ENTRIES {
            return Err(format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"));
        }
        let at = usize::try_from(value).map_err(|_| "invalid DT_NEEDED string".to_string())?;
        let tail = ranged
            .dynstr
            .get(at..)
            .ok_or_else(|| "invalid DT_NEEDED string".to_string())?;
        let end = tail
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| "invalid DT_NEEDED string".to_string())?;
        let bytes = &tail[..end];
        if bytes.len() > MAX_DT_NEEDED_NAME_BYTES {
            return Err(format!(
                "DT_NEEDED name exceeds {MAX_DT_NEEDED_NAME_BYTES} bytes"
            ));
        }
        total_name_bytes = total_name_bytes.saturating_add(bytes.len());
        if total_name_bytes > MAX_DT_NEEDED_TOTAL_BYTES {
            return Err(format!(
                "DT_NEEDED names exceed {MAX_DT_NEEDED_TOTAL_BYTES} bytes total"
            ));
        }
        let name = std::str::from_utf8(bytes)
            .map_err(|_| "DT_NEEDED name is not valid UTF-8".to_string())?;
        needed.push(name.to_string());
    }
    Ok(needed)
}

#[cfg(test)]
mod tests {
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
                ranged_dynamic_agreement(&ranged, &read_at),
                crate::elf::exports_proof_within_prefix(&bytes),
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
        for entry in [
            "fn fetch_ranged_elf(",
            "fn fetch_ranged_elf_with_agreement(",
        ] {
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
    #[test]
    fn ranged_needed_libraries_mirror_the_contiguous_caps() {
        fn ranged(dynamic: Vec<u8>, dynstr: Vec<u8>) -> RangedElf {
            RangedElf {
                class64: true,
                abi: ElfAbi::Lp64,
                loads: Vec::new(),
                sections: Vec::new(),
                dynamic_bytes: dynamic,
                has_dynamic_segment: true,
                dynamic_table: RangedTable::Complete,
                dynsym: Vec::new(),
                dynsym_span: (0, 0),
                dynsym_table: RangedTable::Absent,
                dynstr,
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
        let error = needed_libraries_in_ranged(&ranged(dynamic.clone(), dynstr.clone()), false)
            .unwrap_err();
        assert!(error.contains("disagree"), "decoys refuse: {error}");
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
        let error = needed_libraries_in_ranged(&ranged(entry(1, 1), dynstr), true).unwrap_err();
        assert_eq!(
            error,
            format!("DT_NEEDED name exceeds {MAX_DT_NEEDED_NAME_BYTES} bytes")
        );
        assert_eq!(
            needed_libraries_in_ranged(&ranged(vec![0u8; 7], b"\0libdep.so\0".to_vec()), true)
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
}
