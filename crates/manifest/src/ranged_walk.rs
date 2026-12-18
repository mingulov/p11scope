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
use crate::elf_hash::HashReads;
use crate::ranged::{
    RANGED_DYNAMIC_BYTES, RANGED_SYMBOL_SPAN_BYTES, RangedElf, RangedLoad, RangedTable,
};
use object::elf;

/// One parsed symbol: name offset, type/binding, other
/// (visibility), section index and value.
pub(crate) struct RangedSymbol {
    pub(crate) name_off: u32,
    pub(crate) info: u8,
    pub(crate) other: u8,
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
            other: entry[5],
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
            other: entry[13],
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

/// Where a dynamic symbol falls in the fix4 export whitelist: a
/// plain loader-resolved entry point ([`WhitelistClass::Count`]), a
/// present-but-uncovered name that doubts any miss
/// ([`WhitelistClass::PresentUncovered`]), or an import that says
/// nothing ([`WhitelistClass::Absent`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WhitelistClass {
    Count,
    PresentUncovered,
    Absent,
}

/// The fix4 export whitelist over one raw dynamic-symbol entry: a
/// defined function (`STT_FUNC`) or indirect function
/// (`STT_GNU_IFUNC`) with global or weak binding, default or
/// protected visibility, and a nonzero value. Anything else present
/// — local bindings, hidden visibility, object/notype/tls types,
/// absolute or common symbols, zero values — is loader-invisible or
/// outside the plain case, so a miss over it is UNPROVEN, never
/// certain. Only `SHN_UNDEF` imports are absent. This deliberately
/// stops modelling the loader: the whitelist admits the plain
/// common case and doubts every other shape by name.
pub(crate) fn classify_dynsym(info: u8, other: u8, shndx: u16, value: u64) -> WhitelistClass {
    if shndx == elf::SHN_UNDEF {
        return WhitelistClass::Absent;
    }
    if shndx >= elf::SHN_LORESERVE && shndx != elf::SHN_XINDEX {
        return WhitelistClass::PresentUncovered;
    }
    let symbol_type = info & 0xf;
    if symbol_type != elf::STT_FUNC && symbol_type != elf::STT_GNU_IFUNC {
        return WhitelistClass::PresentUncovered;
    }
    let bind = info >> 4;
    if bind != elf::STB_GLOBAL && bind != elf::STB_WEAK {
        return WhitelistClass::PresentUncovered;
    }
    let visibility = other & 0x3;
    if visibility != elf::STV_DEFAULT && visibility != elf::STV_PROTECTED {
        return WhitelistClass::PresentUncovered;
    }
    if value == 0 {
        return WhitelistClass::PresentUncovered;
    }
    WhitelistClass::Count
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
    let loader = ranged.loader_view();
    let mut found = Vec::new();
    let mut definitions = Vec::new();
    let mut uncovered = false;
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
        if !wanted.contains(&name) {
            continue;
        }
        match classify_dynsym(symbol.info, symbol.other, symbol.shndx, symbol.value) {
            WhitelistClass::Absent => {}
            WhitelistClass::PresentUncovered => {
                uncovered = true;
            }
            WhitelistClass::Count => {
                if let Some(offset) = loader.file_offset(symbol.value, 1) {
                    let twins = twins.entry(name).or_insert(0);
                    *twins += 1;
                    if *twins > MAX_EXPORT_DUPLICATES_PER_NAME {
                        duplicate_flood = true;
                        witness_fault = true;
                    } else {
                        found.push((name.to_string(), offset));
                        // Only a plain FUNC definition may witness a
                        // table: an IFUNC offset is its resolver.
                        if symbol.info & 0xf == elf::STT_FUNC {
                            definitions.push((name.to_string(), offset));
                        }
                    }
                } else {
                    witness_fault = true;
                }
            }
        }
    }
    // Any uncovered occurrence of a wanted name doubts the answer,
    // even beside a counted twin: authority holds only in the exact
    // whitelisted plain case, never outside it.
    crate::elf::ExportWalk {
        exports: found,
        definition_exports: definitions,
        getter_present,
        witness_fault,
        duplicate_flood,
        uncovered,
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
    let loader = ranged.loader_view();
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
            let Some(file_offset) = loader.file_offset(symbol.value, 1) else {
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

/// The loader view and section spans the ranged agreement
/// proofs share: one view feeds the extent proof and the resolution
/// proof, so the two verdicts can never read different tables.
fn ranged_symbol_view_inputs(
    ranged: &RangedElf,
) -> (crate::loader_view::LoaderView, SymbolViewSpans) {
    let loads = ranged.loader_view();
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

/// The section span of the hash table the loader selects
/// ([`crate::elf_agreement::loader_hash_choice`]: `DT_GNU_HASH` picks
/// the GNU section, else `DT_HASH` the SysV one), as the section
/// header declares it, before any header agreement. No hash tag, or
/// no section of the chosen style, is `None`: a section the dynamic
/// view never names is never a candidate.
fn declared_hash(ranged: &RangedElf, spans: SymbolViewSpans) -> Option<(u64, u64)> {
    let tags = crate::elf_agreement::parse_dynamic_tags(&ranged.dynamic_bytes, ranged.class64)?;
    crate::elf_agreement::loader_hash_choice(&tags, spans)?.span
}

/// The staged reader's one hash read: the declared span of the
/// loader-selected table, and whether its bytes may be read. They
/// may only when every file header both agreement proofs check
/// matches ([`crate::elf_agreement::chosen_loader_hash`]); otherwise
/// the proofs doubt before reading, so the reader reads no hash
/// byte. The declared span still decides range and representability
/// first, so an impossible section claim faults as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StagedHash {
    pub span: (u64, u64),
    pub read: bool,
}

pub(crate) fn staged_hash(ranged: &RangedElf) -> Option<StagedHash> {
    let (loads, spans) = ranged_symbol_view_inputs(ranged);
    let span = declared_hash(ranged, spans)?;
    let read = crate::elf_agreement::parse_dynamic_tags(&ranged.dynamic_bytes, ranged.class64)
        .and_then(|tags| {
            crate::elf_agreement::chosen_loader_hash(&loads, spans, &tags, ranged.class64)
        })
        .is_some();
    Some(StagedHash { span, read })
}

/// The chosen hash section's declared span must lie inside the
/// file: a section claiming bytes past end of file is outside the
/// whitelist even when its readable prefix parses and counts agree
/// (the prefix path admits spans only inside the retained data).
/// No chosen table (an unparseable dynamic array or no hash tag)
/// doubts through the agreement itself, so it passes here.
fn chosen_hash_within_file(ranged: &RangedElf, spans: SymbolViewSpans) -> bool {
    match declared_hash(ranged, spans) {
        Some((off, len)) => off
            .checked_add(len)
            .is_some_and(|end| end <= ranged.file_len),
        None => true,
    }
}

/// Section/dynamic agreement over fetched ranges: the same
/// [`dynamic_symbol_views_agree`] the contiguous path runs, with
/// hash bytes read at their offsets. The spans are the original
/// section claims (not the fetched bytes): truncated spans fault
/// the walk separately, so the agreement compares claims to claims.
pub(crate) fn ranged_dynamic_agreement(ranged: &RangedElf, src: &mut HashReads<'_>) -> bool {
    let (loads, spans) = ranged_symbol_view_inputs(ranged);
    if !chosen_hash_within_file(ranged, spans) {
        return false;
    }
    dynamic_symbol_views_agree(&loads, spans, &ranged.dynamic_bytes, ranged.class64, src)
}

/// Found-name resolution over fetched ranges: the same
/// [`found_names_resolve`] the contiguous path runs, with hash
/// bytes read at their offsets and the fetched symbol bytes for
/// name compares. Every found export must resolve through the
/// loader's hash table, else the positive is unproven.
pub(crate) fn ranged_found_exports_resolve(
    ranged: &RangedElf,
    names: &[&str],
    src: &mut HashReads<'_>,
) -> bool {
    let (loads, spans) = ranged_symbol_view_inputs(ranged);
    if !chosen_hash_within_file(ranged, spans) {
        return false;
    }
    let views = SymbolViews {
        loader: &loads,
        spans,
        dynamic: &ranged.dynamic_bytes,
        class64: ranged.class64,
        dynsym: &ranged.dynsym,
        dynstr: &ranged.dynstr,
    };
    found_names_resolve(&views, names, src)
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
/// Truncated spans, faulted walks, and present-but-uncovered wanted
/// names doubt; without a dynamic segment the loader resolves
/// nothing further, so a clean miss is a certain negative. A dynamic
/// segment without a symbol table doubts: the loader resolves
/// dynamic symbols without sections (stripped libraries still
/// load), so the section-driven miss cannot clear — and without a
/// section view there is nothing for agreement to check. Otherwise
/// the section view must agree with the dynamic-segment view.
pub(crate) fn ranged_exports_authoritative(
    ranged: &RangedElf,
    agree: bool,
    witness_fault: bool,
    uncovered: bool,
) -> bool {
    let whole = !matches!(ranged.dynsym_table, RangedTable::Truncated)
        && !matches!(ranged.dynstr_table, RangedTable::Truncated);
    let dynsym_present = !matches!(ranged.dynsym_table, RangedTable::Absent);
    if !whole || witness_fault || uncovered {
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
    // Strings resolve against the loader's `DT_STRTAB`/`DT_STRSZ`
    // range, never the whole section strings: agreement already
    // established the range fits the section, so a name past it is
    // outside the loader's table and refuses. An unparseable tag
    // set refuses here too — no caller-asserted agreement may
    // widen the range to the section span.
    let loader_strings =
        match crate::elf_agreement::parse_dynamic_tags(&ranged.dynamic_bytes, ranged.class64) {
            // The fetched strings are the section's; the loader reads
            // `[DT_STRTAB, + DT_STRSZ)` through the one loader view, which
            // must land the whole range exactly on them.
            Some(tags)
                if ranged.loader_view().file_offset(tags.strtab, tags.strsz)
                    == Some(ranged.dynstr_span.0) =>
            {
                let Ok(strsz) = usize::try_from(tags.strsz) else {
                    return Err("invalid DT_NEEDED string".to_string());
                };
                if strsz > ranged.dynstr.len() {
                    return Err("invalid DT_NEEDED string".to_string());
                }
                &ranged.dynstr[..strsz]
            }
            _ => return Err("invalid DT_NEEDED string".to_string()),
        };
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
        // The loader stops at the terminator; entries past it
        // name no dependency.
        if tag == 0 {
            break;
        }
        if tag != elf::DT_NEEDED {
            continue;
        }
        if needed.len() >= MAX_DT_NEEDED_ENTRIES {
            return Err(format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"));
        }
        let at = usize::try_from(value).map_err(|_| "invalid DT_NEEDED string".to_string())?;
        let tail = loader_strings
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
#[path = "ranged_walk_tests.rs"]
mod walk_tests;
