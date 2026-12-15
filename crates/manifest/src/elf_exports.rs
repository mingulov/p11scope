//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Exports answers: the shared dynsym walk, proven function
//! starts, bounded export facts, and needed libraries — from whole
//! bytes, retained prefixes, or scattered positioned reads.
//! [`crate::elf`] re-exports the entries so callers keep their paths.
use std::os::unix::fs::FileExt as _;

use crate::elf::{
    DUPLICATE_FLOOD_REFUSAL, ElfAbi, ElfSnapshot, FUNCTION_STARTS_REFUSAL, MAX_BOUNDED_PROOF_BYTES,
    MAX_DT_NEEDED_ENTRIES, MAX_DT_NEEDED_NAME_BYTES, MAX_DT_NEEDED_TOTAL_BYTES,
    MAX_DYNAMIC_ENTRIES_SCANNED, MAX_EH_FRAME_HDR_FDE_ENTRIES, MAX_EXPORT_DUPLICATES_PER_NAME,
    MAX_FUNCTION_STARTS, exports_proof_within_prefix, found_exports_resolve_within_prefix,
};
use crate::elf_hash::HashWorkBudget;
use crate::elf_snapshot::{classified_validated_object, executable_file_offset, file_offset};
use crate::ranged::{fetch_ranged_elf_with_proof, ranged_exports_authoritative};
use object::ObjectSection as _;
use object::read::elf::{ProgramHeader as _, SectionHeader as _};
use object::{Architecture, Object as _, ObjectSymbol as _, SymbolKind, elf};

/// The shared exports walk: names from `wanted` that the image exports in
/// `.dynsym`, in dynsym order with their file offsets, plus the two
/// witness-completeness bits the legacy-prefix proof relies on (see
/// [`RawScanElfFacts`]). Per-symbol faults skip the symbol; the walk
/// itself cannot fail. At most [`MAX_EXPORT_DUPLICATES_PER_NAME`]
/// twins per name are retained; further twins flag a duplicate
/// flood (and the witness fault) while the walk continues for
/// getter presence, so a flooded walk never reads as a complete
/// witness — every consumer refuses on the flood instead.
#[derive(Debug, Default)]
pub(crate) struct ExportWalk {
    pub(crate) exports: Vec<(String, u64)>,
    /// The `STT_FUNC` entries among `exports`: the only offsets that
    /// may witness a function table. An `STT_GNU_IFUNC` entry counts
    /// in `exports` (its name is present) but its offset names the
    /// resolver, never the function, so it never corroborates.
    pub(crate) definition_exports: Vec<(String, u64)>,
    pub(crate) getter_present: bool,
    pub(crate) witness_fault: bool,
    pub(crate) duplicate_flood: bool,
    /// A wanted name matches a present-but-uncovered dynamic symbol
    /// (outside [`crate::ranged_walk::classify_dynsym`]) that the
    /// walk did not count: its miss is UNPROVEN, never certain.
    pub(crate) uncovered: bool,
}

pub(crate) fn exports_matching_in_object(object: &object::File<'_>, wanted: &[&str]) -> ExportWalk {
    // The raw table zips 1:1 with the generic iterator: both start
    // at index 1 over the same section-backed table with no
    // filtering (verified against object 0.39.1's
    // `ElfSymbolIterator`/`SymbolIterator` passthrough), so each
    // position classifies exactly the symbol the walk reads.
    let raw = match object {
        object::File::Elf32(elf) => Some((
            object::pod::bytes_of_slice(elf.elf_dynamic_symbol_table().symbols()),
            false,
        )),
        object::File::Elf64(elf) => Some((
            object::pod::bytes_of_slice(elf.elf_dynamic_symbol_table().symbols()),
            true,
        )),
        _ => None,
    };
    let Some((raw, class64)) = raw else {
        // Non-ELF objects have no dynamic-symbol whitelist to
        // classify against; production callers pass validated ELF.
        return ExportWalk::default();
    };
    let stride = if class64 { 24 } else { 16 };
    let mut raws = raw.chunks_exact(stride).skip(1);
    let mut found = Vec::new();
    let mut definitions = Vec::new();
    let mut uncovered = false;
    let mut getter_present = false;
    let mut witness_fault = false;
    let mut duplicate_flood = false;
    let mut twins: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for symbol in object.dynamic_symbols() {
        // The raw entry zips positionally with this symbol (both
        // from index 1, unfiltered); advance once per symbol
        // whatever follows, so alignment never drifts.
        let raw_entry = raws.next();
        let Ok(name) = symbol.name() else {
            // An unreadable name: the walk cannot tell whether this
            // symbol was wanted, so the witness may be incomplete.
            witness_fault = true;
            continue;
        };
        // Getter presence is recorded whatever the symbol type —
        // including uncovered shapes the whitelist below excludes
        // from `found` — and whatever the caller asked for, so a
        // narrow `wanted` cannot hide a 3.x route from the
        // legacy-prefix proof.
        if name == "C_GetInterface" || name == "C_GetInterfaceList" {
            getter_present = true;
        }
        if !wanted.contains(&name) {
            continue;
        }
        let Some(entry) = raw_entry else {
            witness_fault = true;
            continue;
        };
        let Some(parsed) = crate::ranged_walk::parse_symbol(entry, class64) else {
            witness_fault = true;
            continue;
        };
        match crate::ranged_walk::classify_dynsym(
            parsed.info,
            parsed.other,
            parsed.shndx,
            parsed.value,
        ) {
            crate::ranged_walk::WhitelistClass::Absent => {}
            crate::ranged_walk::WhitelistClass::PresentUncovered => {
                uncovered = true;
            }
            crate::ranged_walk::WhitelistClass::Count => {
                if let Some(offset) = file_offset(object, symbol.address()) {
                    let twins = twins.entry(name).or_insert(0);
                    *twins += 1;
                    if *twins > MAX_EXPORT_DUPLICATES_PER_NAME {
                        // A duplicate flood: the walk flags it and keeps
                        // scanning so getter presence stays exact; every
                        // consumer refuses on the flag instead of keeping a
                        // silent prefix.
                        duplicate_flood = true;
                        witness_fault = true;
                    } else {
                        found.push((name.to_string(), offset));
                        // Only a plain FUNC definition may witness a
                        // table: an IFUNC offset is its resolver.
                        if parsed.info & 0xf == elf::STT_FUNC {
                            definitions.push((name.to_string(), offset));
                        }
                    }
                } else {
                    // A wanted whitelist symbol outside every segment:
                    // dropped from the witness, so the witness may be
                    // incomplete.
                    witness_fault = true;
                }
            }
        }
    }
    // Any uncovered occurrence of a wanted name doubts the answer,
    // even beside a counted twin: authority holds only in the exact
    // whitelisted plain case, never outside it.
    ExportWalk {
        exports: found,
        definition_exports: definitions,
        getter_present,
        witness_fault,
        duplicate_flood,
        uncovered,
    }
}

/// File offsets of proven function entries: every `STT_FUNC` definition in
/// `.dynsym`/`.symtab` plus every `.eh_frame_hdr` FDE start, mapped through
/// the executable load segments only. A symbol or FDE start in a data
/// segment contributes nothing — a uprobe is never proven at a data
/// offset. Sorted, deduplicated. Best-effort over already-parsed
/// bytes: a corrupt unwind table contributes nothing (its symbols still
/// count), and an absent `.eh_frame_hdr` is simply no FDE proof — the
/// caller fails closed when the set is empty. The set refuses past
/// [`MAX_FUNCTION_STARTS`] (symbols first, unwind fills the rest):
/// real objects are thousands, so only crafted floods refuse — a
/// silent capped prefix would read as complete coverage. No I/O.
pub(crate) fn function_starts_in_object(object: &object::File<'_>) -> Result<Vec<u64>, String> {
    let mut starts = Vec::new();
    for symbol in object.dynamic_symbols().chain(object.symbols()) {
        if starts.len() >= MAX_FUNCTION_STARTS {
            return Err(FUNCTION_STARTS_REFUSAL.to_string());
        }
        if !symbol.is_definition() || symbol.kind() != SymbolKind::Text {
            continue;
        }
        if let Some(offset) = executable_file_offset(object, symbol.address()) {
            starts.push(offset);
        }
    }
    if let Some(section) = object.section_by_name(".eh_frame_hdr")
        && let Ok(data) = section.data()
    {
        let (fde_starts, fde_capped) = eh_frame_hdr_starts(object, section.address(), data);
        let room = MAX_FUNCTION_STARTS.saturating_sub(starts.len());
        if fde_capped || fde_starts.len() > room {
            return Err(FUNCTION_STARTS_REFUSAL.to_string());
        }
        starts.extend(fde_starts);
    }
    starts.sort_unstable();
    starts.dedup();
    Ok(starts)
}

/// FDE initial locations from `.eh_frame_hdr`'s binary-search table, as file
/// offsets. Parses only the header's table (never the full `.eh_frame`):
/// version, three pointer encodings, the frame pointer, the FDE count, then
/// that many `(initial_location, fde_address)` pairs. Every read is
/// bounds-checked; any corrupt/truncated/unsupported encoding yields the
/// locations parsed so far (possibly none) instead of an error, so callers
/// treat a missing proof as unproven rather than a parse failure. At most
/// [`MAX_EH_FRAME_HDR_FDE_ENTRIES`] pairs are parsed: the count bounds
/// both time and memory before any allocation, and the capped flag
/// reports a table past the bound so the caller refuses loudly
/// instead of keeping a silent prefix.
fn eh_frame_hdr_starts(
    object: &object::File<'_>,
    section_address: u64,
    data: &[u8],
) -> (Vec<u64>, bool /* capped */) {
    let mut starts = Vec::new();
    if data.len() < 4 || data[0] != 1 {
        return (starts, false);
    }
    let eh_frame_ptr_enc = data[1];
    let fde_count_enc = data[2];
    let table_enc = data[3];
    if table_enc == 0xff {
        return (starts, false);
    }
    // Indirect table entries point through runtime addresses the observer
    // must not dereference; a table that needs them contributes no proof.
    if table_enc & 0x80 != 0 {
        return (starts, false);
    }
    let address_size = match object.architecture() {
        Architecture::X86_64 => 8,
        Architecture::I386 => 4,
        _ => return (starts, false),
    };
    let mut pos = 4usize;
    // The frame pointer itself is not a function start; skip it.
    let Some(next) = eh_pe_skip(data, pos, eh_frame_ptr_enc, address_size) else {
        return (starts, false);
    };
    pos = next;
    let Some((fde_count, next)) =
        eh_pe_read(data, pos, section_address, fde_count_enc, address_size)
    else {
        return (starts, false);
    };
    pos = next;
    let Ok(fde_count) = usize::try_from(fde_count) else {
        return (starts, false);
    };
    let capped = fde_count > MAX_EH_FRAME_HDR_FDE_ENTRIES;
    for _ in 0..fde_count.min(MAX_EH_FRAME_HDR_FDE_ENTRIES) {
        let Some((location, next)) =
            eh_pe_read(data, pos, section_address, table_enc, address_size)
        else {
            break;
        };
        pos = next;
        let Some(next) = eh_pe_skip(data, pos, table_enc, address_size) else {
            break;
        };
        pos = next;
        if let Some(offset) = executable_file_offset(object, location) {
            starts.push(offset);
        }
    }
    (starts, capped)
}

/// Size of one `DW_EH_PE_*` value, or `None` when the encoding is omitted,
/// indirect, unknown, or runs past `data`.
fn eh_pe_skip(data: &[u8], pos: usize, encoding: u8, address_size: usize) -> Option<usize> {
    if encoding == 0xff || encoding & 0x80 != 0 {
        return None;
    }
    match encoding & 0x0f {
        0x00 => data
            .len()
            .checked_sub(pos)
            .and_then(|left| (left >= address_size).then(|| pos + address_size)),
        0x02 | 0x0a => (data.len() >= pos + 2).then(|| pos + 2),
        0x03 | 0x0b => (data.len() >= pos + 4).then(|| pos + 4),
        0x04 | 0x0c => (data.len() >= pos + 8).then(|| pos + 8),
        0x01 | 0x09 => {
            let mut end = pos;
            loop {
                let byte = *data.get(end)?;
                end += 1;
                if byte & 0x80 == 0 {
                    break;
                }
                // A LEB128 longer than 10 bytes cannot be a 64-bit value.
                if end - pos > 10 {
                    return None;
                }
            }
            Some(end)
        }
        _ => None,
    }
}

/// One `DW_EH_PE_*` value plus the offset past it. `pcrel` is relative to
/// the value's own address (`section_address + pos`); `datarel` in an
/// `.eh_frame_hdr` table is relative to the header's own address.
fn eh_pe_read(
    data: &[u8],
    pos: usize,
    section_address: u64,
    encoding: u8,
    address_size: usize,
) -> Option<(u64, usize)> {
    if encoding == 0xff || encoding & 0x80 != 0 {
        return None;
    }
    let raw: i64 = match encoding & 0x0f {
        0x00 => {
            if address_size == 8 {
                i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?)
            } else {
                i64::from(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?))
            }
        }
        0x02 => i64::from(u16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?)),
        0x03 => i64::from(u32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?)),
        0x04 => u64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?) as i64,
        0x0a => i64::from(i16::from_le_bytes(data.get(pos..pos + 2)?.try_into().ok()?)),
        0x0b => i64::from(i32::from_le_bytes(data.get(pos..pos + 4)?.try_into().ok()?)),
        0x0c => i64::from_le_bytes(data.get(pos..pos + 8)?.try_into().ok()?),
        0x01 => {
            let mut value: u64 = 0;
            let mut shift = 0;
            let mut end = pos;
            loop {
                let byte = *data.get(end)?;
                end += 1;
                if shift < 64 {
                    value |= u64::from(byte & 0x7f) << shift;
                }
                if byte & 0x80 == 0 {
                    break;
                }
                shift += 7;
                if end - pos > 10 {
                    return None;
                }
            }
            value as i64
        }
        0x09 => {
            let mut value: i64 = 0;
            let mut shift = 0;
            let mut end = pos;
            let byte = loop {
                let byte = *data.get(end)?;
                end += 1;
                if shift < 64 {
                    value |= i64::from(byte & 0x7f) << shift;
                }
                shift += 7;
                if byte & 0x80 == 0 {
                    break byte;
                }
                if end - pos > 10 {
                    return None;
                }
            };
            if shift < 64 && byte & 0x40 != 0 {
                value |= !0 << shift;
            }
            value
        }
        _ => return None,
    };
    let next = eh_pe_skip(data, pos, encoding, address_size)?;
    let base: i64 = match encoding & 0x70 {
        0x00 => 0,
        0x10 => (section_address as i64).wrapping_add(pos as i64),
        0x30 => section_address as i64,
        _ => return None,
    };
    Some((base.wrapping_add(raw) as u64, next))
}

/// Structural bytes the export query logically consumed: the ELF header, the
/// program- and section-header tables, and the dynamic-symbol, dynamic-string
/// and dynamic tables as present. Computed from the parsed tables — an honest
/// lower bound any correct implementation must move — clamped to the retained
/// length so a corrupt section header claiming a larger-than-file table
/// cannot inflate the charge beyond the logical retained range. Lying spans
/// (out-of-bounds data) charge nothing: the lazy walk skips them (I-1).
pub(crate) fn export_table_bytes(object: &object::File<'_>, data_len: u64) -> u64 {
    macro_rules! tables {
        ($elf:expr) => {{
            let elf = $elf;
            let endian = elf.endian();
            let mut bytes = std::mem::size_of_val(elf.elf_header()) as u64;
            bytes = bytes.saturating_add(std::mem::size_of_val(elf.elf_program_headers()) as u64);
            let sections = elf.elf_section_table();
            let shdr = sections
                .iter()
                .next()
                .map(|header| {
                    (sections.len() as u64).saturating_mul(std::mem::size_of_val(header) as u64)
                })
                .unwrap_or(0);
            bytes = bytes.saturating_add(shdr);
            let dynsym = elf.elf_dynamic_symbol_table();
            bytes = bytes.saturating_add(std::mem::size_of_val(dynsym.symbols()) as u64);
            let strings = dynsym.string_section();
            if strings.0 != 0 {
                if let Ok(header) = sections.section(strings) {
                    // Lying dynstr (data past EOF) charges nothing: the walk
                    // skips its names (I-1), so the charge must not trust the
                    // raw `sh_size`.
                    if header.data(endian, elf.data()).is_ok() {
                        let size: u64 = header.sh_size(endian).into();
                        bytes = bytes.saturating_add(size);
                    }
                }
            }
            if let Ok(dynamic) = elf.elf_dynamic_table() {
                bytes = bytes.saturating_add(std::mem::size_of_val(dynamic.dynamics()) as u64);
            }
            bytes
        }};
    }
    match object {
        object::File::Elf32(object) => tables!(object).min(data_len),
        object::File::Elf64(object) => tables!(object).min(data_len),
        // Only reachable without the `classified_object` gate, which the one
        // caller applies; no ELF tables exist to charge.
        _ => 0,
    }
}

/// The metered outcome rides every arm: `(result, hash bytes, hash
/// steps)` — refusal arms return the spend the proof already moved,
/// never a dropped account.
#[allow(clippy::type_complexity)]
fn export_facts_from_bytes(
    data: &[u8],
    wanted: &[&str],
) -> (
    Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String>,
    u64,
    u64,
) {
    // The same segment-range validation the snapshot applies: without it,
    // `file_offset` translates through corrupt headers to offsets past EOF.
    let (object, abi, _) = match classified_validated_object(data) {
        Ok(validated) => validated,
        Err(reason) => return (Err(reason), 0, 0),
    };
    let walk = exports_matching_in_object(&object, wanted);
    if walk.duplicate_flood {
        return (Err(DUPLICATE_FLOOD_REFUSAL.to_string()), 0, 0);
    }
    // The whole arm proves like the scattered arm, never less: an
    // incomplete witness, disagreeing views, or a found export no
    // hash form resolves refuses with its named gap instead of
    // clearing as a negative or a false positive.
    if walk.witness_fault {
        return (
            Err(
                "export facts unproven: the exports witness is incomplete; exports are unproven"
                    .to_string(),
            ),
            0,
            0,
        );
    }
    let mut hash_budget = HashWorkBudget::per_open();
    if !exports_proof_within_prefix(data, &mut hash_budget) {
        let reason = if hash_budget.exhausted() {
            "export facts unproven: the hash-work budget was exhausted; exports are unproven"
                .to_string()
        } else {
            "export facts unproven: the section and dynamic-segment views disagree; exports are unproven"
                .to_string()
        };
        return (
            Err(reason),
            hash_budget.bytes_moved(),
            hash_budget.steps_spent(),
        );
    }
    let found: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
    if !found_exports_resolve_within_prefix(data, &found, &mut hash_budget) {
        let reason = if hash_budget.exhausted() {
            "export facts unproven: the hash-work budget was exhausted; exports are unproven"
                .to_string()
        } else {
            "export facts unproven: a found export is not loader-resolvable through the loader's hash table; exports are unproven"
                .to_string()
        };
        return (
            Err(reason),
            hash_budget.bytes_moved(),
            hash_budget.steps_spent(),
        );
    }
    if walk.uncovered {
        return (
            Err(
                "export facts unproven: a wanted name matches a symbol outside the export whitelist; the miss is unproven"
                    .to_string(),
            ),
            hash_budget.bytes_moved(),
            hash_budget.steps_spent(),
        );
    }
    let charged = export_table_bytes(&object, data.len() as u64)
        .saturating_add(hash_budget.bytes_moved())
        .min(data.len() as u64);
    (
        Ok((abi, walk.exports, charged)),
        hash_budget.bytes_moved(),
        hash_budget.steps_spent(),
    )
}

/// `(abi, exports)` for `wanted` from ranged positional reads: whole
/// files parse from one capped retention with the same `object`-based
/// core as [`ElfSnapshot`], so facts and segment-range refusals agree
/// exactly with the snapshot oracle (PT_INTERP validation is
/// snapshot-side only); files past the retention prove from their
/// fetched tables instead. Returns the bytes the query logically
/// consumed, for budget charging. Never a mapping: a truncation
/// landing mid-parse surfaces a catchable error, never SIGBUS, and a
/// file that moves under the fetch refuses as torn by name.
// The tuple return is the frozen A5 API; no alias without a new public type.
#[allow(clippy::type_complexity)]
pub fn read_export_facts(
    file: &std::fs::File,
    wanted: &[&str],
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String> {
    read_export_facts_metered(file, wanted).0
}

/// [`read_export_facts`] with the proof spend on every arm:
/// `(result, hash bytes, hash steps)`. The success arm's charge
/// already rides inside the result's `charged_bytes`; the meter
/// carries the hash spend a refusal arm would otherwise drop, so a
/// looping caller debits `charged_bytes` on `Ok` and the meter on
/// `Err` — never both.
#[allow(clippy::type_complexity)]
pub fn read_export_facts_metered(
    file: &std::fs::File,
    wanted: &[&str],
) -> (
    Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String>,
    u64,
    u64,
) {
    read_export_facts_inner(file, wanted, MAX_BOUNDED_PROOF_BYTES)
}

#[allow(clippy::type_complexity)]
fn read_export_facts_inner(
    file: &std::fs::File,
    wanted: &[&str],
    retention: u64,
) -> (
    Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String>,
    u64,
    u64,
) {
    // A file already past the retention skips straight to the
    // scattered proof: retention would only discard. Same verdicts
    // either way (the ranged walks mirror the contiguous ones).
    let len = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(error) => return (Err(format!("metadata failed: {error}")), 0, 0),
    };
    if len > retention {
        return export_facts_scattered(file, wanted);
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        retention,
    ) {
        Ok(crate::identity::CappedRead::Complete { data, .. }) => {
            export_facts_from_bytes(&data, wanted)
        }
        Ok(crate::identity::CappedRead::OverCap { .. }) => export_facts_scattered(file, wanted),
        Err(reason) => (Err(reason), 0, 0),
    }
}

/// `(abi, exports)` for `wanted` from ranged reads past the
/// retention: the same ranged fetch, walk and agreement the
/// scattered inspection runs. The charge is the bytes the fetch and
/// the agreement actually moved. Unproven answers refuse with their
/// named gap instead of clearing as a negative.
#[allow(clippy::type_complexity)]
fn export_facts_scattered(
    file: &std::fs::File,
    wanted: &[&str],
) -> (
    Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String>,
    u64,
    u64,
) {
    use std::cell::Cell;
    let moved = Cell::new(0u64);
    let proof = match fetch_ranged_elf_with_proof(
        file,
        |file, bytes, offset| {
            let read = file.read_at(bytes, offset)?;
            moved.set(moved.get().saturating_add(read as u64));
            Ok(read)
        },
        wanted,
    ) {
        Ok(proof) => proof,
        Err(reason) => return (Err(reason), moved.get(), 0),
    };
    let crate::ranged::RangedProof {
        ranged,
        walk,
        agree,
        resolved,
        hash_bytes,
        hash_steps,
        hash_exhausted,
    } = proof;
    if walk.duplicate_flood {
        return (
            Err(DUPLICATE_FLOOD_REFUSAL.to_string()),
            hash_bytes,
            hash_steps,
        );
    }
    // Name the first failing conjunct, in the inspection ladder's
    // order: witness, exhaustion, disagreement, whitelist,
    // unresolved — an uncovered-only failure (agreement holds)
    // names the whitelist, never the borrowed disagreement text.
    if walk.witness_fault {
        return (
            Err("scattered proof only: the exports witness is incomplete; exports past the fetched ranges are unproven"
                .to_string()),
            hash_bytes,
            hash_steps,
        );
    }
    if hash_exhausted {
        return (
            Err(
                "scattered proof only: the hash-work budget was exhausted; exports are unproven"
                    .to_string(),
            ),
            hash_bytes,
            hash_steps,
        );
    }
    if !agree {
        return (
            Err("scattered proof only: the section and dynamic-segment views disagree; exports are unproven"
                .to_string()),
            hash_bytes,
            hash_steps,
        );
    }
    if walk.uncovered {
        return (
            Err("scattered proof only: a wanted name matches a symbol outside the export whitelist; the miss is unproven"
                .to_string()),
            hash_bytes,
            hash_steps,
        );
    }
    if !ranged_exports_authoritative(&ranged, agree, walk.witness_fault, walk.uncovered) {
        return (
            Err("scattered proof only: the section and dynamic-segment views disagree; exports are unproven"
                .to_string()),
            hash_bytes,
            hash_steps,
        );
    }
    if !resolved {
        return (
            Err("scattered proof only: a found export is not loader-resolvable through the loader's hash table; exports are unproven"
                .to_string()),
            hash_bytes,
            hash_steps,
        );
    }
    (
        Ok((ranged.abi, walk.exports, moved.get())),
        hash_bytes,
        hash_steps,
    )
}

/// The export-facts query with an explicit admission bound on the
/// retained bytes: a file longer than `max_retained_bytes` refuses
/// before any read. This is an admission bound, not a measurement of
/// disk reads, allocator use, or resident memory.
#[allow(clippy::type_complexity)]
pub fn read_export_facts_bounded(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String> {
    let file_len = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?
        .len();
    if file_len > max_retained_bytes {
        return Err(format!(
            "read failed: file length {file_len} exceeds reserved byte bound {max_retained_bytes}"
        ));
    }
    let retention = max_retained_bytes.min(MAX_BOUNDED_PROOF_BYTES);
    read_export_facts_inner(file, wanted, retention).0
}

/// Names from `wanted` that the object exports in .dynsym under the
/// fix4 whitelist (defined `STT_FUNC`/`STT_GNU_IFUNC`, global or weak
/// binding, default or protected visibility, nonzero value), with
/// their file offsets. Offsets are ELF object-file byte offsets — the
/// same domain as manifest offsets and
/// `UProbeAttachLocation::AbsoluteOffset` (docs/notes/aya-offset-semantics.md).
/// An IFUNC offset names its resolver. Uncovered present names are
/// absent here; authority-gated callers doubt their miss instead.
pub fn exports_matching(
    file: &std::fs::File,
    wanted: &[&str],
) -> Result<Vec<(String, u64)>, String> {
    ElfSnapshot::read(file)?.exports_matching(wanted)
}

/// [`exports_matching`] that retains at most [`MAX_BOUNDED_PROOF_BYTES`].
/// Returns the matches plus whether the answer is authoritative: under
/// `false` a miss is unproven, never a negative, and a found match
/// is unproven until it resolves through the loader's hash table. A
/// witness fault in the walk (unreadable names, dropped whitelist
/// symbols) or a present-but-uncovered wanted name clears the bit
/// exactly as the inspection API does; a duplicate flood refuses
/// outright.
/// Never a mapping.
pub fn exports_matching_bounded(
    file: &std::fs::File,
    wanted: &[&str],
) -> Result<(Vec<(String, u64)>, bool), String> {
    let (snapshot, authoritative) = ElfSnapshot::read_bounded(file)?;
    let walk = snapshot.exports_matching_walked(wanted)?;
    let found: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
    // Resolution shares the snapshot's per-open account: agreement
    // and resolution together spend one allowance, exactly like
    // every other proof path.
    let mut budget = snapshot.hash_budget.clone();
    let resolved = found_exports_resolve_within_prefix(&snapshot.data, &found, &mut budget);
    Ok((
        walk.exports,
        authoritative && !walk.witness_fault && !walk.uncovered && resolved,
    ))
}

/// DT_NEEDED library names of an ELF object, in dynamic-section order.
/// Whole files parse from one capped retention with the same
/// classification and segment-range validation as the export queries,
/// so corrupt headers refuse before any string is read; files past
/// the retention resolve names from their fetched tables instead. An
/// object without a dynamic section (statically linked) needs nothing
/// and yields an empty list. Names are returned verbatim; the caller
/// decides which ones to resolve and how. Never a mapping.
pub fn needed_libraries(file: &std::fs::File) -> Result<Vec<String>, String> {
    needed_libraries_metered(file).0
}

/// [`needed_libraries`] with the agreement proof's spend on every
/// arm: `(result, hash bytes, hash steps)`. A looping caller debits
/// the meter per file so hostile chains cannot mint a fresh
/// allowance per sibling.
pub fn needed_libraries_metered(file: &std::fs::File) -> (Result<Vec<String>, String>, u64, u64) {
    // A file already past the retention resolves names straight from
    // its fetched tables: retention would only discard. Same names
    // either way (the ranged walk mirrors the contiguous one).
    let len = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(error) => return (Err(format!("metadata failed: {error}")), 0, 0),
    };
    if len > MAX_BOUNDED_PROOF_BYTES {
        return needed_libraries_scattered(file);
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        MAX_BOUNDED_PROOF_BYTES,
    ) {
        Ok(crate::identity::CappedRead::Complete { data, .. }) => {
            needed_libraries_from_bytes(&data)
        }
        Ok(crate::identity::CappedRead::OverCap { .. }) => needed_libraries_scattered(file),
        Err(reason) => (Err(reason), 0, 0),
    }
}

/// [`needed_libraries`] from ranged reads past the retention: the
/// same ranged fetch and agreement the scattered inspection runs,
/// with the `DT_NEEDED` walk over the agreed strings.
fn needed_libraries_scattered(file: &std::fs::File) -> (Result<Vec<String>, String>, u64, u64) {
    let mut budget = HashWorkBudget::per_open();
    let proof = match crate::ranged::fetch_ranged_elf_with_proof_budget(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        &[],
        &mut budget,
    ) {
        Ok(proof) => proof,
        Err(reason) => return (Err(reason), budget.bytes_moved(), budget.steps_spent()),
    };
    let spend = (proof.hash_bytes, proof.hash_steps);
    let names = crate::ranged::needed_libraries_in_ranged(&proof.ranged, proof.agree);
    (names, spend.0, spend.1)
}

fn needed_libraries_from_bytes(data: &[u8]) -> (Result<Vec<String>, String>, u64, u64) {
    let (object, _, _) = match classified_validated_object(data) {
        Ok(validated) => validated,
        Err(reason) => return (Err(reason), 0, 0),
    };
    // The section walk first: structural bounds (entry floods,
    // over-long names, runaway totals) refuse with their specific
    // caps before any view comparison — hostile tables trip those
    // first.
    let names = match needed_libraries_in_object(&object) {
        Ok(names) => names,
        Err(reason) => return (Err(reason), 0, 0),
    };
    // The loader reads `PT_DYNAMIC`, never section headers: parse
    // that view (stopping at `DT_NULL`, strings bounded by
    // `DT_STRSZ`) and require exact agreement with the section
    // walk before any name returns — a split array or string view
    // names a decoy the loader never reads. Without a
    // `PT_DYNAMIC` segment the loader loads no dependencies, so
    // the answer is empty whatever the section table claims.
    let loader_names = match needed_libraries_loader_view(data, &object) {
        Ok(names) => names,
        Err(reason) => return (Err(reason), 0, 0),
    };
    let Some(loader_names) = loader_names else {
        return (Ok(Vec::new()), 0, 0);
    };
    if loader_names != names {
        return (
            Err(
                "the section and dynamic-segment views disagree; needed libraries are unproven"
                    .to_string(),
            ),
            0,
            0,
        );
    }
    // Then the agreement gate (ruling A, Devin 5): the symbol/hash
    // views must also agree before names return. Static files agree
    // vacuously and return empty, exactly as before.
    let mut hash_budget = HashWorkBudget::per_open();
    if !exports_proof_within_prefix(data, &mut hash_budget) {
        let reason = if hash_budget.exhausted() {
            "the hash-work budget was exhausted; needed libraries are unproven".to_string()
        } else {
            "the section and dynamic-segment views disagree; needed libraries are unproven"
                .to_string()
        };
        return (
            Err(reason),
            hash_budget.bytes_moved(),
            hash_budget.steps_spent(),
        );
    }
    (
        Ok(loader_names),
        hash_budget.bytes_moved(),
        hash_budget.steps_spent(),
    )
}

/// `DT_NEEDED` names from the loader's `PT_DYNAMIC` view over
/// retained `data`: entries stop at the first `DT_NULL` and every
/// string is bounded by the loader's `DT_STRTAB`/`DT_STRSZ` range.
/// `None` when no `PT_DYNAMIC` segment exists (the loader needs
/// nothing). The same flood caps and refusal messages as the
/// section walk.
fn needed_libraries_loader_view(
    data: &[u8],
    object: &object::File<'_>,
) -> Result<Option<Vec<String>>, String> {
    let class64 = matches!(object, object::File::Elf64(_));
    macro_rules! view {
        ($elf:expr) => {{
            let elf = $elf;
            let endian = elf.endian();
            let mut loads: Vec<(u64, u64, u64)> = Vec::new();
            let mut dynamic_range = None;
            for header in elf.elf_program_headers() {
                let (offset, filesz) = header.file_range(endian);
                match header.p_type(endian) {
                    elf::PT_LOAD => {
                        let vaddr: u64 = header.p_vaddr(endian).into();
                        loads.push((vaddr, offset, filesz));
                    }
                    elf::PT_DYNAMIC if dynamic_range.is_none() => {
                        let vaddr: u64 = header.p_vaddr(endian).into();
                        dynamic_range = Some((offset, vaddr, filesz));
                    }
                    _ => {}
                }
            }
            let Some((dyn_off, dyn_vaddr, dyn_filesz)) = dynamic_range else {
                return Ok(None);
            };
            // The loader reads the array at `p_vaddr` through the
            // loads, never at `p_offset`: a segment whose address
            // does not land on its file range names a decoy array.
            if !crate::elf_agreement::loader_dynamic_segment_agrees(
                &loads, dyn_vaddr, dyn_off, dyn_filesz,
            ) {
                return Err(
                    "the section and dynamic-segment views disagree; needed libraries are unproven"
                        .to_string(),
                );
            }
            let invalid_table = "invalid ELF dynamic table".to_string();
            let (Ok(dyn_off), Ok(dyn_filesz)) =
                (usize::try_from(dyn_off), usize::try_from(dyn_filesz))
            else {
                return Err(invalid_table);
            };
            let Some(dynamic_end) = dyn_off.checked_add(dyn_filesz) else {
                return Err(invalid_table);
            };
            let Some(dynamic) = data.get(dyn_off..dynamic_end) else {
                return Err(invalid_table);
            };
            let Some(tags) = crate::elf_agreement::parse_dynamic_tags(dynamic, class64) else {
                return Err(
                    "the section and dynamic-segment views disagree; needed libraries are unproven"
                        .to_string(),
                );
            };
            let Some(strtab_off) = crate::elf_agreement::translate_load_addr(&loads, tags.strtab)
            else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let (Ok(strtab_off), Ok(strsz)) =
                (usize::try_from(strtab_off), usize::try_from(tags.strsz))
            else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let Some(strings_end) = strtab_off.checked_add(strsz) else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let Some(strings) = data.get(strtab_off..strings_end) else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let entry_size = if class64 { 16usize } else { 8usize };
            let mut needed = Vec::new();
            let mut scanned = 0usize;
            let mut total_name_bytes = 0usize;
            for chunk in dynamic.chunks_exact(entry_size) {
                scanned += 1;
                if scanned > MAX_DYNAMIC_ENTRIES_SCANNED {
                    return Err(format!(
                        "ELF dynamic table exceeds {MAX_DYNAMIC_ENTRIES_SCANNED} entries"
                    ));
                }
                let (tag, value) = if class64 {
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
                if tag == 0 {
                    break;
                }
                if tag != elf::DT_NEEDED {
                    continue;
                }
                if needed.len() >= MAX_DT_NEEDED_ENTRIES {
                    return Err(format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"));
                }
                let Ok(at) = usize::try_from(value) else {
                    return Err("invalid DT_NEEDED string".to_string());
                };
                let Some(tail) = strings.get(at..) else {
                    return Err("invalid DT_NEEDED string".to_string());
                };
                let Some(end) = tail.iter().position(|byte| *byte == 0) else {
                    return Err("invalid DT_NEEDED string".to_string());
                };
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
            return Ok(Some(needed));
        }};
    }
    match object {
        object::File::Elf32(object) => view!(object),
        object::File::Elf64(object) => view!(object),
        _ => unreachable!("classified ELF"),
    }
}

pub(crate) fn needed_libraries_in_object(object: &object::File<'_>) -> Result<Vec<String>, String> {
    macro_rules! walk {
        ($elf:expr) => {{
            // Absent dynamic section means statically linked: no names.
            // Corrupt table data refuses instead of yielding a partial list.
            let table = $elf
                .elf_dynamic_table()
                .map_err(|_| "invalid ELF dynamic table".to_string())?;
            // Every allocation here is capped before it grows: the
            // scanned entries (time), the kept names (count), each
            // name (length), and their total. Real tables are dozens
            // of short names; only crafted floods refuse.
            let mut needed = Vec::new();
            let mut scanned = 0usize;
            let mut total_name_bytes = 0usize;
            for entry in table.iter() {
                scanned += 1;
                if scanned > MAX_DYNAMIC_ENTRIES_SCANNED {
                    return Err(format!(
                        "ELF dynamic table exceeds {MAX_DYNAMIC_ENTRIES_SCANNED} entries"
                    ));
                }
                // The loader stops at the terminator; entries past
                // it name no dependency on either view.
                if entry.tag == 0 {
                    break;
                }
                if entry.tag != elf::DT_NEEDED {
                    continue;
                }
                if needed.len() >= MAX_DT_NEEDED_ENTRIES {
                    return Err(format!("DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"));
                }
                let bytes = table
                    .string(entry)
                    .map_err(|_| "invalid DT_NEEDED string".to_string())?;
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
            return Ok(needed);
        }};
    }
    match object {
        object::File::Elf32(object) => walk!(object),
        object::File::Elf64(object) => walk!(object),
        _ => unreachable!("classified ELF"),
    }
}

#[cfg(test)]
#[path = "elf_exports_tests.rs"]
mod tests;
