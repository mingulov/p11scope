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
use crate::ranged::{
    RangedProof, fetch_ranged_elf_with_agreement, fetch_ranged_elf_with_proof,
    ranged_exports_authoritative,
};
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

#[allow(clippy::type_complexity)]
fn export_facts_from_bytes(
    data: &[u8],
    wanted: &[&str],
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String> {
    // The same segment-range validation the snapshot applies: without it,
    // `file_offset` translates through corrupt headers to offsets past EOF.
    let (object, abi, _) = classified_validated_object(data)?;
    let walk = exports_matching_in_object(&object, wanted);
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    // The whole arm proves like the scattered arm, never less: an
    // incomplete witness, disagreeing views, or a found export no
    // hash form resolves refuses with its named gap instead of
    // clearing as a negative or a false positive.
    if walk.witness_fault {
        return Err(
            "export facts unproven: the exports witness is incomplete; exports are unproven"
                .to_string(),
        );
    }
    let mut hash_budget = HashWorkBudget::per_open();
    if !exports_proof_within_prefix(data, &mut hash_budget) {
        return Err(
            "export facts unproven: the section and dynamic-segment views disagree; exports are unproven"
                .to_string(),
        );
    }
    let found: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
    if !found_exports_resolve_within_prefix(data, &found, &mut hash_budget) {
        return Err(
            "export facts unproven: a found export is not loader-resolvable through the loader's hash table; exports are unproven"
                .to_string(),
        );
    }
    if walk.uncovered {
        return Err(
            "export facts unproven: a wanted name matches a symbol outside the export whitelist; the miss is unproven"
                .to_string(),
        );
    }
    Ok((
        abi,
        walk.exports,
        // The charge carries the hash proof's moved bytes too, not
        // just the structural tables: the account's tally joins the
        // returned charge on the success arm, like the raw-scan arms.
        export_table_bytes(&object, data.len() as u64)
            .saturating_add(hash_budget.bytes_moved())
            .min(data.len() as u64),
    ))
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
    // A file already past the retention skips straight to the
    // scattered proof: retention would only discard. Same verdicts
    // either way (the ranged walks mirror the contiguous ones).
    let len = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?
        .len();
    if len > MAX_BOUNDED_PROOF_BYTES {
        return export_facts_scattered(file, wanted);
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        MAX_BOUNDED_PROOF_BYTES,
    )? {
        crate::identity::CappedRead::Complete { data, .. } => {
            export_facts_from_bytes(&data, wanted)
        }
        crate::identity::CappedRead::OverCap { .. } => export_facts_scattered(file, wanted),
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
) -> Result<(ElfAbi, Vec<(String, u64)>, u64 /* charged_bytes */), String> {
    use std::cell::Cell;
    let moved = Cell::new(0u64);
    let RangedProof {
        ranged,
        walk,
        agree,
        resolved,
        hash_bytes: _,
        hash_steps: _,
        hash_exhausted: _,
    } = fetch_ranged_elf_with_proof(
        file,
        |file, bytes, offset| {
            let read = file.read_at(bytes, offset)?;
            moved.set(moved.get().saturating_add(read as u64));
            Ok(read)
        },
        wanted,
    )?;
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    // Name the first failing conjunct, like the inspection ladder:
    // an uncovered-only failure names the whitelist, never the
    // borrowed disagreement text.
    if walk.witness_fault {
        return Err("scattered proof only: the exports witness is incomplete; exports past the fetched ranges are unproven"
            .to_string());
    }
    if walk.uncovered {
        return Err("scattered proof only: a wanted name matches a symbol outside the export whitelist; the miss is unproven"
            .to_string());
    }
    if !ranged_exports_authoritative(&ranged, agree, walk.witness_fault, walk.uncovered) {
        return Err("scattered proof only: the section and dynamic-segment views disagree; exports are unproven"
            .to_string());
    }
    if !resolved {
        return Err("scattered proof only: a found export is not loader-resolvable through the loader's hash table; exports are unproven"
            .to_string());
    }
    Ok((ranged.abi, walk.exports, moved.get()))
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
    // A file already past the retention skips straight to the
    // scattered proof: retention would only discard. Same verdicts
    // either way (the ranged walks mirror the contiguous ones).
    if file_len > retention {
        return export_facts_scattered(file, wanted);
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        retention,
    )? {
        crate::identity::CappedRead::Complete { data, .. } => {
            export_facts_from_bytes(&data, wanted)
        }
        crate::identity::CappedRead::OverCap { .. } => export_facts_scattered(file, wanted),
    }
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
    // A file already past the retention resolves names straight from
    // its fetched tables: retention would only discard. Same names
    // either way (the ranged walk mirrors the contiguous one).
    let len = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?
        .len();
    if len > MAX_BOUNDED_PROOF_BYTES {
        return needed_libraries_scattered(file);
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| file.read_at(bytes, offset),
        MAX_BOUNDED_PROOF_BYTES,
    )? {
        crate::identity::CappedRead::Complete { data, .. } => needed_libraries_from_bytes(&data),
        crate::identity::CappedRead::OverCap { .. } => needed_libraries_scattered(file),
    }
}

/// [`needed_libraries`] from ranged reads past the retention: the
/// same ranged fetch and agreement the scattered inspection runs,
/// with the `DT_NEEDED` walk over the agreed strings.
fn needed_libraries_scattered(file: &std::fs::File) -> Result<Vec<String>, String> {
    let (ranged, agree) =
        fetch_ranged_elf_with_agreement(file, |file, bytes, offset| file.read_at(bytes, offset))?;
    crate::ranged::needed_libraries_in_ranged(&ranged, agree)
}

fn needed_libraries_from_bytes(data: &[u8]) -> Result<Vec<String>, String> {
    let (object, _, _) = classified_validated_object(data)?;
    // The section walk first: structural bounds (entry floods,
    // over-long names, runaway totals) refuse with their specific
    // caps before any view comparison — hostile tables trip those
    // first.
    let names = needed_libraries_in_object(&object)?;
    // The loader reads `PT_DYNAMIC`, never section headers: parse
    // that view (stopping at `DT_NULL`, strings bounded by
    // `DT_STRSZ`) and require exact agreement with the section
    // walk before any name returns — a split array or string view
    // names a decoy the loader never reads. Without a
    // `PT_DYNAMIC` segment the loader loads no dependencies, so
    // the answer is empty whatever the section table claims.
    let Some(loader_names) = needed_libraries_loader_view(data, &object)? else {
        return Ok(Vec::new());
    };
    if loader_names != names {
        return Err(
            "the section and dynamic-segment views disagree; needed libraries are unproven"
                .to_string(),
        );
    }
    // Then the agreement gate (ruling A, Devin 5): the symbol/hash
    // views must also agree before names return. Static files agree
    // vacuously and return empty, exactly as before.
    if !exports_proof_within_prefix(data, &mut HashWorkBudget::per_open()) {
        return Err(
            "the section and dynamic-segment views disagree; needed libraries are unproven"
                .to_string(),
        );
    }
    Ok(loader_names)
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
                        dynamic_range = Some((offset, filesz));
                    }
                    _ => {}
                }
            }
            let Some((dyn_off, dyn_filesz)) = dynamic_range else {
                return Ok(None);
            };
            let invalid_table = "invalid ELF dynamic table".to_string();
            let (Ok(dyn_off), Ok(dyn_filesz)) = (
                usize::try_from(dyn_off),
                usize::try_from(dyn_filesz),
            ) else {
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
            let Some(strtab_off) =
                crate::elf_agreement::translate_load_addr(&loads, tags.strtab)
            else {
                return Err("invalid DT_NEEDED string".to_string());
            };
            let (Ok(strtab_off), Ok(strsz)) = (
                usize::try_from(strtab_off),
                usize::try_from(tags.strsz),
            ) else {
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
                    return Err(format!(
                        "DT_NEEDED entries exceed {MAX_DT_NEEDED_ENTRIES}"
                    ));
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
mod tests {
    use super::*;

    /// The file-content queries parse from bounded positional reads,
    /// never a mapping: files the instance hooks already watch must
    /// never be mapped by the observer, and a truncation landing
    /// mid-parse must surface a catchable error, never SIGBUS. Pins
    /// the entry and helper bodies, like the identity pin: the
    /// overlay self-mapping probe keeps its own one-page mapping,
    /// and the kernel maps key probe its own divorced page.
    #[test]
    fn fact_queries_parse_from_reads_never_a_mapping() {
        let source = concat!(
            include_str!("elf_exports.rs"),
            include_str!("elf_rawscan.rs")
        );
        // Match a top-level definition (line start, possibly after
        // `pub`), never the entry names in this test's own list.
        for entry in [
            "fn read_raw_scan_facts_bounded(",
            "fn read_raw_scan_facts_bounded_with_reader(",
            "fn read_export_facts(",
            "fn read_export_facts_bounded(",
            "fn needed_libraries(",
            "fn export_facts_scattered(",
            "fn needed_libraries_scattered(",
            "fn raw_scan_facts_from_bytes_with_names(",
            "fn raw_scan_facts_from_ranged(",
            "fn raw_scan_tables_past_retention(",
        ] {
            let body = source
                .match_indices(entry)
                .find(|(at, _)| {
                    let before = &source[..*at];
                    before.ends_with('\n')
                        || before.ends_with("\npub ")
                        || before.ends_with("\npub(crate) ")
                })
                .map(|(at, _)| &source[at..])
                .unwrap_or_else(|| panic!("the entry keeps its name: {entry}"))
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

    const FUNCTION_STARTS_REFUSAL: &str = "function starts past the bound; starts unproven";

    /// Minimal ELF64 executive: one RX LOAD over the whole file plus
    /// the given sections. Returns the bytes.
    fn craft_exec(sections: &[(&[u8], u32, usize)], shstrtab: Option<&[u8]>) -> Vec<u8> {
        // Layout: ehdr (64) + phdr (56), section blobs from 4096,
        // shstrtab, then shdrs. shstrndx 0 unless a name table ships.
        let mut names: Vec<u8> = vec![0];
        let mut name_off = Vec::new();
        for (index, _) in sections.iter().enumerate() {
            name_off.push(names.len());
            names.extend_from_slice(format!("s{index}\0").as_bytes());
        }
        let shstrtab_bytes;
        let (shstrndx, shstrtab_len) = match shstrtab {
            Some(table) => {
                shstrtab_bytes = table.to_vec();
                (sections.len() + 1, table.len())
            }
            None => {
                shstrtab_bytes = names.clone();
                (sections.len() + 1, names.len())
            }
        };
        let mut blobs = Vec::new();
        let mut blob_off = 4096usize;
        for (data, _, _) in sections {
            blobs.push(blob_off);
            blob_off += data.len();
        }
        let str_off = blob_off;
        blob_off += shstrtab_len;
        let shoff = blob_off.div_ceil(8) * 8;
        let shnum = sections.len() + 2;
        let file_len = shoff + shnum * 64;
        let mut bytes = vec![0u8; file_len];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
        bytes[62..64].copy_from_slice(&(shstrndx as u16).to_le_bytes());
        // LOAD RX over everything.
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&0u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&(file_len as u64).to_le_bytes());
        bytes[104..112].copy_from_slice(&(file_len as u64).to_le_bytes());
        bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
        for (index, ((data, kind, link), off)) in sections.iter().zip(blobs.iter()).enumerate() {
            bytes[*off..*off + data.len()].copy_from_slice(data);
            let at = shoff + (index + 1) * 64;
            bytes[at..at + 4].copy_from_slice(&(name_off[index] as u32).to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&2u64.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&(*off as u64).to_le_bytes());
            bytes[at + 24..at + 32].copy_from_slice(&(*off as u64).to_le_bytes());
            bytes[at + 32..at + 40].copy_from_slice(&(data.len() as u64).to_le_bytes());
            bytes[at + 40..at + 44].copy_from_slice(&(*link as u32).to_le_bytes());
        }
        bytes[str_off..str_off + shstrtab_bytes.len()].copy_from_slice(&shstrtab_bytes);
        let at = shoff + (sections.len() + 1) * 64;
        if shstrtab.is_some() {
            bytes[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
        }
        bytes[at + 4..at + 8].copy_from_slice(&3u32.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&(shstrtab_bytes.len() as u64).to_le_bytes());
        bytes
    }

    #[test]
    fn function_starts_refuse_symbol_floods_loudly() {
        // 4M + 2 text definitions (`object` skips the null symbol):
        // the starts set refuses with the named reason instead of
        // silently keeping the first 4M.
        let count = MAX_FUNCTION_STARTS + 2;
        let mut symtab = vec![0u8; count * 24];
        for index in 0..count {
            let at = index * 24;
            symtab[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
            symtab[at + 4] = 0x12;
            symtab[at + 6..at + 8].copy_from_slice(&1u16.to_le_bytes());
            symtab[at + 8..at + 16].copy_from_slice(&((index * 16) as u64).to_le_bytes());
        }
        let bytes = craft_exec(&[(&symtab, 2, 2), (b"\0x\0", 3, 0)], None);
        let (object, _, _) = classified_validated_object(&bytes).unwrap();
        assert_eq!(
            function_starts_in_object(&object).unwrap_err(),
            FUNCTION_STARTS_REFUSAL
        );
    }

    #[test]
    fn function_starts_refuse_fde_table_floods_loudly() {
        // An FDE table past the entry bound: the starts set refuses
        // instead of silently keeping the table's prefix.
        let fde_count = MAX_EH_FRAME_HDR_FDE_ENTRIES + 1;
        let mut hdr = vec![0u8; 16 + fde_count * 8];
        hdr[0] = 1;
        hdr[1] = 0x00;
        hdr[2] = 0x03;
        hdr[3] = 0x03;
        hdr[12..16].copy_from_slice(&(fde_count as u32).to_le_bytes());
        let shstrtab = b"\0.eh_frame_hdr\0";
        let bytes = craft_exec(&[(&hdr, 1, 0)], Some(shstrtab));
        let (object, _, _) = classified_validated_object(&bytes).unwrap();
        assert_eq!(
            function_starts_in_object(&object).unwrap_err(),
            FUNCTION_STARTS_REFUSAL
        );
    }
}
