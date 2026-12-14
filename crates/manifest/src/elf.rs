//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! ELF facts the observer needs about an object's *bytes*: which registry symbols it
//! exports and where they live as file offsets. Offsets are ELF object-file byte
//! offsets (docs/notes/aya-offset-semantics.md) — the same domain manifest records use,
//! so a scanned offset and a manifest offset are directly comparable.

use std::ops::Range;
use std::os::unix::fs::FileExt as _;

use crate::identity::{read_object_bytes, read_object_bytes_with};
use crate::io_capped::loop_read_capped_at;
use crate::ranged::{
    fetch_ranged_elf_with_agreement, ranged_export_walk, ranged_exports_authoritative,
};
use object::read::elf::FileHeader as _;
use object::read::elf::ProgramHeader as _;
use object::read::elf::SectionHeader as _;
use object::{
    Architecture, BinaryFormat, Object as _, ObjectSection as _, ObjectSegment as _,
    ObjectSymbol as _, SymbolKind, elf,
};

// Table bounds, spans, and offset queries live in `elf_tables`; the
// re-exports keep every caller's `elf::` path working.
pub use crate::elf_tables::{
    ElfTableBounds, entry_file_offset, read_table_bounds, read_table_bounds_with,
    symbol_file_offset, symbol_file_offset_bounded, table_bounds_from_header,
};
pub(crate) use crate::elf_agreement::{
    SymbolViewSpans, dynamic_symbol_views_agree, exports_proof_within_prefix,
};
pub(crate) use crate::elf_tables::{
    ElfHeaderLayout, dyn_span_sizes, elf_header_layout, intersect_raw_metadata_ranges,
    merge_raw_metadata_ranges, parse_raw_scan_shdrs, raw_scan_facts_from_bytes,
    raw_scan_spans_within, raw_scan_spans_within_prefix, section0_location, section_table_range,
    subtract_raw_zero_fill_projections,
};

pub(crate) const MAX_INTERPRETER_BYTES: usize = 4096;

/// Bound on an ELF program-header table any parse may walk: 64 KiB
/// (1,170 entries at 56 bytes). Tables are charged sparsely, but the
/// export parse builds one map entry per load segment and one range
/// per executable segment, so an unbounded table is unbounded memory
/// (a 224 MiB / 4M-segment file reached about 1 GiB RSS). Real tables
/// are tiny (896 bytes max over 9,467 system ELFs), so the cap refuses
/// only crafted files — never a size gate on the file itself.
pub const MAX_PROGRAM_TABLE_BYTES: u64 = 64 * 1024;

/// Bound on an ELF section-header table any parse may walk: 1 MiB
/// (16,384 entries at 64 bytes). Real tables are kilobytes (4 KiB max
/// over 9,467 system ELFs, in libc), so the cap refuses only crafted
/// files — never a size gate on the file itself.
pub const MAX_SECTION_TABLE_BYTES: u64 = 1024 * 1024;

/// Bound on `.eh_frame_hdr` FDE entries any unwind walk parses:
/// 2^20 entries (8 MiB of starts). Real tables are thousands
/// (1.5 MiB max over 6,356 system ELFs, in libwebkit), so the cap
/// refuses only crafted floods, fail-closed: fewer starts prove
/// fewer entries, never a wrong one.
pub const MAX_EH_FRAME_HDR_FDE_ENTRIES: usize = 1_048_576;

/// Bound on proven function starts any object retains: 2^22 entries
/// (32 MiB). Real objects are thousands (140,043 symtab entries max
/// over 6,356 system ELFs, in dockerd), so the cap refuses only
/// crafted floods, fail-closed like the FDE cap.
pub const MAX_FUNCTION_STARTS: usize = 4_194_304;

/// Bound on same-name definitions the exports walk retains: 16
/// twins per name. Distinct names are unbounded-by-count — large
/// real tables (8k+ exports) read completely; memory is bounded by
/// the caller's wanted list times this cap. Real duplicates are
/// version twins (a handful), so past the cap the walk flags a
/// duplicate flood and every consumer refuses loudly — never a
/// silent cut.
pub const MAX_EXPORT_DUPLICATES_PER_NAME: usize = 16;

/// Refusal when a walk meets a duplicate flood: corruption or a
/// hostile table. The flood matcher claims it (see
/// [`is_flood_refusal_reason`]), so the verdict is loud, cached,
/// and terminal, never a silent cut and never a re-fetch storm.
pub(crate) const DUPLICATE_FLOOD_REFUSAL: &str =
    "duplicate export flood past the per-name bound; exports unproven";

/// Refusal when function starts meet a flood: corruption or a
/// hostile table, loud for the same reason as [`DUPLICATE_FLOOD_REFUSAL`].
pub(crate) const FUNCTION_STARTS_REFUSAL: &str = "function starts past the bound; starts unproven";

/// Bound on dynamic-table entries the DT_NEEDED walk scans: 65536
/// (1 MiB of table). Real tables are dozens of entries (94 max over
/// 6,356 system ELFs, in libwebkit), so the cap refuses only crafted
/// tables before the walk spends unbounded time in them.
pub const MAX_DYNAMIC_ENTRIES_SCANNED: usize = 65_536;

/// Bound on GNU hash chain entries the section/dynamic agreement
/// walks to establish the runtime symbol count: 2^20 symbols (4 MiB
/// of chain). Real chains are thousands; the walk reads 4 bytes per
/// entry and allocates nothing, so the cap only bounds time — past
/// it the extent is unproven and the answer doubts, fail-closed.
pub const MAX_HASH_CHAIN_SYMBOLS: usize = 1 << 20;

/// Bound on DT_NEEDED entries any object reports: 4096 names. Real
/// objects need dozens (64 max over 6,356 system ELFs, in
/// libwebkit), so the cap refuses only crafted floods.
pub const MAX_DT_NEEDED_ENTRIES: usize = 4096;

/// Bound on one DT_NEEDED name: 4096 bytes (PATH_MAX). Real names
/// are short, so the cap refuses only crafted strings.
pub const MAX_DT_NEEDED_NAME_BYTES: usize = 4096;

/// Bound on all DT_NEEDED names of one object together: 1 MiB.
/// Backstops thousands of at-cap names; real totals are kilobytes.
pub const MAX_DT_NEEDED_TOTAL_BYTES: usize = 1024 * 1024;

/// Bound on the bytes the bounded proof retains for one file: 128 MiB.
/// Files past it are proven from their leading prefix (headers, tables,
/// and whatever spans land inside) while the proof reports whether the
/// exports answer is authoritative; nothing is ever skipped for its
/// size. The bound clears every real object with headroom (57.7 MiB
/// max span end over 6,356 system ELFs, pandoc's `.dynstr`) while a
/// hostile sparse file stays a bounded transient instead of an OOM.
pub const MAX_BOUNDED_PROOF_BYTES: u64 = 128 * 1024 * 1024;

// Dynamic spans carry no fixed cap here: they are only sized, and the
// scan refuses them against the whole window it charges them to (see
// `ElfTableBounds::span_refusal`), cached per object on the retained-read
// path. Paths that already read and charged every byte (snapshots, pins)
// and run's launch classification never apply span refusals, so real
// spans (pandoc: 11.5 MB `.dynsym`, 43.7 MB `.dynstr`) parse on every
// path. There is deliberately no `MAX_DYN_SPAN_BYTES`: a fixed per-span
// cap refuses real files.


/// Whether a refusal reason names an over-cap table: the fixed header
/// caps plus the whole-window dynamic-span (and walked-total) refusals,
/// plus the retention-past refusal (tables past the byte retention the
/// raw scan retains). The scan caches exactly these per file identity,
/// so the prefix match cannot drift from the reasons above.
pub fn is_table_cap_reason(reason: &str) -> bool {
    reason.starts_with("ELF program-header table is ")
        || reason.starts_with("ELF section-header table is ")
        || reason.starts_with("ELF dynamic-symbol table is ")
        || reason.starts_with("ELF dynamic-string table is ")
        || reason.starts_with("ELF dynamic table is ")
        || reason.starts_with("ELF tables are ")
}

/// Whether a refusal reason names a file the gate refuses before any
/// parse: non-ELF magic (including unknown class and short files),
/// non-ELF kinds, and big-endian ELF. The texts are the legacy
/// parser's, so the prefix matches cannot drift from them.
pub fn is_format_refusal_reason(reason: &str) -> bool {
    reason.starts_with("not an ELF object")
        || reason == "not a little-endian ELF object"
        || reason.starts_with("not parseable as an ELF object: ")
}

/// Whether a refusal reason names a flood in a walked table:
/// duplicate exports past the per-name bound, or function starts
/// past the total bound. Corruption or a hostile table, stable per
/// file identity (the same bytes refuse the same way under the
/// scan's fixed wanted list), so the scan caches it under the pin
/// bracket and owes no rescan. The prefix matches cannot drift from
/// the refusal texts above.
pub fn is_flood_refusal_reason(reason: &str) -> bool {
    reason.starts_with("duplicate export flood past the per-name bound")
        || reason.starts_with("function starts past the bound")
}

/// Whether a refusal is cacheable per file identity: over-cap tables
/// (header and dynamic spans), the pre-parse format refusals, and
/// the walked-table floods. The scan caches exactly these under the
/// pin bracket, so the match cannot drift from the reasons above.
pub fn is_gate_refusal_reason(reason: &str) -> bool {
    is_table_cap_reason(reason)
        || is_format_refusal_reason(reason)
        || is_flood_refusal_reason(reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SymbolFact {
    pub virtual_address: u64,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ElfAbi {
    Lp64,
    Ilp32,
}

/// File-derived facts for raw memory scanning. Structural metadata may
/// contain function addresses, but those words are not ordinal anchors.
#[derive(Debug, PartialEq, Eq)]
pub struct RawScanElfFacts {
    pub abi: ElfAbi,
    pub exports: Vec<(String, u64)>,
    /// A 3.x interface getter name (`C_GetInterface`/`C_GetInterfaceList`)
    /// appears among the image's dynamic symbols in any symbol type —
    /// including non-definitions (`STT_GNU_IFUNC`, absolute) that
    /// `is_definition` excludes from `exports`.
    pub getter_present: bool,
    /// Sticky: the exports walk skipped a symbol it could not read
    /// (unreadable name) or translate (a wanted definition outside every
    /// segment), so `exports` may be incomplete.
    pub witness_fault: bool,
    pub excluded_anchor_ranges: Vec<(u64, u64)>,
    pub structural_bytes: u64,
    pub work_units: u64,
}

/// One bounded read of an already-opened ELF, retained for every later query.
#[derive(Debug)]
pub struct ElfSnapshot {
    pub(crate) data: Vec<u8>,
    abi: ElfAbi,
    interpreter: Option<Range<usize>>,
    executable_ranges: Vec<(u64, u64)>,
    table_bounds: ElfTableBounds,
    /// Length the segment ranges were validated against: the whole
    /// file for [`ElfSnapshot::read`], the true file length for a
    /// retained prefix (ranges past the prefix are honest truncation,
    /// not corruption).
    validated_len: u64,
}

/// Table bounds for bytes already in memory (retained reads, snapshots):
/// the ELF header prefix plus section 0 sliced from the same bytes,
/// plus the already-bounded section table for the dynamic spans.
/// Refuses over-cap header tables with their named gap reasons and
/// non-ELF, unknown-class, and big-endian files with the legacy texts
/// before any parse; spans are only sized, never refused here, so
/// snapshots, pins and run's launch classification admit real spans.
/// Anything else unreadable admits for the legacy parser's fast failure.
fn gate_table_bounds(data: &[u8]) -> Result<ElfTableBounds, String> {
    let header = data.get(..64).unwrap_or(data);
    let section0 = section0_location(header).and_then(|(offset, size)| {
        usize::try_from(offset)
            .ok()
            .and_then(|offset| data.get(offset..offset.checked_add(size)?))
    });
    let mut bounds = table_bounds_from_header(header, section0)?;
    let Some((offset, bytes)) = section_table_range(header, &bounds) else {
        return Ok(bounds);
    };
    let class = header.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return Ok(bounds);
    };
    let Ok(offset) = usize::try_from(offset) else {
        return Ok(bounds);
    };
    let Some(end) = offset.checked_add(bytes) else {
        return Ok(bounds);
    };
    let Some(table) = data.get(offset..end) else {
        return Ok(bounds);
    };
    let file_len = data.len() as u64;
    let (dynsym, dynstr, dynamic) = dyn_span_sizes(table, layout, bounds.section_entries, file_len);
    bounds.dynsym_bytes = dynsym;
    bounds.dynstr_bytes = dynstr;
    bounds.dynamic_bytes = dynamic;
    Ok(bounds)
}

/// Structural classification only (ELF magic, endianness, class/machine);
/// segment ranges are unchecked. Never translate addresses or offsets from
/// the returned object — use `classified_validated_object` for any export
/// walk or range query. The table gate runs first, so every entry point
/// funnelling here refuses over-cap header tables and non-ELF,
/// unknown-class, and big-endian files before the parser walks them;
/// dynamic spans are only sized here, never refused. The checks below
/// are defense in depth for what the gate admits.
pub fn classified_object(data: &[u8]) -> Result<(object::File<'_>, ElfAbi), String> {
    gate_table_bounds(data)?;
    let object = object::File::parse(data)
        .map_err(|error| format!("not parseable as an ELF object: {error}"))?;
    if object.format() != BinaryFormat::Elf {
        return Err(format!("not an ELF object ({:?})", object.format()));
    }
    if !object.is_little_endian() {
        return Err("not a little-endian ELF object".into());
    }
    let abi = match (object.is_64(), object.architecture()) {
        (true, Architecture::X86_64) => ElfAbi::Lp64,
        (false, Architecture::I386) => ElfAbi::Ilp32,
        _ => {
            return Err(format!(
                "not a conventional x86 Linux ELF object (class {}, architecture {:?}); \
                 x32, class/machine mismatches and foreign architectures are refused",
                if object.is_64() { 64 } else { 32 },
                object.architecture()
            ));
        }
    };
    Ok((object, abi))
}

pub(crate) fn parse(data: &[u8]) -> Result<object::File<'_>, String> {
    classified_object(data).map(|(object, _)| object)
}

/// Segment-range validation shared by the snapshot and retained-read paths:
/// every segment's virtual range must not overflow `u64`, and every file
/// range must lie within the `data_len` bytes actually present. Returns the
/// executable file ranges for the snapshot's attachability index. Both
/// query paths refuse corrupt headers here, before any address translation.
pub(crate) fn validated_segment_ranges(
    object: &object::File<'_>,
    data_len: u64,
) -> Result<Vec<(u64, u64)>, String> {
    let mut executable_ranges = Vec::new();
    for segment in object.segments() {
        segment
            .address()
            .checked_add(segment.size())
            .ok_or_else(|| "segment virtual-address range overflows u64".to_string())?;
        let file_range = {
            let (start, size) = segment.file_range();
            let end = start
                .checked_add(size)
                .ok_or_else(|| "segment file range overflows u64".to_string())?;
            if end > data_len {
                return Err("segment file range extends past the ELF bytes".into());
            }
            (start, end)
        };
        if segment.permissions().executable() {
            executable_ranges.push(file_range);
        }
    }
    Ok(executable_ranges)
}

/// `classified_object` plus the snapshot's segment-range validation, with
/// the executable file ranges the parse produced. Every export walk goes
/// through here so corrupt headers refuse before any address translation.
/// The snapshot constructor keeps its own order (interpreter first) and does
/// not use this entry, preserving its error precedence for doubly-corrupt
/// images.
// The tuple return matches the file's existing export-facts tuples; no alias
// without a new shared type.
#[allow(clippy::type_complexity)]
pub(crate) fn classified_validated_object(
    data: &[u8],
) -> Result<(object::File<'_>, ElfAbi, Vec<(u64, u64)>), String> {
    let (object, abi) = classified_object(data)?;
    let executable_ranges = validated_segment_ranges(&object, data.len() as u64)?;
    Ok((object, abi, executable_ranges))
}

pub(crate) fn file_offset(object: &object::File<'_>, address: u64) -> Option<u64> {
    translate_file_offset(object, address, false)
}

/// `file_offset` restricted to executable segments: a function-entry
/// proof must resolve through a `PF_X` segment, so an address in a
/// data segment (a decoy symbol, a corrupt unwind entry) translates
/// to no file offset and contributes no proof. Data lookups keep the
/// unrestricted `file_offset` above.
fn executable_file_offset(object: &object::File<'_>, address: u64) -> Option<u64> {
    translate_file_offset(object, address, true)
}

fn translate_file_offset(
    object: &object::File<'_>,
    address: u64,
    executable_only: bool,
) -> Option<u64> {
    object.segments().find_map(|segment| {
        if executable_only && !segment.permissions().executable() {
            return None;
        }
        let start = segment.address();
        let end = start.checked_add(segment.size())?;
        if !(start..end).contains(&address) {
            return None;
        }
        let (file_start, file_size) = segment.file_range();
        let delta = address - start;
        (delta < file_size)
            .then(|| file_start.checked_add(delta))
            .flatten()
    })
}

fn load_memory_contains(object: &object::File<'_>, address: u64, end: u64) -> bool {
    macro_rules! contains {
        ($elf:expr) => {{
            let endian = $elf.endian();
            $elf.elf_program_headers()
                .iter()
                .filter(|segment| segment.p_type(endian) == elf::PT_LOAD)
                .any(|segment| {
                    let start: u64 = segment.p_vaddr(endian).into();
                    let size: u64 = segment.p_memsz(endian).into();
                    start <= address
                        && start
                            .checked_add(size)
                            .is_some_and(|segment_end| end <= segment_end)
                })
        }};
    }
    match object {
        object::File::Elf32(object) => contains!(object),
        object::File::Elf64(object) => contains!(object),
        _ => false,
    }
}

fn interpreter(object: &object::File<'_>) -> Result<Option<Range<usize>>, String> {
    let mut found = None;
    macro_rules! read_interpreter {
        ($elf:expr) => {{
            for segment in $elf
                .elf_program_headers()
                .iter()
                .filter(|segment| segment.p_type($elf.endian()) == elf::PT_INTERP)
            {
                if found.is_some() {
                    return Err("ELF contains more than one PT_INTERP segment".into());
                }
                let bytes = segment
                    .data($elf.endian(), $elf.data())
                    .map_err(|_| "malformed PT_INTERP file range".to_string())?;
                if bytes.is_empty() || bytes.len() > MAX_INTERPRETER_BYTES {
                    return Err(format!(
                        "PT_INTERP length {} is outside 1..={MAX_INTERPRETER_BYTES}",
                        bytes.len()
                    ));
                }
                let Some(path) = bytes.strip_suffix(&[0]) else {
                    return Err("PT_INTERP is not terminated by one trailing NUL".into());
                };
                if path.is_empty() || path.contains(&0) {
                    return Err("PT_INTERP contains an empty path or embedded NUL".into());
                }
                let (offset, _) = segment.file_range($elf.endian());
                let start: usize = offset
                    .try_into()
                    .map_err(|_| "PT_INTERP offset does not fit usize")?;
                let end = start
                    .checked_add(path.len())
                    .ok_or_else(|| "PT_INTERP range overflows usize".to_string())?;
                found = Some(start..end);
            }
        }};
    }
    match object {
        object::File::Elf32(object) => read_interpreter!(object),
        object::File::Elf64(object) => read_interpreter!(object),
        _ => return Err("not an ELF object".into()),
    }
    Ok(found)
}

impl ElfSnapshot {
    pub fn read(file: &std::fs::File) -> Result<Self, String> {
        let data = read_object_bytes(file)?;
        Self::from_data(data)
    }

    pub fn read_with_reader(
        file: &std::fs::File,
        reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    ) -> Result<Self, String> {
        let data = read_object_bytes_with(file, reader)?;
        Self::from_data(data)
    }

    /// [`read`](Self::read) that retains at most `cap` bytes: one
    /// capped read takes `cap + 1`, so a file past the cap —
    /// statically huge or grown mid-read — declines with `Ok(None)`
    /// instead of sizing any retention from stat. No length comes
    /// from stat anywhere on this path. Real failures (non-ELF,
    /// over-cap tables, torn reads, I/O errors) stay `Err` with
    /// their named reasons.
    pub fn read_capped(file: &std::fs::File, cap: u64) -> Result<Option<Self>, String> {
        use std::os::unix::fs::FileExt as _;
        Self::read_capped_with_reader(file, |file, bytes, offset| file.read_at(bytes, offset), cap)
    }

    /// [`read_capped`](Self::read_capped) with an injectable
    /// positioned reader: tests grow the file and count the moved
    /// bytes through it; production reads the file.
    pub fn read_capped_with_reader(
        file: &std::fs::File,
        reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
        cap: u64,
    ) -> Result<Option<Self>, String> {
        use crate::identity::CappedRead;
        match crate::identity::read_object_bytes_capped(file, reader, cap)? {
            CappedRead::Complete { data, .. } => Ok(Some(Self::from_data(data)?)),
            CappedRead::OverCap { .. } => Ok(None),
        }
    }

    fn from_data(data: Vec<u8>) -> Result<Self, String> {
        // The bounds are kept for pre-parse charging; `classified_object`
        // below re-runs the same header-only gate before parsing.
        let table_bounds = gate_table_bounds(&data)?;
        let (object, abi) = classified_object(&data)?;
        let interpreter = interpreter(&object)?;
        let validated_len = data.len() as u64;
        let executable_ranges = validated_segment_ranges(&object, validated_len)?;

        Ok(Self {
            data,
            abi,
            interpreter,
            executable_ranges,
            table_bounds,
            validated_len,
        })
    }

    /// Snapshot over a retained prefix of a `file_len`-byte file: the
    /// capped-prefix probe already applied the header-table refusals,
    /// so the gate here only re-derives bounds for charging (spans
    /// past the prefix size as zero — the authoritative flag, not a
    /// refusal, reports them). Segments validate against the true
    /// file length: corrupt headers (ranges past EOF, overflowing
    /// arithmetic) refuse exactly as on the whole-file path, while
    /// honest truncation past the retained prefix parses on.
    fn from_prefix(data: Vec<u8>, file_len: u64) -> Result<Self, String> {
        let table_bounds = gate_table_bounds(&data)?;
        let (object, abi) = classified_object(&data)?;
        let interpreter = interpreter(&object)?;
        let executable_ranges = validated_segment_ranges(&object, file_len)?;

        Ok(Self {
            data,
            abi,
            interpreter,
            executable_ranges,
            table_bounds,
            validated_len: file_len,
        })
    }

    /// [`read`](Self::read) that retains at most
    /// [`MAX_BOUNDED_PROOF_BYTES`]: no length comes from stat — one
    /// capped read takes `cap + 1`, so complete files snapshot whole
    /// and files past the retention (statically huge or grown
    /// mid-read) snapshot from the held prefix. Returns the snapshot
    /// plus whether its exports answers are authoritative (see
    /// [`exports_proof_within_prefix`]): a miss under `false` is
    /// unproven, never a negative, while found exports stay sound
    /// positives from real bytes. Whole bytes still run the
    /// verifier: a complete file without a section table (or without
    /// `SHT_DYNSYM` under a `PT_DYNAMIC`) proves no negative either.
    /// Refusals (non-ELF, over-cap tables, read failures) carry their
    /// named reasons. Never a mapping.
    pub fn read_bounded(file: &std::fs::File) -> Result<(Self, bool), String> {
        use crate::identity::CappedRead;
        use std::os::unix::fs::FileExt as _;
        // Message/validation length only: the capped read below
        // enforces the retention at the read call however the file
        // moves.
        let metadata = file
            .metadata()
            .map_err(|error| format!("metadata failed: {error}"))?;
        if !metadata.file_type().is_file() {
            return Err("not a regular file".into());
        }
        let file_len = metadata.len();
        // The bounds probe runs first, so over-cap tables and
        // non-ELF files refuse with their named reasons before any
        // large retention. It shares the parse gate, so its refusals
        // agree with the parse path exactly.
        let (bounds, _) =
            read_table_bounds_with(|bytes, offset| file.read_at(bytes, offset), file_len);
        bounds?;
        // The capped outcome — not any length — decides whole vs
        // prefix: a file that grew to exactly the retention still
        // proves from its prefix, never as whole bytes.
        let snapshot = match crate::identity::read_object_bytes_capped(
            file,
            |file, bytes, offset| file.read_at(bytes, offset),
            MAX_BOUNDED_PROOF_BYTES,
        )? {
            CappedRead::Complete { data, .. } => Self::from_data(data)?,
            CappedRead::OverCap { prefix } => Self::from_prefix(prefix, file_len)?,
        };
        let authoritative = exports_proof_within_prefix(&snapshot.data);
        Ok((snapshot, authoritative))
    }

    pub fn abi(&self) -> ElfAbi {
        self.abi
    }

    /// The header-table bounds this snapshot was admitted under, for
    /// pre-parse charging by callers that read the bytes first.
    pub fn table_bounds(&self) -> ElfTableBounds {
        self.table_bounds
    }

    pub fn interpreter(&self) -> Option<&[u8]> {
        self.interpreter
            .as_ref()
            .map(|range| &self.data[range.clone()])
    }

    pub fn defined_symbol(&self, name: &str) -> Result<Option<SymbolFact>, String> {
        let object = parse(&self.data)?;
        let mut found = None;
        for symbol in object.dynamic_symbols().chain(object.symbols()) {
            if symbol.name() != Ok(name) || !symbol.is_definition() {
                continue;
            }
            let Some(file_offset) = file_offset(&object, symbol.address()) else {
                continue;
            };
            let fact = SymbolFact {
                virtual_address: symbol.address(),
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
        Ok(found)
    }

    /// Address of one definition whose complete value lies in PT_LOAD memory.
    /// Unlike `defined_symbol`, this intentionally accepts zero-filled BSS.
    pub fn defined_symbol_virtual_address(
        &self,
        name: &str,
        size: usize,
    ) -> Result<Option<u64>, String> {
        let object = parse(&self.data)?;
        let size = u64::try_from(size).map_err(|_| "symbol size does not fit u64")?;
        let mut found = None;
        for symbol in object.dynamic_symbols().chain(object.symbols()) {
            if symbol.name() != Ok(name) || !symbol.is_definition() {
                continue;
            }
            let address = symbol.address();
            let end = address
                .checked_add(size)
                .ok_or_else(|| format!("symbol {name:?} memory range overflows u64"))?;
            if !load_memory_contains(&object, address, end) {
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
        Ok(found)
    }

    pub fn is_executable_offset(&self, offset: u64) -> bool {
        self.executable_ranges
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
    }

    pub fn exports_matching(&self, wanted: &[&str]) -> Result<Vec<(String, u64)>, String> {
        Ok(self.exports_matching_walked(wanted)?.exports)
    }

    fn exports_matching_walked(&self, wanted: &[&str]) -> Result<ExportWalk, String> {
        // The bytes were validated at construction, so the shared validation
        // always passes here; the walk still goes through the one entry.
        // Ranges re-validate against the construction length (the whole
        // file, or the true file length under a retained prefix), so an
        // honestly truncated prefix walks its retained tables instead of
        // refusing ranges the constructor admitted.
        let (object, _) = classified_object(&self.data)?;
        let _ = validated_segment_ranges(&object, self.validated_len)?;
        let walk = exports_matching_in_object(&object, wanted);
        if walk.duplicate_flood {
            return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
        }
        Ok(walk)
    }

    pub fn raw_scan_facts(&self, wanted: &[&str]) -> Result<RawScanElfFacts, String> {
        raw_scan_facts_from_bytes(&self.data, wanted)
    }
}


/// Whether the raw-scan tables provably extend past `retention`
/// bytes, from positioned header reads alone (64 bytes plus the
/// section table, at most 1 MiB): the zero-read decline gate for
/// files already past the retention. Lenient by design — any doubt
/// (short reads, corrupt headers, over-cap tables, I/O errors)
/// returns false and the retention read decides precisely, so
/// corrupt files still refuse with their gate reasons, never with
/// the retention decline.
fn raw_scan_tables_past_retention(file: &std::fs::File, retention: u64) -> bool {
    fn loop_read(file: &std::fs::File, buf: &mut [u8], offset: u64) -> Option<usize> {
        let (done, error) = loop_read_capped_at(buf, offset, |slot, at| file.read_at(slot, at));
        if error.is_some() { None } else { Some(done) }
    }
    let mut header = [0u8; 64];
    if loop_read(file, &mut header, 0) != Some(64) {
        return false;
    }
    let class = header[4];
    let Some(layout) = elf_header_layout(class) else {
        return false;
    };
    let word = |at: usize, n: usize| -> Option<u64> {
        let slice = header.get(at..at + n)?;
        let mut padded = [0u8; 8];
        padded[..n].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    };
    let (Some(shoff), Some(shentsize), Some(e_shnum)) = (
        word(layout.o_shoff, layout.w_size),
        word(layout.o_shentsize, 2),
        word(layout.o_shnum, 2),
    ) else {
        return false;
    };
    if shentsize as usize != layout.shdr {
        return false;
    }
    let mut shnum = e_shnum as usize;
    if shnum == 0 {
        if shoff == 0 {
            return false;
        }
        // Extended count in section 0's size, from the fetched bytes.
        let mut first = vec![0u8; layout.shdr];
        if loop_read(file, &mut first, shoff) != Some(layout.shdr) {
            return false;
        }
        let size = first
            .get(layout.o_size..layout.o_size + layout.w_size)
            .map(|slice| {
                let mut padded = [0u8; 8];
                padded[..layout.w_size].copy_from_slice(slice);
                u64::from_le_bytes(padded)
            });
        let Some(size) = size else {
            return false;
        };
        let Ok(size) = usize::try_from(size) else {
            return false;
        };
        shnum = size;
    }
    let table_len = (shnum as u64).saturating_mul(layout.shdr as u64);
    if table_len > MAX_SECTION_TABLE_BYTES {
        return false;
    }
    let Ok(table_len) = usize::try_from(table_len) else {
        return false;
    };
    // Empty table: sectionless enough — the retention decides.
    if table_len == 0 {
        return false;
    }
    let mut table = vec![0u8; table_len];
    if loop_read(file, &mut table, shoff) != Some(table_len) {
        return false;
    }
    let Some(shdrs) = parse_raw_scan_shdrs(&table, layout.shdr, &layout) else {
        return false;
    };
    !raw_scan_spans_within(&shdrs, retention)
}

/// [`raw_scan_facts_from_bytes`] with the GOT name windows read
/// through `names_at` (file offset, length) instead of sliced from
/// `data`: the past-retention path, where the name table may lie
/// past the retained prefix. Same verdicts: each window is nine
/// fixed bytes, and a short read matches nothing, exactly like a
/// short slice.
pub(crate) fn raw_scan_facts_from_bytes_with_names(
    data: &[u8],
    wanted: &[&str],
    names_at: Option<&mut dyn FnMut(u64, usize) -> Option<Vec<u8>>>,
) -> Result<RawScanElfFacts, String> {
    let (object, abi, _) = classified_validated_object(data)?;
    let mut ranges = Vec::new();
    let mut work_units = 0u64;
    macro_rules! collect {
        ($elf:expr) => {{
            let elf = $elf;
            let endian = elf.endian();
            let sections = elf.elf_section_table();
            let programs = elf.elf_program_headers();
            work_units = work_units.saturating_add((sections.len() + programs.len()) as u64);
            let mut by_bias = std::collections::BTreeMap::new();
            let mut loaded_file = Vec::new();
            let mut zero_fill = Vec::new();
            for segment in programs {
                if segment.p_type(endian) != elf::PT_LOAD {
                    continue;
                }
                let (offset, size) = segment.file_range(endian);
                let address: u64 = segment.p_vaddr(endian).into();
                let memory_size: u64 = segment.p_memsz(endian).into();
                // classified_validated_object already checked every LOAD's
                // file/virtual arithmetic and actual file extent.
                let end = offset + size;
                if offset < end {
                    let bias = i128::from(address) - i128::from(offset);
                    let (loads, _) = by_bias
                        .entry(bias)
                        .or_insert_with(|| (Vec::new(), Vec::new()));
                    loads.push((offset, end));
                    loaded_file.push((offset, end));
                }
                if memory_size > size {
                    // A file-named VMA can include the loader-zeroed tail.
                    // Its projected offsets cannot prove metadata ownership,
                    // even if another LOAD really contains metadata there.
                    // memsz removes authority only; it never extends filesz.
                    zero_fill.push((end, offset.saturating_add(memory_size)));
                }
            }
            let index_work = u64::from((by_bias.len() as u64).max(1).ilog2()) + 1;
            work_units = work_units
                .saturating_add((sections.len() as u64).saturating_mul(index_work))
                .saturating_add((programs.len() as u64).saturating_mul(index_work));
            // The existing parser handles ELF32/64 and extended indexes.
            // Only exact GOT names need strings, and each check examines
            // at most nine bytes rather than searching an unbounded name —
            // so the charge below counts examined bytes, never the whole
            // name table (a 2 GiB sparse `.shstrtab` costs bytes, and a
            // later real object still scans in the same pass).
            let (shstrtab_off, names) = elf
                .elf_header()
                .section_strings_index(endian, elf.data())
                .ok()
                .and_then(|index| sections.section(index).ok())
                .and_then(|section| {
                    section
                        .file_range(endian)
                        .map(|(off, _)| (off, section.data(endian, elf.data()).unwrap_or(&[])))
                })
                .unwrap_or((0, &[]));
            // Past the retention the name table itself may lie past the
            // retained prefix while every examined window sits at a
            // known file offset: read those nine bytes positioned
            // instead of slicing them. Same verdicts either way (a
            // short read matches nothing, exactly like a short
            // slice), and the charge counts exactly what moved.
            let mut names_at = names_at;
            let mut positioned_moved = 0u64;
            let mut got_name_at = |sh_name: u32| -> bool {
                if let Some(read) = names_at.as_mut() {
                    let off = match shstrtab_off.checked_add(sh_name as u64) {
                        Some(off) => off,
                        None => return false,
                    };
                    match read(off, 9) {
                        Some(bytes) => {
                            positioned_moved = positioned_moved.saturating_add(bytes.len() as u64);
                            bytes.starts_with(b".got\0") || bytes.starts_with(b".got.plt\0")
                        }
                        None => false,
                    }
                } else {
                    names.get(sh_name as usize..).is_some_and(|name| {
                        name.starts_with(b".got\0") || name.starts_with(b".got.plt\0")
                    })
                }
            };
            let mut got_checks = 0u64;
            for section in sections.iter() {
                let flags: u64 = section.sh_flags(endian).into();
                if flags & u64::from(elf::SHF_ALLOC) == 0 {
                    continue;
                }
                let kind = section.sh_type(endian);
                if kind == elf::SHT_PROGBITS {
                    got_checks = got_checks.saturating_add(1);
                }
                let got = kind == elf::SHT_PROGBITS && got_name_at(section.sh_name(endian));
                let metadata = matches!(
                    kind,
                    elf::SHT_SYMTAB
                        | elf::SHT_STRTAB
                        | elf::SHT_RELA
                        | elf::SHT_HASH
                        | elf::SHT_DYNAMIC
                        | elf::SHT_NOTE
                        | elf::SHT_REL
                        | elf::SHT_DYNSYM
                        | elf::SHT_INIT_ARRAY
                        | elf::SHT_FINI_ARRAY
                        | elf::SHT_PREINIT_ARRAY
                        | elf::SHT_GROUP
                        | elf::SHT_SYMTAB_SHNDX
                        | elf::SHT_RELR
                        | elf::SHT_GNU_HASH
                        | elf::SHT_GNU_VERDEF
                        | elf::SHT_GNU_VERNEED
                        | elf::SHT_GNU_VERSYM
                );
                if !metadata && !got {
                    continue;
                }
                let address: u64 = section.sh_addr(endian).into();
                // File ranges alone are insufficient: section and LOAD must
                // agree on their virtual/file translation at every retained
                // byte, and only actual p_filesz bytes can be structural.
                if let Some((start, len)) = section.file_range(endian)
                    && let Some(end) = start.checked_add(len)
                    && address.checked_add(len).is_some()
                    && start < end
                    && end <= data.len() as u64
                    && let Some((_, metadata)) =
                        by_bias.get_mut(&(i128::from(address) - i128::from(start)))
                {
                    metadata.push((start, end));
                }
            }
            for (loads, metadata) in by_bias.values_mut() {
                merge_raw_metadata_ranges(loads, &mut work_units);
                merge_raw_metadata_ranges(metadata, &mut work_units);
                intersect_raw_metadata_ranges(metadata, loads, &mut ranges, &mut work_units);
            }
            merge_raw_metadata_ranges(&mut loaded_file, &mut work_units);
            // Headers remain structural even without a section table, but
            // only their actually loaded bytes exclude a raw observation.
            let mut headers = vec![(0, std::mem::size_of_val(elf.elf_header()) as u64)];
            let phoff: u64 = elf.elf_header().e_phoff(endian).into();
            let phbytes = std::mem::size_of_val(programs) as u64;
            if let Some(end) = phoff.checked_add(phbytes)
                && phoff < end
                && end <= data.len() as u64
            {
                headers.push((phoff, end));
            }
            merge_raw_metadata_ranges(&mut headers, &mut work_units);
            intersect_raw_metadata_ranges(&headers, &loaded_file, &mut ranges, &mut work_units);
            merge_raw_metadata_ranges(&mut ranges, &mut work_units);
            merge_raw_metadata_ranges(&mut zero_fill, &mut work_units);
            ranges = subtract_raw_zero_fill_projections(ranges, &zero_fill, &mut work_units);
            if names_at.is_some() {
                positioned_moved
            } else {
                got_checks.saturating_mul(9).min(names.len() as u64)
            }
        }};
    }
    let examined_names_bytes = match &object {
        object::File::Elf32(elf) => collect!(elf),
        object::File::Elf64(elf) => collect!(elf),
        _ => unreachable!("classified ELF"),
    };
    let walk = exports_matching_in_object(&object, wanted);
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    Ok(RawScanElfFacts {
        abi,
        exports: walk.exports,
        getter_present: walk.getter_present,
        witness_fault: walk.witness_fault,
        excluded_anchor_ranges: ranges,
        // export_table_bytes already includes the ELF/program headers.
        structural_bytes: export_table_bytes(&object, data.len() as u64)
            .saturating_add(examined_names_bytes)
            .min(data.len() as u64),
        work_units,
    })
}

/// Raw-scan facts from fetched ranges: the fast path of
/// [`read_raw_scan_facts_bounded`]. Mirrors
/// [`raw_scan_facts_from_bytes`] field for field — same anchor
/// ranges, exports walk, and charges — over the tables
/// `fetch_ranged_elf` holds. The caller only invokes it when
/// [`ranged_complete_for_raw_scan`](crate::ranged::ranged_complete_for_raw_scan)
/// holds, and any fetch failure declines to the contiguous
/// fallback, so verdicts agree with the contiguous path by
/// construction. Never a mapping and never a whole-file retention:
/// only the parsed tables move.
pub(crate) fn raw_scan_facts_from_ranged(
    ranged: &crate::ranged::RangedElf,
    wanted: &[&str],
) -> Result<RawScanElfFacts, String> {
    let mut ranges = Vec::new();
    let mut work_units = 0u64;
    work_units = work_units.saturating_add(ranged.sections.len() as u64 + ranged.phnum);
    let mut by_bias = std::collections::BTreeMap::new();
    let mut loaded_file = Vec::new();
    let mut zero_fill = Vec::new();
    for load in &ranged.loads {
        // The fetch already checked every LOAD's file/virtual
        // arithmetic and actual file extent, exactly what the
        // contiguous walk relies on from `classified_validated_object`.
        let end = load.offset + load.filesz;
        if load.offset < end {
            let bias = i128::from(load.vaddr) - i128::from(load.offset);
            let (loads, _) = by_bias
                .entry(bias)
                .or_insert_with(|| (Vec::new(), Vec::new()));
            loads.push((load.offset, end));
            loaded_file.push((load.offset, end));
        }
        if load.memsz > load.filesz {
            zero_fill.push((end, load.offset.saturating_add(load.memsz)));
        }
    }
    let index_work = u64::from((by_bias.len() as u64).max(1).ilog2()) + 1;
    work_units = work_units
        .saturating_add((ranged.sections.len() as u64).saturating_mul(index_work))
        .saturating_add(ranged.phnum.saturating_mul(index_work));
    // The fetched name table plays the contiguous `shstrtab` slice:
    // absent names match nothing, exactly like the empty slice, and
    // each check examines at most nine bytes.
    let names = ranged.shstrtab.as_slice();
    let mut got_checks = 0u64;
    for section in &ranged.sections {
        if section.flags & u64::from(elf::SHF_ALLOC) == 0 {
            continue;
        }
        let kind = section.section_type;
        if kind == elf::SHT_PROGBITS {
            got_checks = got_checks.saturating_add(1);
        }
        let got = kind == elf::SHT_PROGBITS
            && names
                .get(section.name as usize..)
                .is_some_and(|name| name.starts_with(b".got\0") || name.starts_with(b".got.plt\0"));
        let metadata = matches!(
            kind,
            elf::SHT_SYMTAB
                | elf::SHT_STRTAB
                | elf::SHT_RELA
                | elf::SHT_HASH
                | elf::SHT_DYNAMIC
                | elf::SHT_NOTE
                | elf::SHT_REL
                | elf::SHT_DYNSYM
                | elf::SHT_INIT_ARRAY
                | elf::SHT_FINI_ARRAY
                | elf::SHT_PREINIT_ARRAY
                | elf::SHT_GROUP
                | elf::SHT_SYMTAB_SHNDX
                | elf::SHT_RELR
                | elf::SHT_GNU_HASH
                | elf::SHT_GNU_VERDEF
                | elf::SHT_GNU_VERNEED
                | elf::SHT_GNU_VERSYM
        );
        if !metadata && !got {
            continue;
        }
        // A no-data section names no file bytes (the contiguous
        // `file_range` is `None` there).
        if kind == elf::SHT_NOBITS {
            continue;
        }
        let (start, len) = (section.offset, section.size);
        if let Some(end) = start.checked_add(len)
            && section.addr.checked_add(len).is_some()
            && start < end
            && end <= ranged.file_len
            && let Some((_, metadata)) =
                by_bias.get_mut(&(i128::from(section.addr) - i128::from(start)))
        {
            metadata.push((start, end));
        }
    }
    for (loads, metadata) in by_bias.values_mut() {
        merge_raw_metadata_ranges(loads, &mut work_units);
        merge_raw_metadata_ranges(metadata, &mut work_units);
        intersect_raw_metadata_ranges(metadata, loads, &mut ranges, &mut work_units);
    }
    merge_raw_metadata_ranges(&mut loaded_file, &mut work_units);
    let mut headers = vec![(0, ranged.ehdr_len)];
    if let Some(end) = ranged.phoff.checked_add(ranged.phdr_bytes)
        && ranged.phoff < end
        && end <= ranged.file_len
    {
        headers.push((ranged.phoff, end));
    }
    merge_raw_metadata_ranges(&mut headers, &mut work_units);
    intersect_raw_metadata_ranges(&headers, &loaded_file, &mut ranges, &mut work_units);
    merge_raw_metadata_ranges(&mut ranges, &mut work_units);
    merge_raw_metadata_ranges(&mut zero_fill, &mut work_units);
    ranges = subtract_raw_zero_fill_projections(ranges, &zero_fill, &mut work_units);
    let examined_names_bytes = got_checks.saturating_mul(9).min(names.len() as u64);
    let walk = crate::ranged::ranged_export_walk(ranged, wanted);
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    Ok(RawScanElfFacts {
        abi: ranged.abi,
        exports: walk.exports,
        getter_present: walk.getter_present,
        witness_fault: walk.witness_fault,
        excluded_anchor_ranges: ranges,
        structural_bytes: ranged_export_table_bytes(ranged)
            .saturating_add(examined_names_bytes)
            .min(ranged.file_len),
        work_units,
    })
}

/// The [`export_table_bytes`] charge over fetched ranges: headers,
/// program and section tables, the dynamic-symbol table and its
/// linked strings, and the first `SHT_DYNAMIC` section — each only
/// when it parses exactly as the contiguous charge requires (whole
/// entries within the file, strings resolvable), else nothing.
fn ranged_export_table_bytes(ranged: &crate::ranged::RangedElf) -> u64 {
    let mut bytes = ranged.ehdr_len.saturating_add(ranged.phdr_bytes);
    if !ranged.sections.is_empty() {
        let shdr = if ranged.class64 { 64u64 } else { 40u64 };
        bytes = bytes.saturating_add((ranged.sections.len() as u64).saturating_mul(shdr));
    }
    bytes = bytes.saturating_add(ranged.dynsym_span.1);
    if let Some(dynsym_at) = ranged
        .sections
        .iter()
        .position(|section| section.section_type == elf::SHT_DYNSYM)
    {
        let link = ranged.sections[dynsym_at].link as usize;
        if link != 0
            && let Some(linked) = ranged.sections.get(link)
            && linked.section_type != elf::SHT_NOBITS
            && let Some(end) = linked.offset.checked_add(linked.size)
            && end <= ranged.file_len
        {
            bytes = bytes.saturating_add(linked.size);
        }
    }
    if let Some(dynamic_at) = ranged
        .sections
        .iter()
        .position(|section| section.section_type == elf::SHT_DYNAMIC)
    {
        let section = &ranged.sections[dynamic_at];
        let entry = if ranged.class64 { 16u64 } else { 8u64 };
        let strings_parse = section.link == 0
            || ranged
                .sections
                .get(section.link as usize)
                .is_some_and(|linked| {
                    linked.section_type == elf::SHT_STRTAB
                        && linked
                            .offset
                            .checked_add(linked.size)
                            .is_some_and(|end| end <= ranged.file_len)
                });
        if section.size.is_multiple_of(entry)
            && section
                .offset
                .checked_add(section.size)
                .is_some_and(|end| end <= ranged.file_len)
            && strings_parse
        {
            bytes = bytes.saturating_add(section.size);
        }
    }
    bytes
}

/// The raw-scan companion to `read_export_facts_bounded`, using the same
/// object parser and reservation bound. Existing export-only APIs are unchanged.
/// Never a mapping: the parsed tables are fetched ranged when they sit
/// whole in the fetch, else one capped positional read retains the file,
/// so a truncation landing mid-parse surfaces a catchable error, never
/// SIGBUS. Files whose tables extend past the retention decline with a
/// cacheable table-cap refusal (their anchors are unproven; the drain
/// still proves their exports), while a sparse file with small tables
/// parses complete from its tables — the trailing bytes are provably
/// irrelevant.
pub fn read_raw_scan_facts_bounded(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
) -> Result<RawScanElfFacts, String> {
    read_raw_scan_facts_bounded_with_reader(
        file,
        wanted,
        max_retained_bytes,
        |file, bytes, offset| file.read_at(bytes, offset),
    )
}

/// [`read_raw_scan_facts_bounded`] with an injectable positioned
/// reader: tests count the moved bytes and grow the file through
/// it; production reads the file. The counter sees the ranged
/// fetch and the retention read; the past-retention probe and the
/// positioned name windows read the file directly.
pub fn read_raw_scan_facts_bounded_with_reader(
    file: &std::fs::File,
    wanted: &[&str],
    max_retained_bytes: u64,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<RawScanElfFacts, String> {
    let len = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?
        .len();
    if len > max_retained_bytes {
        return Err(format!(
            "file length {len} exceeds reserved byte bound {max_retained_bytes}"
        ));
    }
    let retention = max_retained_bytes.min(MAX_BOUNDED_PROOF_BYTES);
    let decline =
        || format!("ELF tables are past the {retention}-byte retention; raw-scan anchors unproven");
    // A file already past the retention declines without further
    // reads when its tables provably extend past it; a sparse file
    // with small tables falls through to the prefix parse below.
    // Fail-closed under races — the held prefix re-checks before
    // parsing, and a shrunk file re-proves under its new pin.
    if len > retention && raw_scan_tables_past_retention(file, retention) {
        return Err(decline());
    }
    // Fast path: prove from the fetched tables when the fetch holds
    // them whole. Any fetch failure, truncation, or mirror doubt
    // declines into the contiguous read below, so verdicts agree
    // with the whole-file path by construction while only the
    // parsed tables move.
    if let Ok(ranged) =
        crate::ranged::fetch_ranged_elf(file, |file, bytes, offset| reader(file, bytes, offset))
        && crate::ranged::ranged_complete_for_raw_scan(&ranged)
    {
        return raw_scan_facts_from_ranged(&ranged, wanted);
    }
    match crate::identity::read_object_bytes_capped(
        file,
        |file, bytes, offset| reader(file, bytes, offset),
        retention,
    )? {
        crate::identity::CappedRead::Complete { data, .. } => {
            raw_scan_facts_from_bytes(&data, wanted)
        }
        crate::identity::CappedRead::OverCap { prefix } => {
            // Tables past the retention decline — unless every table
            // the facts read already sits inside the retained prefix
            // (a sparse file with small tables): then the trailing
            // bytes are provably irrelevant and the prefix parses
            // complete, with GOT name windows read positioned.
            if !raw_scan_spans_within_prefix(&prefix) {
                return Err(decline());
            }
            let mut names_at = |offset: u64, len: usize| -> Option<Vec<u8>> {
                let mut bytes = vec![0u8; len];
                let (done, error) =
                    loop_read_capped_at(&mut bytes, offset, |slot, at| file.read_at(slot, at));
                if error.is_some() {
                    return None;
                }
                bytes.truncate(done);
                Some(bytes)
            };
            raw_scan_facts_from_bytes_with_names(&prefix, wanted, Some(&mut names_at))
        }
    }
}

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
}

pub(crate) fn exports_matching_in_object(object: &object::File<'_>, wanted: &[&str]) -> ExportWalk {
    let mut found = Vec::new();
    let mut getter_present = false;
    let mut witness_fault = false;
    let mut duplicate_flood = false;
    let mut twins: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for symbol in object.dynamic_symbols() {
        let Ok(name) = symbol.name() else {
            // An unreadable name: the walk cannot tell whether this
            // symbol was wanted, so the witness may be incomplete.
            witness_fault = true;
            continue;
        };
        // Getter presence is recorded whatever the symbol type —
        // including non-definitions (`STT_GNU_IFUNC`, absolute) the
        // `is_definition` filter below excludes from `found` — and
        // whatever the caller asked for, so a narrow `wanted` cannot
        // hide a 3.x route from the legacy-prefix proof.
        if name == "C_GetInterface" || name == "C_GetInterfaceList" {
            getter_present = true;
        }
        if !wanted.contains(&name) || !symbol.is_definition() {
            continue;
        }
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
            // A wanted definition outside every segment: dropped from
            // the witness, so the witness may be incomplete.
            witness_fault = true;
        }
    }
    ExportWalk {
        exports: found,
        getter_present,
        witness_fault,
        duplicate_flood,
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
fn export_table_bytes(object: &object::File<'_>, data_len: u64) -> u64 {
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
    Ok((
        abi,
        walk.exports,
        export_table_bytes(&object, data.len() as u64),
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
    let (ranged, agree) = fetch_ranged_elf_with_agreement(file, |file, bytes, offset| {
        let read = file.read_at(bytes, offset)?;
        moved.set(moved.get().saturating_add(read as u64));
        Ok(read)
    })?;
    let walk = ranged_export_walk(&ranged, wanted);
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    if !ranged_exports_authoritative(&ranged, agree, walk.witness_fault) {
        if walk.witness_fault {
            return Err("scattered proof only: the exports witness is incomplete; exports past the fetched ranges are unproven"
                .to_string());
        }
        return Err("scattered proof only: the section and dynamic-segment views disagree; exports are unproven"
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

/// Names from `wanted` that the object exports in .dynsym, with their file offsets.
/// Offsets are ELF object-file byte offsets — the same domain as manifest offsets
/// and `UProbeAttachLocation::AbsoluteOffset` (docs/notes/aya-offset-semantics.md).
pub fn exports_matching(
    file: &std::fs::File,
    wanted: &[&str],
) -> Result<Vec<(String, u64)>, String> {
    ElfSnapshot::read(file)?.exports_matching(wanted)
}

/// [`exports_matching`] that retains at most [`MAX_BOUNDED_PROOF_BYTES`].
/// Returns the matches plus whether the answer is authoritative: under
/// `false` a miss is unproven, never a negative, while found matches
/// stay sound positives from real bytes. A witness fault in the walk
/// (unreadable names, dropped definitions) clears the bit exactly as
/// the inspection API does; a duplicate flood refuses outright.
/// Never a mapping.
pub fn exports_matching_bounded(
    file: &std::fs::File,
    wanted: &[&str],
) -> Result<(Vec<(String, u64)>, bool), String> {
    let (snapshot, authoritative) = ElfSnapshot::read_bounded(file)?;
    let walk = snapshot.exports_matching_walked(wanted)?;
    Ok((walk.exports, authoritative && !walk.witness_fault))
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
    needed_libraries_in_object(&object)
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
        let source = include_str!("elf.rs");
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
