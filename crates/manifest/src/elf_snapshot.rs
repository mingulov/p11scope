//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One bounded read of an already-opened ELF, retained for every
//! later query: parse, classify, translate, and the snapshot type's
//! constructors and walks. [`crate::elf`] re-exports the shared
//! surface so callers keep their paths.
use std::ops::Range;

use crate::elf::{
    DUPLICATE_FLOOD_REFUSAL, ElfAbi, ElfSnapshot, MAX_BOUNDED_PROOF_BYTES, MAX_INTERPRETER_BYTES,
    RawScanElfFacts, SymbolFact,
};
use crate::elf_agreement::exports_proof_within_prefix;
use crate::elf_exports::{ExportWalk, exports_matching_in_object};
use crate::elf_hash::HashWorkBudget;
use crate::elf_tables::{
    ElfTableBounds, dyn_span_sizes, elf_header_layout, raw_scan_facts_from_bytes,
    read_table_bounds_with, section_table_range, section0_location, table_bounds_from_header,
};
use crate::identity::{read_object_bytes, read_object_bytes_with};
use object::read::elf::ProgramHeader as _;
use object::{Architecture, BinaryFormat, Object as _, ObjectSegment as _, ObjectSymbol as _, elf};

/// Table bounds for bytes already in memory (retained reads, snapshots):
/// the ELF header prefix plus section 0 sliced from the same bytes,
/// plus the already-bounded section table for the dynamic spans.
/// Refuses over-cap header tables with their named gap reasons and
/// non-ELF, unknown-class, and big-endian files with the legacy texts
/// before any parse; spans are only sized, never refused here, so
/// snapshots, pins and run's launch classification admit real spans.
/// Anything else unreadable admits for the legacy parser's fast failure.
pub(crate) fn gate_table_bounds(data: &[u8]) -> Result<ElfTableBounds, String> {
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
pub(crate) fn executable_file_offset(object: &object::File<'_>, address: u64) -> Option<u64> {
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

pub(crate) fn load_memory_contains(object: &object::File<'_>, address: u64, end: u64) -> bool {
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
            hash_budget: HashWorkBudget::per_open(),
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
            hash_budget: HashWorkBudget::per_open(),
        })
    }

    /// [`read`](Self::read) that retains at most
    /// [`MAX_BOUNDED_PROOF_BYTES`]: no length comes from stat — one
    /// capped read takes `cap + 1`, so complete files snapshot whole
    /// and files past the retention (statically huge or grown
    /// mid-read) snapshot from the held prefix. Returns the snapshot
    /// plus the EXTENT proof only (see
    /// [`exports_proof_within_prefix`]): a miss under `false` is
    /// unproven, never a negative, but found exports are NOT sound
    /// positives yet — a blind hash table fits any extent while
    /// resolving nothing, so each found name must additionally
    /// resolve (see [`crate::elf::found_names_resolve`]). Callers
    /// needing an exports verdict use
    /// [`crate::elf_exports::exports_matching_bounded`], which adds
    /// the resolution conjunct; this bit alone never clears a
    /// positive. Whole bytes still run the verifier: a complete
    /// file without a section table (or without `SHT_DYNSYM` under
    /// a `PT_DYNAMIC`) proves no negative either. Refusals
    /// (non-ELF, over-cap tables, read failures) carry their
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
        let mut snapshot = match crate::identity::read_object_bytes_capped(
            file,
            |file, bytes, offset| file.read_at(bytes, offset),
            MAX_BOUNDED_PROOF_BYTES,
        )? {
            CappedRead::Complete { data, .. } => Self::from_data(data)?,
            CappedRead::OverCap { prefix } => Self::from_prefix(prefix, file_len)?,
        };
        let mut budget = HashWorkBudget::per_open();
        let authoritative = exports_proof_within_prefix(&snapshot.data, &mut budget);
        snapshot.hash_budget = budget;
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

    pub(crate) fn exports_matching_walked(&self, wanted: &[&str]) -> Result<ExportWalk, String> {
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

    /// [`Self::raw_scan_facts`] with the proof spend on every arm:
    /// `(result, hash bytes, hash steps)` from the snapshot's shared
    /// per-open account (the same clone discipline as
    /// `exports_matching_bounded`'s resolution), so a refusal arm's
    /// chain walk is charged by the caller instead of dropped.
    pub fn raw_scan_facts_metered(
        &self,
        wanted: &[&str],
    ) -> (Result<RawScanElfFacts, String>, u64, u64) {
        let mut budget = self.hash_budget.clone();
        let result = crate::elf_rawscan::raw_scan_facts_from_bytes_with_names_budget(
            &self.data,
            wanted,
            None,
            &mut budget,
        );
        (result, budget.bytes_moved(), budget.steps_spent())
    }
}
