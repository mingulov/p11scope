//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! ELF facts the observer needs about an object's *bytes*: which registry symbols it
//! exports and where they live as file offsets. Offsets are ELF object-file byte
//! offsets (docs/notes/aya-offset-semantics.md) — the same domain manifest records use,
//! so a scanned offset and a manifest offset are directly comparable.
//!
//! This crate is the one ELF parser of the workspace. It reads an already-opened
//! file through bounded positional reads (never a mapping) and charges its proof
//! work to the caller's per-open [`ProofMeter`].

mod elf_agreement;
mod elf_exports;
mod elf_hash;
mod elf_needed;
mod elf_rawscan;
mod elf_snapshot;
mod elf_tables;
mod interp;
mod loader_filled;
mod loader_view;
mod needed_names;
mod processor;
mod ranged;
mod ranged_walk;
mod work;

use std::ops::Range;

// Table bounds, spans, and offset queries live in `elf_tables`.
pub(crate) use crate::elf_agreement::{
    SymbolViewSpans, SymbolViews, dynamic_symbol_views_agree, found_names_resolve,
};
pub use crate::elf_agreement::{exports_proof_within_prefix, found_exports_resolve_within_prefix};
pub(crate) use crate::elf_tables::{
    ElfHeaderLayout, elf_header_layout, section_table_range, section0_location,
};
pub use crate::elf_tables::{
    ElfTableBounds, entry_file_offset, read_table_bounds, read_table_bounds_with,
    symbol_file_offset, symbol_file_offset_bounded, table_bounds_from_header,
};
// Snapshot construction and offset translation live in
// `elf_snapshot`; exports answers in `elf_exports`; raw-scan facts in
// `elf_rawscan`.
pub use crate::elf_exports::{ExportWalk, exports_matching_in_object, function_starts_in_object};
pub use crate::elf_exports::{
    exports_matching, exports_matching_bounded, read_export_facts, read_export_facts_bounded,
};
pub use crate::elf_hash::{ProofCharge, ProofMeter, ProofSpend};
pub use crate::elf_needed::needed_libraries;
pub(crate) use crate::elf_rawscan::raw_scan_facts_from_bytes_with_names;
pub use crate::elf_rawscan::{
    LOADER_LAYOUT_REFUSAL, read_raw_scan_facts_bounded, read_raw_scan_facts_bounded_with_reader,
};
pub(crate) use crate::elf_snapshot::parse;
pub use crate::elf_snapshot::{
    classified_object, classified_validated_object, validated_segment_ranges,
};
pub use crate::interp::{code_may_hold_addresses, is_program_file, read_bounded_interpreter};
pub use crate::loader_filled::{
    FileMapping, FilledBy, LoadedSegments, LoaderFilledError, LoaderFilledSpan, read_file_filled,
    read_loaded_segments, read_loader_filled,
};
pub use crate::loader_view::{LoadSegment, LoaderView};
pub use crate::needed_names::{ElfNeeded, ElfReadFailure, read_needed_names};
pub use crate::processor::header_abi;
pub use crate::ranged::{RangedElf, RangedProof, fetch_ranged_elf_with_proof};
pub use crate::ranged_walk::ranged_exports_authoritative;

/// Longest `PT_INTERP` any reader accepts, its NUL included.
///
/// Every reader takes a path there only when it is absolute: the kernel would
/// look for a relative one from whatever directory the program is started in.
pub const MAX_INTERPRETER_BYTES: usize = 4096;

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
pub const DUPLICATE_FLOOD_REFUSAL: &str =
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
    /// The `STT_FUNC` definitions among `exports`: the only offsets
    /// that may witness a function table. An `STT_GNU_IFUNC` entry
    /// counts in `exports` but its offset names its resolver.
    pub definition_exports: Vec<(String, u64)>,
    /// One of the caller's marker names appears among the image's dynamic
    /// symbols in any symbol type, including shapes the export whitelist
    /// excludes from `exports` (absolute, TLS, hidden).
    pub marker_present: bool,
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
    pub(crate) abi: ElfAbi,
    pub(crate) interpreter: Option<Range<usize>>,
    pub(crate) executable_ranges: Vec<(u64, u64)>,
    pub(crate) table_bounds: ElfTableBounds,
    /// Length the segment ranges were validated against: the whole
    /// file for [`ElfSnapshot::read`], the true file length for a
    /// retained prefix (ranges past the prefix are honest truncation,
    /// not corruption).
    pub(crate) validated_len: u64,
}

#[cfg(test)]
#[path = "../tests/support/fixture.rs"]
pub(crate) mod fixture;
