//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! ELF facts the observer needs about an object's *bytes*: which registry symbols it
//! exports and where they live as file offsets. Offsets are ELF object-file byte
//! offsets (docs/notes/aya-offset-semantics.md) — the same domain manifest records use,
//! so a scanned offset and a manifest offset are directly comparable.

use std::ops::Range;
use std::os::unix::fs::FileExt as _;

use crate::identity::{
    MAX_CONSECUTIVE_INTERRUPTED_READS, read_object_bytes, read_object_bytes_with,
};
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
/// truncates only crafted floods, fail-closed: fewer starts prove
/// fewer entries, never a wrong one.
pub const MAX_EH_FRAME_HDR_FDE_ENTRIES: usize = 1_048_576;

/// Bound on proven function starts any object retains: 2^22 entries
/// (32 MiB). Real objects are thousands (140,043 symtab entries max
/// over 6,356 system ELFs, in dockerd), so the cap truncates only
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
/// hostile table, not an over-cap table (neither the table-cap nor
/// the format-refusal matcher claims it), so the verdict is loud
/// and stable, never a silent cut.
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

/// Header-table and dynamic-span sizes one ELF parse will walk, read
/// from the ELF header (plus section 0 for extended counts, plus the
/// already-bounded section table for the spans) before any walked
/// page is touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfTableBounds {
    /// ELF header bytes (64 for 64-bit, 52 for 32-bit).
    pub header_bytes: u64,
    /// Program-header table bytes (`e_phnum * e_phentsize`).
    pub program_table_bytes: u64,
    /// Section-header table bytes (`e_shnum * e_shentsize`).
    pub section_table_bytes: u64,
    /// Dynamic-symbol table bytes (sum of `SHT_DYNSYM` `sh_size`).
    pub dynsym_bytes: u64,
    /// Dynamic-string table bytes (linked `sh_size` per `SHT_DYNSYM`).
    pub dynstr_bytes: u64,
    /// Dynamic table bytes (sum of `SHT_DYNAMIC` `sh_size`).
    pub dynamic_bytes: u64,
    /// Program-header entries the parse will walk.
    pub program_entries: u64,
    /// Section-header entries the parse will walk.
    pub section_entries: u64,
}

impl ElfTableBounds {
    /// Bytes the admitted parse will walk: the header, both tables,
    /// and the dynamic spans.
    pub fn table_bytes(&self) -> u64 {
        self.header_bytes
            .saturating_add(self.program_table_bytes)
            .saturating_add(self.section_table_bytes)
            .saturating_add(self.dynsym_bytes)
            .saturating_add(self.dynstr_bytes)
            .saturating_add(self.dynamic_bytes)
    }

    /// Table entries the admitted parse will walk.
    pub fn table_entries(&self) -> u64 {
        self.program_entries.saturating_add(self.section_entries)
    }

    /// The cached per-object refusal when these bounds exceed the whole
    /// window the walk would be charged to (`window_bytes`: the scan
    /// policy's production window, never the remaining bytes — a refusal
    /// cached under a drained window would skip a real file on later
    /// passes). Checks each dynamic span first, then the walked total,
    /// so the reason names the oversized span when one exists. Returns
    /// `None` when everything fits: real spans (pandoc's 11.5 MB
    /// `.dynsym` / 43.7 MB `.dynstr`, 55 MB total) fit a 64 MiB window.
    /// Only the retained-read scan path applies this; snapshots, pins
    /// and run's launch classification admit whatever fits here.
    pub fn span_refusal(&self, window_bytes: u64) -> Option<String> {
        if self.dynsym_bytes > window_bytes {
            return Some(dynsym_span_reason(self.dynsym_bytes, window_bytes));
        }
        if self.dynstr_bytes > window_bytes {
            return Some(dynstr_span_reason(self.dynstr_bytes, window_bytes));
        }
        if self.dynamic_bytes > window_bytes {
            return Some(dynamic_span_reason(self.dynamic_bytes, window_bytes));
        }
        let total = self.table_bytes();
        if total > window_bytes {
            return Some(tables_span_reason(total, window_bytes));
        }
        None
    }

    /// Bounds for a header this gate cannot read: admit with nothing
    /// owed and let the legacy parser rule with its historical errors.
    fn unreadable() -> Self {
        Self {
            header_bytes: 0,
            program_table_bytes: 0,
            section_table_bytes: 0,
            dynsym_bytes: 0,
            dynstr_bytes: 0,
            dynamic_bytes: 0,
            program_entries: 0,
            section_entries: 0,
        }
    }
}

fn program_table_reason(table_bytes: u64) -> String {
    format!("ELF program-header table is {table_bytes} bytes; limit is {MAX_PROGRAM_TABLE_BYTES}")
}

fn section_table_reason(table_bytes: u64) -> String {
    format!("ELF section-header table is {table_bytes} bytes; limit is {MAX_SECTION_TABLE_BYTES}")
}

fn dynsym_span_reason(span_bytes: u64, window_bytes: u64) -> String {
    format!("ELF dynamic-symbol table is {span_bytes} bytes; limit is {window_bytes}")
}

fn dynstr_span_reason(span_bytes: u64, window_bytes: u64) -> String {
    format!("ELF dynamic-string table is {span_bytes} bytes; limit is {window_bytes}")
}

fn dynamic_span_reason(span_bytes: u64, window_bytes: u64) -> String {
    format!("ELF dynamic table is {span_bytes} bytes; limit is {window_bytes}")
}

fn tables_span_reason(table_bytes: u64, window_bytes: u64) -> String {
    format!("ELF tables are {table_bytes} bytes; limit is {window_bytes}")
}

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

/// Whether a refusal is cacheable per file identity: over-cap tables
/// (header and dynamic spans) plus the pre-parse format refusals. The
/// scan caches exactly these under the pin bracket, so the match cannot
/// drift from the reasons above.
pub fn is_gate_refusal_reason(reason: &str) -> bool {
    is_table_cap_reason(reason) || is_format_refusal_reason(reason)
}

/// One ELF header's field layout: the header size, the section-table
/// offset, the program/section entry-size and count offsets, the
/// section-header size, and section 0's count-carrier offsets. Shared
/// by the bounds gate and the section-0 locator so the two cannot
/// drift.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ElfHeaderLayout {
    pub(crate) ehdr: usize,
    pub(crate) o_phoff: usize,
    pub(crate) o_shoff: usize,
    pub(crate) o_phentsize: usize,
    pub(crate) o_phnum: usize,
    pub(crate) o_shentsize: usize,
    pub(crate) o_shnum: usize,
    pub(crate) o_shstrndx: usize,
    pub(crate) phdr: usize,
    pub(crate) shdr: usize,
    pub(crate) o_info: usize,
    pub(crate) o_size: usize,
    pub(crate) w_size: usize,
}

const ELF_LAYOUT64: ElfHeaderLayout = ElfHeaderLayout {
    ehdr: 64,
    o_phoff: 32,
    o_shoff: 40,
    o_phentsize: 54,
    o_phnum: 56,
    o_shentsize: 58,
    o_shnum: 60,
    o_shstrndx: 62,
    phdr: 56,
    shdr: 64,
    o_info: 44,
    o_size: 32,
    w_size: 8,
};

const ELF_LAYOUT32: ElfHeaderLayout = ElfHeaderLayout {
    ehdr: 52,
    o_phoff: 28,
    o_shoff: 32,
    o_phentsize: 42,
    o_phnum: 44,
    o_shentsize: 46,
    o_shnum: 48,
    o_shstrndx: 50,
    phdr: 32,
    shdr: 40,
    o_info: 28,
    o_size: 20,
    w_size: 4,
};

pub(crate) fn elf_header_layout(class: u8) -> Option<ElfHeaderLayout> {
    match class {
        1 => Some(ELF_LAYOUT32),
        2 => Some(ELF_LAYOUT64),
        _ => None,
    }
}

/// Table bounds from one ELF header plus section 0 when the extended
/// counts are used. Mirrors `object` 0.39's extended-count rules
/// (`FileHeader::phnum`/`shnum`): `e_phnum == PN_XNUM` reads the real
/// count from section 0's `sh_info`; `e_shnum == 0` with a section
/// table present reads it from section 0's `sh_size`. Non-ELF magic
/// (including unknown class and short files), non-ELF kinds, and
/// big-endian ELF refuse here with the legacy texts, before any
/// `object::File::parse` walks a table. Anything else this gate
/// cannot read (short ELF header, wrong entry sizes, missing
/// section 0) admits with zero bounds: the legacy parser fails fast
/// on those without a per-entry walk. Over-cap header tables refuse
/// with the named gap reason, identical on every entry point so
/// identical files fold; dynamic spans are only sized by the callers
/// and refused scan-side against the whole window.
pub fn table_bounds_from_header(
    header: &[u8],
    section0: Option<&[u8]>,
) -> Result<ElfTableBounds, String> {
    fn word<const N: usize>(bytes: &[u8], at: usize) -> Option<u64> {
        let slice = bytes.get(at..at + N)?;
        let mut padded = [0u8; 8];
        padded[..N].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    }
    // C1: refuse before any parse. `FileKind::parse` reads only the
    // 16-byte magic, so the legacy texts stay byte-exact — except PE,
    // whose signature sits past the 64 header bytes the gate passes it
    // (`e_lfanew` points beyond them), so the kind parse fails with
    // "Unknown MS-DOS file" where the full parser says Pe. DOS magic
    // keeps the legacy Pe text byte-exact for Wine/Proton DLLs.
    let kind = match object::FileKind::parse(header) {
        Ok(kind) => kind,
        Err(error) => {
            if header.starts_with(b"MZ") {
                return Err(format!(
                    "not an ELF object ({:?})",
                    object::BinaryFormat::Pe
                ));
            }
            return Err(format!("not parseable as an ELF object: {error}"));
        }
    };
    match kind {
        object::FileKind::Elf32 | object::FileKind::Elf64 => {}
        object::FileKind::MachO32 | object::FileKind::MachO64 => {
            return Err(format!(
                "not an ELF object ({:?})",
                object::BinaryFormat::MachO
            ));
        }
        object::FileKind::Pe32 | object::FileKind::Pe64 => {
            return Err(format!(
                "not an ELF object ({:?})",
                object::BinaryFormat::Pe
            ));
        }
        object::FileKind::Coff | object::FileKind::CoffBig => {
            return Err(format!(
                "not an ELF object ({:?})",
                object::BinaryFormat::Coff
            ));
        }
        object::FileKind::Xcoff32 | object::FileKind::Xcoff64 => {
            return Err(format!(
                "not an ELF object ({:?})",
                object::BinaryFormat::Xcoff
            ));
        }
        _ => {
            return Err("not parseable as an ELF object: Unsupported file format".into());
        }
    }
    if header.get(5).copied() != Some(1) {
        return Err("not a little-endian ELF object".into());
    }
    let class = header.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return Err("not parseable as an ELF object: Unknown file magic".into());
    };
    let ElfHeaderLayout {
        ehdr,
        o_phoff: _,
        o_shoff,
        o_phentsize,
        o_phnum,
        o_shentsize,
        o_shnum,
        o_shstrndx: _,
        phdr,
        shdr,
        o_info,
        o_size,
        w_size,
    } = layout;
    if header.len() < ehdr {
        return Ok(ElfTableBounds::unreadable());
    }
    let Some(phentsize) = word::<2>(header, o_phentsize) else {
        return Ok(ElfTableBounds::unreadable());
    };
    let Some(e_phnum) = word::<2>(header, o_phnum) else {
        return Ok(ElfTableBounds::unreadable());
    };
    let Some(shentsize) = word::<2>(header, o_shentsize) else {
        return Ok(ElfTableBounds::unreadable());
    };
    let Some(e_shnum) = word::<2>(header, o_shnum) else {
        return Ok(ElfTableBounds::unreadable());
    };
    // Extended counts need section 0 with the exact entry size the
    // parser requires; anything else admits and the parser rules it.
    let section0 = (e_phnum == 0xffff || e_shnum == 0).then(|| {
        let bytes = section0?;
        if shentsize as usize != shdr || bytes.len() < shdr {
            return None;
        }
        Some(bytes)
    });
    // A wrong entry size zeroes that table's count before any
    // bounds or charging: the parser requires the exact class size
    // and refuses the file without a per-entry walk, so the counts
    // would bill a walk that never happens — a zero program size
    // with PN_XNUM computes 0 bytes against a billion-scale count
    // and would otherwise stop the scan pass for later providers.
    let phnum = if phentsize as usize != phdr {
        0
    } else if e_phnum < 0xffff {
        e_phnum
    } else {
        let Some(section0) = section0.flatten() else {
            return Ok(ElfTableBounds::unreadable());
        };
        word::<4>(section0, o_info).unwrap_or(0)
    };
    let shnum = if shentsize as usize != shdr {
        0
    } else if e_shnum > 0 {
        e_shnum
    } else {
        let shoff = if class == 2 {
            word::<8>(header, o_shoff).unwrap_or(0)
        } else {
            word::<4>(header, o_shoff).unwrap_or(0)
        };
        if shoff == 0 {
            0
        } else {
            let Some(section0) = section0.flatten() else {
                return Ok(ElfTableBounds::unreadable());
            };
            if w_size == 8 {
                word::<8>(section0, o_size).unwrap_or(0)
            } else {
                word::<4>(section0, o_size).unwrap_or(0)
            }
        }
    };
    let program_table_bytes = phnum.saturating_mul(phentsize);
    if program_table_bytes > MAX_PROGRAM_TABLE_BYTES {
        return Err(program_table_reason(program_table_bytes));
    }
    let section_table_bytes = shnum.saturating_mul(shentsize);
    if section_table_bytes > MAX_SECTION_TABLE_BYTES {
        return Err(section_table_reason(section_table_bytes));
    }
    Ok(ElfTableBounds {
        header_bytes: ehdr as u64,
        program_table_bytes,
        section_table_bytes,
        // Dynamic spans are sized from the section table by the callers
        // (`read_table_bounds_with`, `gate_table_bounds`); only the
        // retained-read scan path refuses them, against the whole window
        // (`span_refusal`), before any walk.
        dynsym_bytes: 0,
        dynstr_bytes: 0,
        dynamic_bytes: 0,
        program_entries: phnum,
        section_entries: shnum,
    })
}

/// Section 0's file offset and size when the header's counts may need
/// it (`e_phnum == PN_XNUM`, or `e_shnum == 0` with a section table
/// present): `None` when unneeded or undeterminable, in which case
/// the gate admits and the legacy parser rules.
pub(crate) fn section0_location(header: &[u8]) -> Option<(u64, usize)> {
    let class = header.get(4).copied()?;
    let layout = elf_header_layout(class)?;
    let ElfHeaderLayout {
        ehdr,
        o_shoff,
        o_phnum,
        o_shentsize,
        o_shnum,
        shdr,
        ..
    } = layout;
    if header.len() < ehdr {
        return None;
    }
    let at = |offset: usize| -> Option<u16> {
        u16::from_le_bytes(header.get(offset..offset + 2)?.try_into().ok()?).into()
    };
    let shoff = {
        let width = if class == 2 { 8 } else { 4 };
        let slice = header.get(o_shoff..o_shoff + width)?;
        let mut padded = [0u8; 8];
        padded[..width].copy_from_slice(slice);
        u64::from_le_bytes(padded)
    };
    let extended = at(o_phnum)? == 0xffff || (at(o_shnum)? == 0 && shoff != 0);
    if !extended {
        return None;
    }
    // Extended counts need section 0 with the exact entry size the
    // parser requires; anything else admits and the parser rules it.
    if at(o_shentsize)? as usize != shdr || shoff == 0 {
        return None;
    }
    Some((shoff, shdr))
}

/// Dynamic spans from one already-bounded section table (little-endian
/// only; big-endian never reaches here): the summed `SHT_DYNSYM` and
/// `SHT_DYNAMIC` sizes plus each `SHT_DYNSYM`'s linked string-table
/// size. Only sizes, never refuses: `file_len` is the file (or mapped)
/// length, and a span claiming more than the file is lying (I-1) — the
/// lazy walk skips it and it charges nothing, so it sizes as zero. A
/// truncated table sizes as zeros and the parser fails fast. The scan
/// refuses oversized spans against the whole window (`span_refusal`).
fn dyn_span_sizes(
    section_table: &[u8],
    layout: ElfHeaderLayout,
    shnum: u64,
    file_len: u64,
) -> (u64, u64, u64) {
    let ElfHeaderLayout {
        shdr,
        o_size,
        o_info,
        w_size,
        ..
    } = layout;
    let o_link = o_info.saturating_sub(4);
    let shnum_usize = usize::try_from(shnum).unwrap_or(usize::MAX);
    if section_table.len() < shnum_usize.saturating_mul(shdr) {
        return (0, 0, 0);
    }
    let mut dynsym_bytes = 0u64;
    let mut dynamic_bytes = 0u64;
    let mut dynsym_links = Vec::new();
    for index in 0..shnum_usize {
        let base = index.saturating_mul(shdr);
        let sh_type = u32::from_le_bytes(
            section_table[base + 4..base + 8]
                .try_into()
                .unwrap_or([0u8; 4]),
        );
        let sh_size_raw = {
            let slice = &section_table[base + o_size..base + o_size + w_size];
            let mut padded = [0u8; 8];
            padded[..w_size].copy_from_slice(slice);
            u64::from_le_bytes(padded)
        };
        // Lying spans (bigger than the file) size as zero: the lazy
        // walk skips them (I-1), so they charge nothing.
        let sh_size = if sh_size_raw > file_len {
            0
        } else {
            sh_size_raw
        };
        if sh_type == 11 {
            dynsym_bytes = dynsym_bytes.saturating_add(sh_size);
            let link = u32::from_le_bytes(
                section_table[base + o_link..base + o_link + 4]
                    .try_into()
                    .unwrap_or([0u8; 4]),
            );
            dynsym_links.push(link);
        } else if sh_type == 6 {
            dynamic_bytes = dynamic_bytes.saturating_add(sh_size);
        }
    }
    let mut dynstr_bytes = 0u64;
    for link in dynsym_links {
        if link == 0 {
            continue;
        }
        let Ok(index) = usize::try_from(link) else {
            continue;
        };
        if index >= shnum_usize {
            continue;
        }
        let base = index.saturating_mul(shdr);
        let sh_size_raw = {
            let slice = &section_table[base + o_size..base + o_size + w_size];
            let mut padded = [0u8; 8];
            padded[..w_size].copy_from_slice(slice);
            u64::from_le_bytes(padded)
        };
        let sh_size = if sh_size_raw > file_len {
            0
        } else {
            sh_size_raw
        };
        dynstr_bytes = dynstr_bytes.saturating_add(sh_size);
    }
    (dynsym_bytes, dynstr_bytes, dynamic_bytes)
}

/// Section-table file range from one admitted header: `(offset, bytes)`
/// when a table is present and bounded, `None` when absent or
/// unreadable (the parser fails fast on those).
pub(crate) fn section_table_range(header: &[u8], bounds: &ElfTableBounds) -> Option<(u64, usize)> {
    if bounds.section_table_bytes == 0 || bounds.section_entries == 0 {
        return None;
    }
    let class = header.get(4).copied()?;
    let layout = elf_header_layout(class)?;
    if header.len() < layout.ehdr {
        return None;
    }
    let width = layout.w_size;
    let slice = header.get(layout.o_shoff..layout.o_shoff + width)?;
    let mut padded = [0u8; 8];
    padded[..width].copy_from_slice(slice);
    let offset = u64::from_le_bytes(padded);
    if offset == 0 {
        return None;
    }
    let bytes = usize::try_from(bounds.section_table_bytes).ok()?;
    Some((offset, bytes))
}

/// Table bounds for one opened file, read before any retention: the ELF
/// header, plus section 0 for extended counts, plus the already-bounded
/// section table for the dynamic spans. At most 128 bytes move for the
/// header probe, plus at most 1 MiB for the section table; over-cap
/// header tables refuse with their named gap reasons, and non-ELF,
/// unknown-class, and big-endian files refuse with the legacy texts
/// before any parse. Spans are only sized here; the scan refuses them
/// against the whole window. Every read loops over short reads and
/// retries interrupts; a header, section-0, or section-table read
/// failure refuses as a read error (a catchable per-object skip, never
/// a silent admit that would walk into retaining unreadable pages),
/// while a clean EOF short read still admits and the parser fails
/// fast. Returns the outcome plus the probe bytes read, so refusals
/// charge exactly what moved.
pub fn read_table_bounds(file: &std::fs::File) -> (Result<ElfTableBounds, String>, u64) {
    use std::os::unix::fs::FileExt as _;
    let file_len = file.metadata().map(|meta| meta.len()).unwrap_or(u64::MAX);
    read_table_bounds_with(|buf, offset| file.read_at(buf, offset), file_len)
}

/// [`read_table_bounds`] with an injectable positioned reader (tests
/// count the probe bytes; production reads the file). `file_len` is the
/// file length for lying-span clamping (`u64::MAX` fails closed when
/// unknown).
pub fn read_table_bounds_with(
    mut reader: impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
    file_len: u64,
) -> (Result<ElfTableBounds, String>, u64) {
    // One positioned read looped to full, EOF, or a fatal error:
    // budgeted readers return short, and custom readers may surface
    // EINTR (`File::read_at` already retries it internally, but this
    // probe takes any reader). Returns the bytes read.
    fn loop_read(
        reader: &mut impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
        mut buf: &mut [u8],
        mut offset: u64,
    ) -> Result<usize, String> {
        let mut done = 0usize;
        let mut interrupted = 0u32;
        while !buf.is_empty() {
            match reader(buf, offset) {
                Ok(0) => break,
                Ok(read) => {
                    interrupted = 0;
                    done += read;
                    let (_, rest) = buf.split_at_mut(read);
                    buf = rest;
                    offset = offset.saturating_add(read as u64);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                        return Err(format!("read failed: {error}"));
                    }
                }
                Err(error) => return Err(format!("read failed: {error}")),
            }
        }
        Ok(done)
    }
    let mut header = [0u8; 64];
    let len = match loop_read(&mut reader, &mut header, 0) {
        Ok(len) => len,
        Err(reason) => return (Err(reason), 0),
    };
    // Own the header bytes: the section-table read below needs them
    // while the reader borrows mutably.
    let header_owned = header[..len].to_vec();
    let header: &[u8] = &header_owned;
    let mut moved = len as u64;
    let mut section0 = [0u8; 64];
    let section0 = match section0_location(header) {
        None => None,
        Some((offset, size)) => {
            let buf = &mut section0[..size];
            match loop_read(&mut reader, buf, offset) {
                Ok(read) => {
                    moved += read as u64;
                    (read == size).then_some(buf as &[u8])
                }
                Err(reason) => return (Err(reason), moved),
            }
        }
    };
    let mut bounds = match table_bounds_from_header(header, section0) {
        Ok(bounds) => bounds,
        Err(reason) => return (Err(reason), moved),
    };
    let Some((offset, bytes)) = section_table_range(header, &bounds) else {
        return (Ok(bounds), moved);
    };
    let class = header.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return (Ok(bounds), moved);
    };
    let mut table = vec![0u8; bytes];
    let mut at = 0usize;
    let mut interrupted = 0u32;
    while at < bytes {
        let Some(at_offset) = offset.checked_add(at as u64) else {
            return (Err("section-table offset overflows u64".to_string()), moved);
        };
        match reader(&mut table[at..], at_offset) {
            Ok(0) => return (Ok(bounds), moved),
            Ok(read) => {
                interrupted = 0;
                moved += read as u64;
                at += read;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return (Err(format!("read failed: {error}")), moved);
                }
            }
            Err(error) => return (Err(format!("read failed: {error}")), moved),
        }
    }
    if at != bytes {
        return (Ok(bounds), moved);
    }
    let (dynsym, dynstr, dynamic) =
        dyn_span_sizes(&table, layout, bounds.section_entries, file_len);
    bounds.dynsym_bytes = dynsym;
    bounds.dynstr_bytes = dynstr;
    bounds.dynamic_bytes = dynamic;
    (Ok(bounds), moved)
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
    data: Vec<u8>,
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

fn parse(data: &[u8]) -> Result<object::File<'_>, String> {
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

fn file_offset(object: &object::File<'_>, address: u64) -> Option<u64> {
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

// Sorted disjoint intervals keep section/segment clipping linear after one
// indexed collection; untrusted ELF tables never cause an S x P walk.
fn merge_raw_metadata_ranges(ranges: &mut Vec<(u64, u64)>, work: &mut u64) {
    let count = ranges.len() as u64;
    *work = work.saturating_add(count.saturating_mul(u64::from(count.max(1).ilog2()) + 2));
    ranges.sort_unstable();
    let mut kept = 0usize;
    for index in 0..ranges.len() {
        let (start, end) = ranges[index];
        if kept > 0 && start <= ranges[kept - 1].1 {
            ranges[kept - 1].1 = ranges[kept - 1].1.max(end);
        } else {
            ranges[kept] = (start, end);
            kept += 1;
        }
    }
    ranges.truncate(kept);
}

fn intersect_raw_metadata_ranges(
    left: &[(u64, u64)],
    right: &[(u64, u64)],
    out: &mut Vec<(u64, u64)>,
    work: &mut u64,
) {
    let (mut a, mut b) = (0, 0);
    while a < left.len() && b < right.len() {
        *work = work.saturating_add(1);
        let start = left[a].0.max(right[b].0);
        let end = left[a].1.min(right[b].1);
        if start < end {
            out.push((start, end));
        }
        if left[a].1 <= right[b].1 {
            a += 1;
        } else {
            b += 1;
        }
    }
}

fn subtract_raw_zero_fill_projections(
    ranges: Vec<(u64, u64)>,
    zero_fill: &[(u64, u64)],
    work: &mut u64,
) -> Vec<(u64, u64)> {
    let mut retained = Vec::new();
    let mut at = 0;
    for (mut start, end) in ranges {
        *work = work.saturating_add(1);
        while at < zero_fill.len() && zero_fill[at].1 <= start {
            *work = work.saturating_add(1);
            at += 1;
        }
        while at < zero_fill.len() && zero_fill[at].0 < end {
            *work = work.saturating_add(1);
            if start < zero_fill[at].0 {
                retained.push((start, zero_fill[at].0));
            }
            start = start.max(zero_fill[at].1);
            if start >= end {
                break;
            }
            at += 1;
        }
        if start < end {
            retained.push((start, end));
        }
    }
    retained
}

fn raw_scan_facts_from_bytes(data: &[u8], wanted: &[&str]) -> Result<RawScanElfFacts, String> {
    raw_scan_facts_from_bytes_with_names(data, wanted, None)
}

/// One parsed section header: the fields the raw-scan containment
/// check reads.
#[derive(Debug, Clone, Copy)]
struct RawScanShdr {
    section_type: u32,
    offset: u64,
    size: u64,
    link: u32,
}

/// Parse `shnum` headers from `table` (already bounds-checked bytes).
/// `None` is corrupt-or-short, never partial.
fn parse_raw_scan_shdrs(
    table: &[u8],
    shdr: usize,
    layout: &ElfHeaderLayout,
) -> Option<Vec<RawScanShdr>> {
    let o_off = layout.o_size.saturating_sub(layout.w_size);
    let o_link = layout.o_info.saturating_sub(4);
    let field = |entry: &[u8], at: usize| -> Option<u64> {
        let slice = entry.get(at..at + layout.w_size)?;
        let mut padded = [0u8; 8];
        padded[..layout.w_size].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    };
    let shnum = table.len() / shdr;
    let mut out = Vec::with_capacity(shnum.min(1024));
    for index in 0..shnum {
        let entry = table.get(index * shdr..(index + 1) * shdr)?;
        out.push(RawScanShdr {
            section_type: u32::from_le_bytes(entry.get(4..8)?.try_into().unwrap()),
            offset: field(entry, o_off)?,
            size: field(entry, layout.o_size)?,
            link: u32::from_le_bytes(entry.get(o_link..o_link + 4)?.try_into().unwrap()),
        });
    }
    Some(out)
}

/// Whether every table the raw-scan facts read ends within
/// `prefix_len` file bytes: the first dynamic symbol table and its
/// linked strings. Headers, program headers and the section table
/// itself are parse-eager (a prefix that cannot name its tables fails
/// the parse instead), and GOT name windows read positioned, so only
/// these two spans need containment. A linked-strings index that
/// names no section walks nothing on either path, so only a real
/// link is checked.
fn raw_scan_spans_within(shdrs: &[RawScanShdr], prefix_len: u64) -> bool {
    let within = |offset: u64, size: u64| {
        offset
            .checked_add(size)
            .is_some_and(|end| end <= prefix_len)
    };
    for shdr in shdrs {
        if shdr.section_type != elf::SHT_DYNSYM {
            continue;
        }
        // The first table is the walk's.
        if !within(shdr.offset, shdr.size) {
            return false;
        }
        if let Some(linked) = shdrs.get(shdr.link as usize)
            && !within(linked.offset, linked.size)
        {
            return false;
        }
        break;
    }
    true
}

/// Whether the retained `prefix` holds every table the raw-scan
/// facts read (see [`raw_scan_spans_within`]): inside, the trailing
/// bytes are provably irrelevant and the prefix parses complete;
/// past it, the facts decline instead of silently walking a partial
/// table. Corrupt or short headers fail closed to decline.
fn raw_scan_spans_within_prefix(prefix: &[u8]) -> bool {
    fn word<const N: usize>(bytes: &[u8], at: usize) -> Option<u64> {
        let slice = bytes.get(at..at + N)?;
        let mut padded = [0u8; 8];
        padded[..N].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    }
    let class = prefix.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return false;
    };
    if prefix.len() < layout.ehdr {
        return false;
    }
    let wide = layout.w_size == 8;
    let Some(shoff) = (if wide {
        word::<8>(prefix, layout.o_shoff)
    } else {
        word::<4>(prefix, layout.o_shoff)
    }) else {
        return false;
    };
    let (Some(shentsize), Some(e_shnum)) = (
        word::<2>(prefix, layout.o_shentsize),
        word::<2>(prefix, layout.o_shnum),
    ) else {
        return false;
    };
    if shentsize as usize != layout.shdr {
        return false;
    }
    let mut shnum = e_shnum as usize;
    if shnum == 0 {
        if shoff == 0 {
            return true;
        }
        // Extended count in section 0's size.
        let Ok(shoff) = usize::try_from(shoff) else {
            return false;
        };
        let Some(first) = prefix.get(shoff..shoff + layout.shdr) else {
            return false;
        };
        let size = if wide {
            word::<8>(first, layout.o_size)
        } else {
            word::<4>(first, layout.o_size)
        };
        let Some(size) = size else {
            return false;
        };
        let Ok(size) = usize::try_from(size) else {
            return false;
        };
        shnum = size;
    }
    let table_len = (shnum as u64).saturating_mul(layout.shdr as u64);
    let Some(sh_end) = shoff.checked_add(table_len) else {
        return false;
    };
    if sh_end > prefix.len() as u64 {
        return false;
    }
    let Ok(shoff) = usize::try_from(shoff) else {
        return false;
    };
    let Ok(table_len) = usize::try_from(table_len) else {
        return false;
    };
    let Some(table) = prefix.get(shoff..shoff + table_len) else {
        return false;
    };
    let Some(shdrs) = parse_raw_scan_shdrs(table, layout.shdr, &layout) else {
        return false;
    };
    raw_scan_spans_within(&shdrs, prefix.len() as u64)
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
    fn loop_read(file: &std::fs::File, mut buf: &mut [u8], mut offset: u64) -> Option<usize> {
        let mut done = 0usize;
        let mut interrupted = 0u32;
        while !buf.is_empty() {
            match file.read_at(buf, offset) {
                Ok(0) => break,
                Ok(read) => {
                    interrupted = 0;
                    done += read.min(buf.len());
                    let (_, rest) = buf.split_at_mut(read.min(buf.len()));
                    buf = rest;
                    offset = offset.saturating_add(read as u64);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                        let _ = error;
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
        Some(done)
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
fn raw_scan_facts_from_bytes_with_names(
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
fn raw_scan_facts_from_ranged(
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
                let mut done = 0usize;
                let mut interrupted = 0u32;
                while done < len {
                    match file.read_at(&mut bytes[done..], offset.saturating_add(done as u64)) {
                        Ok(0) => break,
                        Ok(read) => {
                            interrupted = 0;
                            done = done.saturating_add(read.min(len - done));
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                            interrupted += 1;
                            if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                                let _ = error;
                                return None;
                            }
                        }
                        Err(_) => return None,
                    }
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

/// Symbol count from a SysV hash table: the loader resolves through
/// buckets and chains, so bare `nchain` is not a bound — a file can
/// lower it while its chains still resolve higher symbols. The count
/// covers the highest reachable index instead, and only over a proven
/// structure: the span covers both arrays, every nonzero bucket and
/// every chain link sits inside `nchain`, and every bucket's walk
/// ends. Anything invalid, degenerate, truncated or unproven doubts.
/// Reads stay inside the hash section's end; past
/// [`MAX_HASH_CHAIN_SYMBOLS`] buckets, links or walk steps the table
/// is unreadable.
fn sysv_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    if hash_off.checked_add(8)? > hash_end {
        return None;
    }
    let header = read_at(hash_off, 8)?;
    if header.len() < 8 {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (nbucket, nchain) = (word(0), word(4));
    // Degenerate tables doubt: with no buckets there is no lookup
    // (`hash % 0` would fault the loader), with no chain nothing
    // resolves through.
    if nbucket == 0 || nchain == 0 {
        return None;
    }
    if nbucket as u64 > MAX_HASH_CHAIN_SYMBOLS as u64
        || nchain as u64 > MAX_HASH_CHAIN_SYMBOLS as u64
    {
        return None;
    }
    let arrays_len = (nbucket as u64)
        .checked_add(nchain as u64)?
        .checked_mul(4)?;
    let arrays_off = hash_off.checked_add(8)?;
    if arrays_off.checked_add(arrays_len)? > hash_end {
        return None;
    }
    let arrays = read_at(arrays_off, arrays_len as usize)?;
    if arrays.len() < arrays_len as usize {
        return None;
    }
    let (buckets, chains) = arrays.split_at(nbucket as usize * 4);
    let at =
        |bytes: &[u8], i: usize| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    // Every link sits inside the chain array: 0 ends a walk, any
    // other value must index a link. A lowered `nchain` over live
    // higher chains fails here.
    for i in 0..nchain as usize {
        if at(chains, i) >= nchain {
            return None;
        }
    }
    // Every bucket's walk ends within the step budget and only
    // visits links; the count covers the highest reachable index.
    // (A valid table's walks partition the links, so shared or
    // cyclic walks that outrun the budget are malformed.)
    let mut reached: u64 = 0;
    let mut steps: u64 = 0;
    let mut visited_any = false;
    for b in 0..nbucket as usize {
        let mut index = at(buckets, b);
        if index >= nchain {
            return None;
        }
        while index != 0 {
            visited_any = true;
            reached = reached.max(index as u64);
            steps = steps.checked_add(1)?;
            if steps > MAX_HASH_CHAIN_SYMBOLS as u64 {
                return None;
            }
            index = at(chains, index as usize);
        }
    }
    Some(if visited_any { reached + 1 } else { 0 })
}

/// Symbol count from a GNU hash table: each bucket starts one
/// chain run, so the table ends where the run starting at the
/// highest bucket value ends — walking from `symoffset` would stop
/// at the first run's low bit and undercount every multi-bucket
/// table (a too-small runtime extent agrees against a truncated
/// section table, clearing a miss the loader would resolve). Like
/// the `object` crate's `GnuHashTable::symbol_table_length`, the
/// walk starts at the maximum bucket value, floored at `symoffset`
/// (empty-bucket zeros sit below the chain base; the floor keeps the
/// single-bucket behavior, including the empty-region count, exact).
/// The walk stays inside the hash section's end and reads 4 bytes
/// per entry; past [`MAX_HASH_CHAIN_SYMBOLS`] words read the extent
/// is unproven, and past that many buckets the table is unreadable.
/// An empty chain region (the section ends where the chain would
/// start) counts exactly `symoffset`: the linker sized the section,
/// so no chain words means no symbols past the head — and the
/// loader, reading the same bytes, agrees. A chain that runs past
/// the section end instead is truncated, never a count.
fn gnu_hash_symbol_count(
    hash_off: u64,
    hash_end: u64,
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<u64> {
    if hash_off.checked_add(16)? > hash_end {
        return None;
    }
    let header = read_at(hash_off, 16)?;
    if header.len() < 16 {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (nbuckets, symoffset, bloom_size) = (word(0), word(4), word(8));
    let bloom_word = if class64 { 8u64 } else { 4u64 };
    let buckets_off = hash_off
        .checked_add(16)?
        .checked_add((bloom_size as u64).checked_mul(bloom_word)?)?;
    // Buckets are one word each: past the chain-symbol cap the walk
    // budget cannot prove the table anyway, and the read stays small.
    if (nbuckets as u64) > MAX_HASH_CHAIN_SYMBOLS as u64 {
        return None;
    }
    let chain_off = buckets_off.checked_add((nbuckets as u64).checked_mul(4)?)?;
    if chain_off > hash_end {
        return None;
    }
    let mut start = symoffset as u64;
    if nbuckets > 0 {
        let bytes = read_at(buckets_off, nbuckets as usize * 4)?;
        if bytes.len() < nbuckets as usize * 4 {
            return None;
        }
        for slot in bytes.as_chunks::<4>().0 {
            start = start.max(u32::from_le_bytes(*slot) as u64);
        }
    }
    let mut index = start;
    loop {
        let read_words = index.checked_sub(start)?;
        if read_words >= MAX_HASH_CHAIN_SYMBOLS as u64 {
            return None;
        }
        let from_base = index.checked_sub(symoffset as u64)?;
        let at = chain_off.checked_add(from_base.checked_mul(4)?)?;
        if at.checked_add(4)? > hash_end {
            // The section ends here: an untouched chain region is
            // empty (nothing past the head), a touched one is cut —
            // and a highest bucket past the head with no chain word
            // is a truncation, never an empty table.
            return if index == symoffset as u64 {
                Some(index)
            } else {
                None
            };
        }
        let entry = read_at(at, 4)?;
        if entry.len() < 4 {
            return None;
        }
        index += 1;
        if u32::from_le_bytes(entry[0..4].try_into().unwrap()) & 1 == 1 {
            return Some(index);
        }
    }
}

/// Whether the section view and the dynamic-segment view of the
/// dynamic symbols are the same table: the section-driven walk sees
/// every symbol the loader could resolve, so its miss is a certain
/// negative. `loads` are the `PT_LOAD` `(vaddr, file_off, filesz)`
/// triples for address translation, `spans` the section file ranges
/// (`dynamic` is the `PT_DYNAMIC` array bytes; each hash table must
/// start its section exactly, and the count stays inside the
/// section's end), and `read_at` fetches hash bytes by file offset
/// (a slice for retained bytes, positioned reads for scattered ones
/// — the agreement logic is identical either way).
///
/// Every check fail-doubts: the dynamic array must terminate in
/// `DT_NULL` inside the scan cap with `DT_SYMTAB`/`DT_STRTAB`/
/// `DT_STRSZ` present, both addresses must translate inside a load,
/// both starts must equal the section starts exactly, the loader's
/// string range must fit the section strings, the symbol stride must
/// match the class, and every present hash table must validate with
/// its runtime extent (SysV reachable-maximum, GNU highest-bucket
/// chain end) fitting the section symbols — loaders may resolve
/// through either table, so one form never bounds the other.
/// An empty or truncated section table over a live runtime table —
/// the decoy shape — therefore doubts instead of clearing. No
/// allocation scales with file content: the entry scan and the chain
/// walk are capped counts over fetched bytes.
/// The section spans the symbol-view agreement compares: the
/// dynamic symbols and their strings plus the hash sections that
/// bound the runtime extent. Original file offsets in all four.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SymbolViewSpans {
    pub dynsym: (u64, u64),
    pub strtab: (u64, u64),
    pub hash: Option<(u64, u64)>,
    pub gnu_hash: Option<(u64, u64)>,
}

pub(crate) fn dynamic_symbol_views_agree(
    loads: &[(u64, u64, u64)],
    spans: SymbolViewSpans,
    dynamic: &[u8],
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> bool {
    let SymbolViewSpans {
        dynsym: dynsym_span,
        strtab: strtab_span,
        hash: hash_span,
        gnu_hash: gnu_span,
    } = spans;
    let entry_size = if class64 { 16usize } else { 8usize };
    let stride = if class64 { 24u64 } else { 16u64 };
    let mut symtab = None;
    let mut strtab = None;
    let mut strsz = None;
    let mut hash = None;
    let mut gnu_hash = None;
    let mut syment = None;
    let mut saw_null = false;
    for index in 0..MAX_DYNAMIC_ENTRIES_SCANNED {
        let Some(entry) = dynamic.get(index * entry_size..(index + 1) * entry_size) else {
            break;
        };
        let (tag, value) = if class64 {
            (
                i64::from_le_bytes(entry[0..8].try_into().unwrap()),
                u64::from_le_bytes(entry[8..16].try_into().unwrap()),
            )
        } else {
            (
                i32::from_le_bytes(entry[0..4].try_into().unwrap()) as i64,
                u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64,
            )
        };
        if tag == 0 {
            saw_null = true;
            break;
        }
        match tag {
            t if t == elf::DT_SYMTAB => symtab = Some(value),
            t if t == elf::DT_STRTAB => strtab = Some(value),
            t if t == elf::DT_STRSZ => strsz = Some(value),
            t if t == elf::DT_HASH => hash = Some(value),
            t if t == elf::DT_GNU_HASH => gnu_hash = Some(value),
            t if t == elf::DT_SYMENT => syment = Some(value),
            _ => {}
        }
    }
    if !saw_null {
        return false;
    }
    let (Some(symtab), Some(strtab), Some(strsz)) = (symtab, strtab, strsz) else {
        return false;
    };
    let translate = |addr: u64| {
        loads.iter().find_map(|(vaddr, off, filesz)| {
            addr.checked_sub(*vaddr)
                .filter(|relative| *relative < *filesz)
                .and_then(|relative| off.checked_add(relative))
        })
    };
    let (Some(symtab_off), Some(strtab_off)) = (translate(symtab), translate(strtab)) else {
        return false;
    };
    if symtab_off != dynsym_span.0 || strtab_off != strtab_span.0 {
        return false;
    }
    let Some(strtab_end) = strtab_off.checked_add(strsz) else {
        return false;
    };
    let Some(section_strtab_end) = strtab_span.0.checked_add(strtab_span.1) else {
        return false;
    };
    if strtab_end > section_strtab_end {
        return false;
    }
    if syment.is_some_and(|syment| syment != stride) {
        return false;
    }
    // Every present hash form must validate and fit: loaders may
    // resolve through either table, so one small-but-valid form never
    // bounds the other — the runtime extent is the largest proven one.
    let mut extent: Option<u64> = None;
    if let Some(hash) = hash {
        let (Some(span), Some(hash_off)) = (hash_span, translate(hash)) else {
            return false;
        };
        if hash_off != span.0 {
            return false;
        }
        let Some(hash_end) = span.0.checked_add(span.1) else {
            return false;
        };
        let Some(sysv_count) = sysv_hash_symbol_count(hash_off, hash_end, read_at) else {
            return false;
        };
        extent = Some(sysv_count);
    }
    if let Some(gnu_hash) = gnu_hash {
        let (Some(span), Some(hash_off)) = (gnu_span, translate(gnu_hash)) else {
            return false;
        };
        if hash_off != span.0 {
            return false;
        }
        let Some(hash_end) = span.0.checked_add(span.1) else {
            return false;
        };
        let Some(gnu_count) = gnu_hash_symbol_count(hash_off, hash_end, class64, read_at) else {
            return false;
        };
        extent = Some(extent.map_or(gnu_count, |proven| proven.max(gnu_count)));
    }
    let Some(count) = extent else {
        return false;
    };
    let Some(runtime_end) = symtab_off.checked_add(count.saturating_mul(stride)) else {
        return false;
    };
    let Some(section_end) = dynsym_span.0.checked_add(dynsym_span.1) else {
        return false;
    };
    runtime_end <= section_end
}

/// Whether an exports answer parsed from `data` (a retained prefix,
/// or whole bytes) is authoritative: every byte the symbol walks
/// could touch is inside `data`, and no symbols hide where the
/// parser cannot see them.
///
/// The parse itself proves the first half: `object` reads program
/// headers, the section table, the symbol tables, and their linked
/// string tables eagerly, so a successful parse over a prefix means
/// every exports-relevant byte landed inside it (tables past the
/// prefix fail the parse instead). The second half is proven by
/// agreement (see [`dynamic_symbol_views_agree`]): `object` finds
/// symbols through section headers only, so when a `PT_DYNAMIC`
/// segment is present the section starts must equal the translated
/// dynamic addresses exactly and the hash-established runtime extent
/// must fit the section spans — an empty or truncated section table
/// over a live runtime table doubts. A file without `SHT_DYNSYM`
/// that still carries a `PT_DYNAMIC` segment, and corrupt headers,
/// report false: found exports stay sound positives (real bytes
/// never fabricate a name), but a miss is unproven, never a
/// negative. A sectionless file without a dynamic segment reports
/// true: no dynamic segment means no dynamic exports by
/// construction, so the empty walk is a certain negative (the
/// defined-symbol walk answers separately — see
/// [`symbol_file_offset_bounded`]). No I/O.
pub(crate) fn exports_proof_within_prefix(data: &[u8]) -> bool {
    fn word<const N: usize>(bytes: &[u8], at: usize) -> Option<u64> {
        let slice = bytes.get(at..at + N)?;
        let mut padded = [0u8; 8];
        padded[..N].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    }
    let class = data.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return false;
    };
    if data.len() < layout.ehdr {
        return false;
    }
    // File offsets are class-width (8 bytes on 64-bit, 4 on 32-bit).
    let wide = layout.w_size == 8;
    let Some(phoff) = (if wide {
        word::<8>(data, layout.o_phoff)
    } else {
        word::<4>(data, layout.o_phoff)
    }) else {
        return false;
    };
    let Some(phentsize) = word::<2>(data, layout.o_phentsize) else {
        return false;
    };
    let Some(e_phnum) = word::<2>(data, layout.o_phnum) else {
        return false;
    };
    let Some(shoff) = (if wide {
        word::<8>(data, layout.o_shoff)
    } else {
        word::<4>(data, layout.o_shoff)
    }) else {
        return false;
    };
    let Some(shentsize) = word::<2>(data, layout.o_shentsize) else {
        return false;
    };
    let Some(e_shnum) = word::<2>(data, layout.o_shnum) else {
        return false;
    };
    let phentsize = phentsize as usize;
    let mut phnum = e_phnum as usize;
    let shentsize = shentsize as usize;
    let mut shnum = e_shnum as usize;
    // Extended counts live in section 0; read the real ones (a
    // prefix that cannot even name its tables proves nothing).
    if (phnum == 0xffff || shnum == 0) && shoff != 0 {
        if shentsize != layout.shdr {
            return false;
        }
        let Some(end) = shoff.checked_add(layout.shdr as u64) else {
            return false;
        };
        if end > data.len() as u64 {
            return false;
        }
        let first_at = shoff as usize;
        let Some(first) = data.get(first_at..first_at + layout.shdr) else {
            return false;
        };
        // Extended counts: the real program count rides section 0's
        // info, the real section count its size (mirrors the bounds
        // gate's extended-count rules).
        if phnum == 0xffff {
            let Some(real) = word::<4>(first, layout.o_info) else {
                return false;
            };
            phnum = real as usize;
        }
        if shnum == 0 {
            let size = if layout.w_size == 8 {
                word::<8>(first, layout.o_size)
            } else {
                word::<4>(first, layout.o_size)
            };
            let Some(size) = size else {
                return false;
            };
            let Ok(size) = usize::try_from(size) else {
                return false;
            };
            shnum = size;
        }
    }
    // Program headers: present and inside the data (the parse
    // requires them, so this only fires on corrupt headers).
    let phdr = layout.phdr;
    if phentsize != 0 && phentsize != phdr {
        return false;
    }
    let table_len = (phnum as u64).saturating_mul(phdr as u64);
    let Some(ph_end) = phoff.checked_add(table_len) else {
        return false;
    };
    if ph_end > data.len() as u64 {
        return false;
    }
    // Program field offsets are class-shaped (the 32-bit header
    // orders offset before flags, the 64-bit one after).
    let (o_p_offset, o_p_vaddr, o_p_filesz) = if wide {
        (8usize, 16usize, 32usize)
    } else {
        (4usize, 8usize, 16usize)
    };
    let phdr_field = |at: usize, field: usize| -> Option<u64> {
        let bytes = data.get(at + field..at + field + layout.w_size)?;
        let mut padded = [0u8; 8];
        padded[..layout.w_size].copy_from_slice(bytes);
        Some(u64::from_le_bytes(padded))
    };
    let mut loads = Vec::new();
    let mut dynamic_range = None;
    let mut has_dynamic_segment = false;
    for index in 0..phnum {
        let at = phoff as usize + index * phdr;
        let Some(tag) = data
            .get(at..at + 4)
            .map(|tag| u32::from_le_bytes(tag.try_into().unwrap()))
        else {
            return false;
        };
        if tag == elf::PT_LOAD {
            let (Some(offset), Some(vaddr), Some(filesz)) = (
                phdr_field(at, o_p_offset),
                phdr_field(at, o_p_vaddr),
                phdr_field(at, o_p_filesz),
            ) else {
                return false;
            };
            loads.push((vaddr, offset, filesz));
        } else if tag == elf::PT_DYNAMIC {
            has_dynamic_segment = true;
            if dynamic_range.is_none() {
                let (Some(offset), Some(filesz)) =
                    (phdr_field(at, o_p_offset), phdr_field(at, o_p_filesz))
                else {
                    return false;
                };
                dynamic_range = Some((offset, filesz));
            }
        }
    }
    // No section table: a dynamic segment may carry exports the
    // section-driven walk never sees, so the miss is unproven. A
    // file without a dynamic segment has no dynamic exports by
    // construction, so the empty walk is a certain negative. (The
    // defined-symbol walk keeps its own doubt — see
    // `symbol_file_offset_bounded`.)
    if shoff == 0 || shnum == 0 {
        return !has_dynamic_segment;
    }
    if shentsize != layout.shdr {
        return false;
    }
    let table_len = (shnum as u64).saturating_mul(layout.shdr as u64);
    let Some(sh_end) = shoff.checked_add(table_len) else {
        return false;
    };
    if sh_end > data.len() as u64 {
        return false;
    }
    let shoff = shoff as usize;
    // Section field offsets follow the class layout (offset just
    // before size, link just before info).
    let o_off = layout.o_size.saturating_sub(layout.w_size);
    let o_link = layout.o_info.saturating_sub(4);
    let section_span = |entry: &[u8]| -> Option<(u64, u64)> {
        let off = {
            let mut padded = [0u8; 8];
            padded[..layout.w_size].copy_from_slice(&entry[o_off..o_off + layout.w_size]);
            u64::from_le_bytes(padded)
        };
        let len = {
            let mut padded = [0u8; 8];
            padded[..layout.w_size]
                .copy_from_slice(&entry[layout.o_size..layout.o_size + layout.w_size]);
            u64::from_le_bytes(padded)
        };
        let end = off.checked_add(len)?;
        (end <= data.len() as u64).then_some((off, len))
    };
    let mut found_dynsym = None;
    let mut hash_span = None;
    let mut gnu_span = None;
    for index in 0..shnum {
        let at = shoff + index.saturating_mul(layout.shdr);
        let Some(entry) = data.get(at..at + layout.shdr) else {
            return false;
        };
        let section_type = u32::from_le_bytes(entry[4..8].try_into().unwrap());
        // The hash tables bound the runtime extent check: the first
        // of each kind wins, like the symbol table below.
        if section_type == elf::SHT_HASH && hash_span.is_none() {
            let Some(span) = section_span(entry) else {
                return false;
            };
            hash_span = Some(span);
            continue;
        }
        if section_type == elf::SHT_GNU_HASH && gnu_span.is_none() {
            let Some(span) = section_span(entry) else {
                return false;
            };
            gnu_span = Some(span);
            continue;
        }
        if section_type != elf::SHT_DYNSYM || found_dynsym.is_some() {
            continue;
        }
        let Some(dynsym_span) = section_span(entry) else {
            return false;
        };
        let link = u32::from_le_bytes(entry[o_link..o_link + 4].try_into().unwrap()) as usize;
        if link >= shnum {
            return false;
        }
        let linked = shoff + link.saturating_mul(layout.shdr);
        let Some(linked) = data.get(linked..linked + layout.shdr) else {
            return false;
        };
        let Some(strtab_span) = section_span(linked) else {
            return false;
        };
        found_dynsym = Some((dynsym_span, strtab_span));
    }
    // The first dynamic symbol table and its strings are inside the
    // data exactly when the walk's bytes are; without one, a dynamic
    // segment may still carry exports the section-driven walk misses.
    // With one, the section view must agree with the dynamic segment
    // view (same starts, loader ranges inside the section spans, the
    // hash-established runtime extent covered): an empty or
    // truncated section table over a live runtime table doubts.
    if let Some((dynsym_span, strtab_span)) = found_dynsym {
        if !has_dynamic_segment {
            return true;
        }
        let Some((dyn_off, dyn_filesz)) = dynamic_range else {
            return false;
        };
        let Ok(dyn_off) = usize::try_from(dyn_off) else {
            return false;
        };
        let Ok(dyn_filesz) = usize::try_from(dyn_filesz) else {
            return false;
        };
        let Some(dyn_end) = dyn_off.checked_add(dyn_filesz) else {
            return false;
        };
        let Some(dynamic) = data.get(dyn_off..dyn_end) else {
            return false;
        };
        dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: dynsym_span,
                strtab: strtab_span,
                hash: hash_span,
                gnu_hash: gnu_span,
            },
            dynamic,
            wide,
            &|off, len| {
                let at = usize::try_from(off).ok()?;
                let end = at.checked_add(len)?;
                data.get(at..end).map(<[u8]>::to_vec)
            },
        )
    } else {
        !has_dynamic_segment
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

/// File offset of one defined symbol, or `Ok(None)` when it is not defined.
pub fn symbol_file_offset(file: &std::fs::File, name: &str) -> Result<Option<u64>, String> {
    Ok(ElfSnapshot::read(file)?
        .defined_symbol(name)?
        .map(|fact| fact.file_offset))
}

/// Raw section-table presence for the defined-symbol walk: the
/// walk is purely section-driven, so a file that names no section
/// table proves no defined-symbol negative — even a static one
/// whose exports answer is authoritative. Raw header fields only,
/// no extended-count resolution: extended-count shapes stay doubt
/// (fail-closed), never a false negative. No I/O.
fn has_section_headers(data: &[u8]) -> bool {
    let class = data.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return false;
    };
    if data.len() < layout.ehdr {
        return false;
    }
    let at = layout.o_shoff;
    let Some(shoff) = data.get(at..at + layout.w_size).map(|slice| {
        let mut padded = [0u8; 8];
        padded[..layout.w_size].copy_from_slice(slice);
        u64::from_le_bytes(padded)
    }) else {
        return false;
    };
    let at = layout.o_shnum;
    let Some(shnum) = data
        .get(at..at + 2)
        .map(|slice| u16::from_le_bytes([slice[0], slice[1]]))
    else {
        return false;
    };
    shoff != 0 && shnum != 0
}

/// [`symbol_file_offset`] that retains at most [`MAX_BOUNDED_PROOF_BYTES`].
/// Returns the offset plus whether the answer is authoritative: under
/// `false` a miss is unproven, never a negative, while a found offset
/// stays a sound translation from validated headers. The defined walk
/// additionally doubts sectionless files (its view is purely
/// section-driven) even when the exports answer is authoritative.
/// Never a mapping.
pub fn symbol_file_offset_bounded(
    file: &std::fs::File,
    name: &str,
) -> Result<(Option<u64>, bool), String> {
    let (snapshot, authoritative) = ElfSnapshot::read_bounded(file)?;
    let authoritative = authoritative && has_section_headers(&snapshot.data);
    Ok((
        snapshot.defined_symbol(name)?.map(|fact| fact.file_offset),
        authoritative,
    ))
}

/// File offset of the ELF entry point, or `Ok(None)` when no loaded segment
/// covers it. Lets a statically linked observer attach its self-probe to its
/// own entry point when there is no libc mapping to borrow (the entry point
/// itself never runs during the check — the probe is dropped immediately —
/// so this only proves attach works, exactly like the libc-anchored probe).
/// Reads through the bounded snapshot: the entry translation is pure
/// arithmetic over validated segments, so a retained prefix answers it
/// exactly.
pub fn entry_file_offset(file: &std::fs::File) -> Result<Option<u64>, String> {
    let (snapshot, _) = ElfSnapshot::read_bounded(file)?;
    let object = parse(&snapshot.data)?;
    Ok(file_offset(&object, object.entry()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dyn64(entries: &[(i64, u64)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tag, value) in entries {
            bytes.extend_from_slice(&tag.to_le_bytes());
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    fn dyn32(entries: &[(i64, u64)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tag, value) in entries {
            bytes.extend_from_slice(&(*tag as i32).to_le_bytes());
            bytes.extend_from_slice(&(*value as u32).to_le_bytes());
        }
        bytes
    }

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

    #[test]
    fn sysv_hash_count_validates_buckets_and_chains() {
        // nbucket=2, nchain=4, buckets [1, 3], chains all ends: both
        // walks end, highest reachable index 3, count 4.
        let table = [
            2u32.to_le_bytes(),
            4u32.to_le_bytes(),
            1u32.to_le_bytes(),
            3u32.to_le_bytes(),
            0u32.to_le_bytes(),
            0u32.to_le_bytes(),
            0u32.to_le_bytes(),
            0u32.to_le_bytes(),
        ]
        .concat();
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), Some(4));
        // Short headers and truncated arrays are not counts.
        assert_eq!(sysv_hash_symbol_count(4, 36, &read_at), None);
        assert_eq!(sysv_hash_symbol_count(0, 4, &read_at), None);
        assert_eq!(sysv_hash_symbol_count(0, 31, &read_at), None);
        // The lowered-nchain decoy: nchain patched 4 -> 2 while the
        // chains still resolve higher symbols. Bare nchain would
        // bound the runtime at 2; validation refuses the live links.
        let mut decoy = table.clone();
        decoy[4..8].copy_from_slice(&2u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            decoy
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        // An out-of-range chain link doubts even when no bucket
        // reaches it: every link must sit inside the chain array.
        let mut wild = table.clone();
        wild[8 + 8 + 8..8 + 8 + 12].copy_from_slice(&9u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            wild.get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        // A cyclic chain never ends: the walk outruns its budget.
        let mut cyclic = table.clone();
        cyclic[8 + 8 + 4..8 + 8 + 8].copy_from_slice(&3u32.to_le_bytes());
        cyclic[8 + 8 + 12..8 + 8 + 16].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            cyclic
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        // Degenerate tables doubt: no buckets, no chain.
        let mut no_buckets = table.clone();
        no_buckets[0..4].copy_from_slice(&0u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            no_buckets
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
        let mut no_chain = table.clone();
        no_chain[4..8].copy_from_slice(&0u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            no_chain
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(sysv_hash_symbol_count(0, 32, &read_at), None);
    }

    #[test]
    fn gnu_hash_count_runs_the_chain_to_its_low_bit() {
        // nbuckets=1, symoffset=1, bloom_size=1: 16 header + 8 bloom
        // + 4 bucket, then chain words 0x0 (continue) and 0x1 (stop)
        // covering symbols [0, 3).
        let mut table = [0u8; 16 + 8 + 4 + 8];
        table[0..4].copy_from_slice(&1u32.to_le_bytes());
        table[4..8].copy_from_slice(&1u32.to_le_bytes());
        table[8..12].copy_from_slice(&1u32.to_le_bytes());
        table[28..32].copy_from_slice(&0u32.to_le_bytes());
        table[32..36].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 36, true, &read_at), Some(3));
        // A chain cut mid-walk by the section end is not a count.
        assert_eq!(gnu_hash_symbol_count(0, 32, true, &read_at), None);
        // An endless zero chain stops at the cap instead of walking
        // forever; a short table stops at its end.
        let zeros = |_: u64, len: usize| Some(vec![0u8; len]);
        assert_eq!(gnu_hash_symbol_count(0, u64::MAX, true, &zeros), None);
        let short = |_: u64, _: usize| Some(vec![0u8; 2]);
        assert_eq!(gnu_hash_symbol_count(0, 36, true, &short), None);
        // An empty chain region (the section ends where the chain
        // would start) counts exactly the head: nothing past it.
        let mut empty = [0u8; 16 + 8 + 4];
        empty[0..4].copy_from_slice(&1u32.to_le_bytes());
        empty[4..8].copy_from_slice(&5u32.to_le_bytes());
        empty[8..12].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            empty
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 28, true, &read_at), Some(5));
    }

    #[test]
    fn gnu_hash_count_walks_from_the_highest_bucket() {
        // nbuckets=2, symoffset=1, bloom_size=1: bucket 0 starts the
        // short run [1, 4) while bucket 1 starts the run [4, 6), so a
        // symbol in the later bucket ends the table. A walk from
        // symoffset stops at the first run's low bit (4) and
        // undercounts; the highest bucket ends the table (6).
        let mut table = [0u8; 16 + 8 + 8 + 20];
        table[0..4].copy_from_slice(&2u32.to_le_bytes());
        table[4..8].copy_from_slice(&1u32.to_le_bytes());
        table[8..12].copy_from_slice(&1u32.to_le_bytes());
        table[24..28].copy_from_slice(&1u32.to_le_bytes());
        table[28..32].copy_from_slice(&4u32.to_le_bytes());
        table[32..36].copy_from_slice(&0u32.to_le_bytes());
        table[36..40].copy_from_slice(&0u32.to_le_bytes());
        table[40..44].copy_from_slice(&1u32.to_le_bytes());
        table[44..48].copy_from_slice(&0u32.to_le_bytes());
        table[48..52].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            table
                .get(off as usize..off as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert_eq!(gnu_hash_symbol_count(0, 52, true, &read_at), Some(6));
        // The section covering only the first run truncates the
        // highest bucket's chain word: not a count.
        assert_eq!(gnu_hash_symbol_count(0, 44, true, &read_at), None);
    }

    #[test]
    fn section_and_dynamic_views_agree_on_matching_tables() {
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
        let dynamic = dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_HASH, 0x403_000),
            (elf::DT_SYMENT, 24),
            (0, 0),
        ]);
        // SysV nchain=8 with one chain [1 -> ... -> 7]: the walk
        // ends at index 7, count 8 over a proven structure; the
        // section span covers 8+.
        let read_at = |off: u64, len: usize| {
            let mut table = [1u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
            table.extend_from_slice(&1u32.to_le_bytes());
            for link in [0u32, 2, 3, 4, 5, 6, 7, 0] {
                table.extend_from_slice(&link.to_le_bytes());
            }
            let base = off.checked_sub(0x3000)?;
            table
                .get(base as usize..base as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 0x200),
                strtab: (0x2000, 0x300),
                hash: Some((0x3000, 44)),
                gnu_hash: None,
            },
            &dynamic,
            true,
            &read_at,
        ));
    }

    #[test]
    fn agreement_doubts_every_mismatch_shape() {
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
        let table = [1u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
        let read_at = |off: u64, len: usize| {
            let base = off.checked_sub(0x3000)?;
            table
                .get(base as usize..base as usize + len)
                .map(<[u8]>::to_vec)
        };
        let dynamic = dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_HASH, 0x403_000),
            (elf::DT_SYMENT, 24),
            (0, 0),
        ]);
        // Empty section table over a live runtime table: the decoy.
        assert!(!dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 0),
                strtab: (0x2000, 0x300),
                hash: Some((0x3000, 8)),
                gnu_hash: None,
            },
            &dynamic,
            true,
            &read_at,
        ));
        // Truncated to one entry while the runtime holds eight.
        assert!(!dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 24),
                strtab: (0x2000, 0x300),
                hash: Some((0x3000, 8)),
                gnu_hash: None,
            },
            &dynamic,
            true,
            &read_at,
        ));
        // Starts must match exactly, not merely overlap.
        assert!(!dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1080, 0x200),
                strtab: (0x2000, 0x300),
                hash: Some((0x3000, 8)),
                gnu_hash: None,
            },
            &dynamic,
            true,
            &read_at,
        ));
        // The loader's strings must fit the section strings.
        assert!(!dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 0x200),
                strtab: (0x2000, 0x100),
                hash: Some((0x3000, 8)),
                gnu_hash: None,
            },
            &dynamic,
            true,
            &read_at,
        ));
        // Missing string size, missing terminator, missing hash,
        // wrong stride, and an untranslatable address all doubt.
        for dynamic in [
            dyn64(&[
                (elf::DT_SYMTAB, 0x401_000),
                (elf::DT_STRTAB, 0x402_000),
                (elf::DT_HASH, 0x403_000),
                (0, 0),
            ]),
            dyn64(&[
                (elf::DT_SYMTAB, 0x401_000),
                (elf::DT_STRTAB, 0x402_000),
                (elf::DT_STRSZ, 0x300),
                (elf::DT_HASH, 0x403_000),
            ]),
            dyn64(&[
                (elf::DT_SYMTAB, 0x401_000),
                (elf::DT_STRTAB, 0x402_000),
                (elf::DT_STRSZ, 0x300),
                (0, 0),
            ]),
            dyn64(&[
                (elf::DT_SYMTAB, 0x401_000),
                (elf::DT_STRTAB, 0x402_000),
                (elf::DT_STRSZ, 0x300),
                (elf::DT_HASH, 0x403_000),
                (elf::DT_SYMENT, 32),
                (0, 0),
            ]),
            dyn64(&[
                (elf::DT_SYMTAB, 0x900_000),
                (elf::DT_STRTAB, 0x402_000),
                (elf::DT_STRSZ, 0x300),
                (elf::DT_HASH, 0x403_000),
                (0, 0),
            ]),
        ] {
            assert!(!dynamic_symbol_views_agree(
                &loads,
                SymbolViewSpans {
                    dynsym: (0x1000, 0x200),
                    strtab: (0x2000, 0x300),
                    hash: Some((0x3000, 8)),
                    gnu_hash: None,
                },
                &dynamic,
                true,
                &read_at,
            ));
        }
        // A hash entry without its section cannot bound the count.
        assert!(!dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 0x200),
                strtab: (0x2000, 0x300),
                hash: None,
                gnu_hash: None,
            },
            &dynamic,
            true,
            &read_at,
        ));
    }

    #[test]
    fn agreement_covers_32_bit_layouts_and_gnu_hash() {
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
        let dynamic = dyn32(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_HASH, 0x403_000),
            (elf::DT_SYMENT, 16),
            (0, 0),
        ]);
        // One bucket, chains [1 -> 2 -> 3]: the walk ends at index
        // 3, count 4 over a proven structure.
        let table = [
            1u32.to_le_bytes(),
            4u32.to_le_bytes(),
            1u32.to_le_bytes(),
            0u32.to_le_bytes(),
            2u32.to_le_bytes(),
            3u32.to_le_bytes(),
            0u32.to_le_bytes(),
        ]
        .concat();
        let read_at = |off: u64, len: usize| {
            let base = off.checked_sub(0x3000)?;
            table
                .get(base as usize..base as usize + len)
                .map(<[u8]>::to_vec)
        };
        // Four 16-byte symbols fit the 64-byte section span exactly.
        assert!(dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 64),
                strtab: (0x2000, 0x300),
                hash: Some((0x3000, 28)),
                gnu_hash: None,
            },
            &dynamic,
            false,
            &read_at,
        ));
        // GNU-hash-only tables agree through the chain walk: three
        // 24-byte symbols fit the span.
        let dynamic = dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_GNU_HASH, 0x403_000),
            (0, 0),
        ]);
        let mut gnu = [0u8; 16 + 8 + 4 + 8];
        gnu[0..4].copy_from_slice(&1u32.to_le_bytes());
        gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
        gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
        gnu[28..32].copy_from_slice(&0u32.to_le_bytes());
        gnu[32..36].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            let base = off.checked_sub(0x3000)?;
            gnu.get(base as usize..base as usize + len)
                .map(<[u8]>::to_vec)
        };
        assert!(dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 0x200),
                strtab: (0x2000, 0x300),
                hash: None,
                gnu_hash: Some((0x3000, 36)),
            },
            &dynamic,
            true,
            &read_at,
        ));
    }

    #[test]
    fn agreement_doubts_a_first_run_only_section_over_multibucket_gnu_hash() {
        // The savant-1 decoy: a section .dynsym covering only the
        // first bucket's run while the loader's table (later buckets)
        // holds more symbols. The full runtime extent (6 symbols)
        // overflows the first-run span (4 symbols), so the views
        // doubt; a first-run count would agree and clear a miss the
        // loader resolves.
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
        let dynamic = dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_GNU_HASH, 0x403_000),
            (0, 0),
        ]);
        let mut gnu = [0u8; 16 + 8 + 8 + 20];
        gnu[0..4].copy_from_slice(&2u32.to_le_bytes());
        gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
        gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
        gnu[24..28].copy_from_slice(&1u32.to_le_bytes());
        gnu[28..32].copy_from_slice(&4u32.to_le_bytes());
        gnu[32..36].copy_from_slice(&0u32.to_le_bytes());
        gnu[36..40].copy_from_slice(&0u32.to_le_bytes());
        gnu[40..44].copy_from_slice(&1u32.to_le_bytes());
        gnu[44..48].copy_from_slice(&0u32.to_le_bytes());
        gnu[48..52].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            let base = off.checked_sub(0x3000)?;
            gnu.get(base as usize..base as usize + len)
                .map(<[u8]>::to_vec)
        };
        // Four 24-byte symbols fit the first run but not the table.
        assert!(!dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 96),
                strtab: (0x2000, 0x300),
                hash: None,
                gnu_hash: Some((0x3000, 52)),
            },
            &dynamic,
            true,
            &read_at,
        ));
        // Six 24-byte symbols cover the whole runtime extent.
        assert!(dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: (0x1000, 144),
                strtab: (0x2000, 0x300),
                hash: None,
                gnu_hash: Some((0x3000, 52)),
            },
            &dynamic,
            true,
            &read_at,
        ));
    }

    #[test]
    fn agreement_requires_every_present_hash_form_to_fit() {
        // Loaders may resolve through either table, so a small valid
        // SysV table never bounds a larger GNU table: the extent is
        // the largest proven one, and any invalid form doubts.
        let loads = [(0x400_000u64, 0u64, 0x10_000u64)];
        let dynamic = dyn64(&[
            (elf::DT_SYMTAB, 0x401_000),
            (elf::DT_STRTAB, 0x402_000),
            (elf::DT_STRSZ, 0x300),
            (elf::DT_HASH, 0x403_000),
            (elf::DT_GNU_HASH, 0x404_000),
            (elf::DT_SYMENT, 24),
            (0, 0),
        ]);
        // SysV: one bucket, chains [1 -> 2], count 3.
        let sysv = [
            1u32.to_le_bytes(),
            3u32.to_le_bytes(),
            1u32.to_le_bytes(),
            0u32.to_le_bytes(),
            2u32.to_le_bytes(),
            0u32.to_le_bytes(),
        ]
        .concat();
        // GNU: two buckets, runs [1, 4) and [4, 6), count 6.
        let mut gnu = [0u8; 16 + 8 + 8 + 20];
        gnu[0..4].copy_from_slice(&2u32.to_le_bytes());
        gnu[4..8].copy_from_slice(&1u32.to_le_bytes());
        gnu[8..12].copy_from_slice(&1u32.to_le_bytes());
        gnu[24..28].copy_from_slice(&1u32.to_le_bytes());
        gnu[28..32].copy_from_slice(&4u32.to_le_bytes());
        gnu[32..36].copy_from_slice(&0u32.to_le_bytes());
        gnu[36..40].copy_from_slice(&0u32.to_le_bytes());
        gnu[40..44].copy_from_slice(&1u32.to_le_bytes());
        gnu[44..48].copy_from_slice(&0u32.to_le_bytes());
        gnu[48..52].copy_from_slice(&1u32.to_le_bytes());
        let read_at = |off: u64, len: usize| {
            let (table, base) = if off >= 0x4000 {
                (gnu.as_slice(), off - 0x4000)
            } else {
                (sysv.as_slice(), off.checked_sub(0x3000)?)
            };
            table
                .get(base as usize..base as usize + len)
                .map(<[u8]>::to_vec)
        };
        let spans = |dynsym_len: u64| SymbolViewSpans {
            dynsym: (0x1000, dynsym_len),
            strtab: (0x2000, 0x300),
            hash: Some((0x3000, 24)),
            gnu_hash: Some((0x4000, 52)),
        };
        // Three symbols fit SysV but not the GNU extent: doubt, where
        // SysV-alone would agree and clear a miss the GNU table
        // resolves.
        assert!(!dynamic_symbol_views_agree(
            &loads,
            spans(72),
            &dynamic,
            true,
            &read_at
        ));
        assert!(dynamic_symbol_views_agree(
            &loads,
            spans(144),
            &dynamic,
            true,
            &read_at
        ));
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

    /// The raw-scan mirror proof: at every truncation point of two
    /// real binaries, the ranged mirror either equals the contiguous
    /// facts or declines (fetch failure, truncation, gate doubt —
    /// production falls back to the contiguous read there). The one
    /// forbidden outcome is a mirror verdict where the contiguous
    /// path refuses: that would be a production divergence.
    #[test]
    fn raw_scan_mirror_agrees_at_every_truncation_point() {
        use std::os::unix::fs::FileExt as _;
        let wanted = ["main", "malloc", "no_such_symbol_xyz_sweep"];
        let wanted: Vec<&str> = wanted.to_vec();
        let scratch =
            std::env::temp_dir().join(format!("p11scope-raw-scan-sweep-{}", std::process::id()));
        for path in ["/bin/true", "/bin/sh"] {
            let original = std::fs::read(path).unwrap();
            let mut cut = 0usize;
            loop {
                let end = cut.min(original.len());
                std::fs::write(&scratch, &original[..end]).unwrap();
                let contiguous = raw_scan_facts_from_bytes(&original[..end], &wanted);
                let file = std::fs::File::open(&scratch).unwrap();
                let mirror = crate::ranged::fetch_ranged_elf(&file, |file, bytes, offset| {
                    file.read_at(bytes, offset)
                })
                .ok()
                .filter(crate::ranged::ranged_complete_for_raw_scan)
                .map(|ranged| raw_scan_facts_from_ranged(&ranged, &wanted));
                match (&contiguous, &mirror) {
                    (Ok(expected), Some(Ok(seen))) => {
                        assert_eq!(seen, expected, "{path} cut at {end}")
                    }
                    (Err(expected), Some(Ok(seen))) => panic!(
                        "{path} cut at {end}: the mirror decides where contiguous refuses: {seen:?} vs {expected}"
                    ),
                    _ => {}
                }
                if end == original.len() {
                    break;
                }
                cut += 1024;
            }
        }
        std::fs::remove_file(&scratch).unwrap();
    }
}
