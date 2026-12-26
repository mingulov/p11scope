//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Table bounds and spans: header-table sizes from one ELF header,
//! raw-scan span checks within a retained prefix, and the defined
//! symbol/entry file-offset queries. the crate root re-exports the
//! public surface so callers keep their paths.
use crate::{
    ElfSnapshot, MAX_PROGRAM_TABLE_BYTES, MAX_SECTION_TABLE_BYTES, RawScanElfFacts, parse,
    raw_scan_facts_from_bytes_with_names,
};
use object::Object as _;
use object::elf;
use scopekit_heldfile::loop_read_capped_at;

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
pub(crate) fn dyn_span_sizes(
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
        buf: &mut [u8],
        offset: u64,
    ) -> Result<usize, String> {
        let (done, error) = loop_read_capped_at(buf, offset, &mut *reader);
        match error {
            None => Ok(done),
            Some(error) => Err(format!("read failed: {error}")),
        }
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
    // The span end stays checked: a lying table whose end overflows
    // u64 refuses before any read instead of wrapping to a wrong
    // file offset.
    if offset.checked_add(bytes as u64).is_none() {
        return (Err("section-table offset overflows u64".to_string()), moved);
    }
    let (read, error) = loop_read_capped_at(&mut table, offset, &mut reader);
    moved += read as u64;
    if let Some(error) = error {
        return (Err(format!("read failed: {error}")), moved);
    }
    if read != bytes {
        return (Ok(bounds), moved);
    }
    let (dynsym, dynstr, dynamic) =
        dyn_span_sizes(&table, layout, bounds.section_entries, file_len);
    bounds.dynsym_bytes = dynsym;
    bounds.dynstr_bytes = dynstr;
    bounds.dynamic_bytes = dynamic;
    (Ok(bounds), moved)
}

// Sorted disjoint intervals keep section/segment clipping linear after one
// indexed collection; untrusted ELF tables never cause an S x P walk.
pub(crate) fn merge_raw_metadata_ranges(ranges: &mut Vec<(u64, u64)>, work: &mut u64) {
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

pub(crate) fn intersect_raw_metadata_ranges(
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

pub(crate) fn subtract_raw_zero_fill_projections(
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

pub(crate) fn raw_scan_facts_from_bytes(
    data: &[u8],
    wanted: &[&str],
    markers: &[&str],
    meter: &mut crate::elf_hash::ProofMeter,
) -> Result<RawScanElfFacts, String> {
    raw_scan_facts_from_bytes_with_names(data, wanted, markers, None, meter)
}

/// One parsed section header: the fields the raw-scan containment
/// check reads.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawScanShdr {
    section_type: u32,
    offset: u64,
    size: u64,
    link: u32,
}

/// Parse `shnum` headers from `table` (already bounds-checked bytes).
/// `None` is corrupt-or-short, never partial.
pub(crate) fn parse_raw_scan_shdrs(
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
pub(crate) fn raw_scan_spans_within(shdrs: &[RawScanShdr], prefix_len: u64) -> bool {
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
pub(crate) fn raw_scan_spans_within_prefix(prefix: &[u8]) -> bool {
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

/// [`symbol_file_offset`] that retains at most [`crate::MAX_BOUNDED_PROOF_BYTES`].
/// Returns the offset plus whether the answer is authoritative: under
/// `false` a miss is unproven, never a negative, while a found offset
/// stays a sound translation from validated headers. The defined walk
/// additionally doubts sectionless files (its view is purely
/// section-driven) even when the exports answer is authoritative.
/// The extent proof spends from the caller's `meter`. Never a mapping.
pub fn symbol_file_offset_bounded(
    file: &std::fs::File,
    name: &str,
    meter: &mut crate::elf_hash::ProofMeter,
) -> Result<(Option<u64>, bool), String> {
    let (snapshot, authoritative) = ElfSnapshot::read_bounded(file, meter)?;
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
/// exactly, and no exports proof runs (none is consulted).
pub fn entry_file_offset(file: &std::fs::File) -> Result<Option<u64>, String> {
    let snapshot = ElfSnapshot::read_retained(file)?;
    let object = parse(&snapshot.data)?;
    let loader = crate::loader_view::LoaderView::of_object(&object);
    Ok(loader.file_offset(object.entry(), 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf_rawscan::raw_scan_facts_from_ranged;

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
                let contiguous = raw_scan_facts_from_bytes(
                    &original[..end],
                    &wanted,
                    &wanted,
                    &mut crate::elf_hash::ProofMeter::for_test(),
                );
                let file = std::fs::File::open(&scratch).unwrap();
                // The production fast path proves before facting, so
                // the mirror runs the same bracketed proof (its hash
                // spend rides the meter on both arms, never the facts).
                let mirror = crate::ranged::fetch_ranged_elf_with_proof(
                    &file,
                    |file, bytes, offset| file.read_at(bytes, offset),
                    &wanted,
                    &wanted,
                    &mut crate::elf_hash::ProofMeter::for_test(),
                )
                .ok()
                .filter(|proof| crate::ranged::ranged_complete_for_raw_scan(&proof.ranged))
                .map(|proof| raw_scan_facts_from_ranged(&proof, &wanted, &wanted));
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
