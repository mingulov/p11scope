//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The pre-parse table gate: header-table and dynamic-span sizes one ELF
//! parse will walk, read from the ELF header (plus section 0 for extended
//! counts, plus the already-bounded section table for the spans) before
//! any walked page is touched.

use crate::ElfError;

/// Bound on an ELF program-header table any parse may walk: 64 KiB
/// (1,170 entries at 56 bytes). Tables are demand-paged, but the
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

// Dynamic spans carry no fixed cap here: they are only sized, and the
// scan refuses them against the whole window it charges them to (see
// `ElfTableBounds::span_refusal`), cached per object on the demand-paged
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
    /// so the refusal names the oversized span when one exists. Returns
    /// `None` when everything fits: real spans (pandoc's 11.5 MB
    /// `.dynsym` / 43.7 MB `.dynstr`, 55 MB total) fit a 64 MiB window.
    /// Only the demand-paged scan path applies this; snapshots, pins
    /// and run's launch classification admit whatever fits here.
    pub fn span_refusal(&self, window_bytes: u64) -> Option<ElfError> {
        if self.dynsym_bytes > window_bytes {
            return Some(ElfError::DynsymSpan {
                span_bytes: self.dynsym_bytes,
                window_bytes,
            });
        }
        if self.dynstr_bytes > window_bytes {
            return Some(ElfError::DynstrSpan {
                span_bytes: self.dynstr_bytes,
                window_bytes,
            });
        }
        if self.dynamic_bytes > window_bytes {
            return Some(ElfError::DynamicSpan {
                span_bytes: self.dynamic_bytes,
                window_bytes,
            });
        }
        let total = self.table_bytes();
        if total > window_bytes {
            return Some(ElfError::TablesSpan {
                table_bytes: total,
                window_bytes,
            });
        }
        None
    }

    /// Bounds for a header this gate cannot read: admit with nothing
    /// owed and let the parser rule with its errors.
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

/// One ELF header's field layout: the header size, the section-table
/// offset, the program/section entry-size and count offsets, the
/// section-header size, and section 0's count-carrier offsets. Shared
/// by the bounds gate and the section-0 locator so the two cannot
/// drift.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ElfHeaderLayout {
    ehdr: usize,
    o_shoff: usize,
    o_phentsize: usize,
    o_phnum: usize,
    o_shentsize: usize,
    o_shnum: usize,
    phdr: usize,
    shdr: usize,
    o_info: usize,
    o_size: usize,
    w_size: usize,
}

const ELF_LAYOUT64: ElfHeaderLayout = ElfHeaderLayout {
    ehdr: 64,
    o_shoff: 40,
    o_phentsize: 54,
    o_phnum: 56,
    o_shentsize: 58,
    o_shnum: 60,
    phdr: 56,
    shdr: 64,
    o_info: 44,
    o_size: 32,
    w_size: 8,
};

const ELF_LAYOUT32: ElfHeaderLayout = ElfHeaderLayout {
    ehdr: 52,
    o_shoff: 32,
    o_phentsize: 42,
    o_phnum: 44,
    o_shentsize: 46,
    o_shnum: 48,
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
/// section 0) admits with zero bounds: the parser fails fast
/// on those without a per-entry walk. Over-cap header tables refuse
/// with the named gap refusal, identical on every entry point so
/// identical files fold; dynamic spans are only sized by the callers
/// and refused scan-side against the whole window.
pub fn table_bounds_from_header(
    header: &[u8],
    section0: Option<&[u8]>,
) -> Result<ElfTableBounds, ElfError> {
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
                return Err(ElfError::NotElf {
                    format: format!("{:?}", object::BinaryFormat::Pe),
                });
            }
            return Err(ElfError::Unparseable {
                detail: error.to_string(),
            });
        }
    };
    match kind {
        object::FileKind::Elf32 | object::FileKind::Elf64 => {}
        object::FileKind::MachO32 | object::FileKind::MachO64 => {
            return Err(ElfError::NotElf {
                format: format!("{:?}", object::BinaryFormat::MachO),
            });
        }
        object::FileKind::Pe32 | object::FileKind::Pe64 => {
            return Err(ElfError::NotElf {
                format: format!("{:?}", object::BinaryFormat::Pe),
            });
        }
        object::FileKind::Coff | object::FileKind::CoffBig => {
            return Err(ElfError::NotElf {
                format: format!("{:?}", object::BinaryFormat::Coff),
            });
        }
        object::FileKind::Xcoff32 | object::FileKind::Xcoff64 => {
            return Err(ElfError::NotElf {
                format: format!("{:?}", object::BinaryFormat::Xcoff),
            });
        }
        _ => {
            return Err(ElfError::Unparseable {
                detail: "Unsupported file format".to_string(),
            });
        }
    }
    if header.get(5).copied() != Some(1) {
        return Err(ElfError::NotLittleEndian);
    }
    let class = header.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return Err(ElfError::Unparseable {
            detail: "Unknown file magic".to_string(),
        });
    };
    let ElfHeaderLayout {
        ehdr,
        o_shoff,
        o_phentsize,
        o_phnum,
        o_shentsize,
        o_shnum,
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
        return Err(ElfError::ProgramTableTooBig {
            table_bytes: program_table_bytes,
        });
    }
    let section_table_bytes = shnum.saturating_mul(shentsize);
    if section_table_bytes > MAX_SECTION_TABLE_BYTES {
        return Err(ElfError::SectionTableTooBig {
            table_bytes: section_table_bytes,
        });
    }
    Ok(ElfTableBounds {
        header_bytes: ehdr as u64,
        program_table_bytes,
        section_table_bytes,
        // Dynamic spans are sized from the section table by the callers
        // (`read_table_bounds_with`, `gate_table_bounds`); only the
        // demand-paged scan path refuses them, against the whole window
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
/// the gate admits and the parser rules.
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

/// Table bounds for one opened file, read before any mapping: the ELF
/// header, plus section 0 for extended counts, plus the already-bounded
/// section table for the dynamic spans. At most 128 bytes move for the
/// header probe, plus at most 1 MiB for the section table; over-cap
/// header tables refuse with their named gap refusals, and non-ELF,
/// unknown-class, and big-endian files refuse with the legacy texts
/// before any parse. Spans are only sized here; the scan refuses them
/// against the whole window. A header read failure refuses as a read
/// error; a short section table admits and the parser fails fast.
/// Returns the outcome plus the probe bytes read, so refusals charge
/// exactly what moved.
pub fn read_table_bounds(file: &std::fs::File) -> (Result<ElfTableBounds, ElfError>, u64) {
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
) -> (Result<ElfTableBounds, ElfError>, u64) {
    let mut header = [0u8; 64];
    let len = match reader(&mut header, 0) {
        Ok(len) => len,
        Err(error) => {
            return (
                Err(ElfError::Read {
                    detail: error.to_string(),
                }),
                0,
            );
        }
    };
    // Own the header bytes: the section-table read below needs them
    // while the reader borrows mutably.
    let header_owned = header[..len].to_vec();
    let header: &[u8] = &header_owned;
    let mut moved = len as u64;
    let mut section0 = [0u8; 64];
    let section0 = section0_location(header).and_then(|(offset, size)| {
        let buf = &mut section0[..size];
        let read = reader(buf, offset).ok()?;
        moved += read as u64;
        (read == size).then_some(buf as &[u8])
    });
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
    while at < bytes {
        match reader(&mut table[at..], offset + at as u64) {
            Ok(0) | Err(_) => return (Ok(bounds), moved),
            Ok(read) => {
                moved += read as u64;
                at += read;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn header64(phnum: u16, phentsize: u16, shnum: u16, shentsize: u16, shoff: u64) -> Vec<u8> {
        let mut header = vec![0u8; 64];
        header[0..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[6] = 1;
        fixture::put_u64(&mut header, 40, shoff);
        fixture::put_u16(&mut header, 54, phentsize);
        fixture::put_u16(&mut header, 56, phnum);
        fixture::put_u16(&mut header, 58, shentsize);
        fixture::put_u16(&mut header, 60, shnum);
        header
    }

    #[test]
    fn table_bounds_admit_a_small_header() {
        let header = header64(8, 56, 30, 64, 0x1000);
        let bounds = table_bounds_from_header(&header, None).unwrap();
        assert_eq!(bounds.header_bytes, 64);
        assert_eq!(bounds.program_table_bytes, 8 * 56);
        assert_eq!(bounds.section_table_bytes, 30 * 64);
        assert_eq!(bounds.program_entries, 8);
        assert_eq!(bounds.section_entries, 30);
        assert_eq!(bounds.dynsym_bytes, 0);
        assert_eq!(
            bounds.table_bytes(),
            64 + 8 * 56 + 30 * 64,
            "spans are zero before the section-table sizing"
        );
        assert_eq!(bounds.table_entries(), 38);
        assert_eq!(bounds.span_refusal(u64::MAX), None);
    }

    #[test]
    fn table_caps_refuse_over_cap_and_admit_at_cap() {
        // 64 KiB is 1,170 entries at 56 bytes with 16 bytes spare: the
        // boundary is on bytes, so 1,171 entries (65,576 bytes) refuse.
        let at = header64(1170, 56, 0, 64, 0);
        let bounds = table_bounds_from_header(&at, None).unwrap();
        assert_eq!(bounds.program_table_bytes, 1170 * 56);
        let over = header64(1171, 56, 0, 64, 0);
        assert_eq!(
            table_bounds_from_header(&over, None).unwrap_err(),
            ElfError::ProgramTableTooBig {
                table_bytes: 1171 * 56
            }
        );
        // 1 MiB is exactly 16,384 entries at 64 bytes.
        let at = header64(1, 56, 16384, 64, 0x1000);
        let bounds = table_bounds_from_header(&at, None).unwrap();
        assert_eq!(bounds.section_table_bytes, 1024 * 1024);
        let over = header64(1, 56, 16385, 64, 0x1000);
        assert_eq!(
            table_bounds_from_header(&over, None).unwrap_err(),
            ElfError::SectionTableTooBig {
                table_bytes: 16385 * 64
            }
        );
    }

    #[test]
    fn format_refusals_precede_any_parse() {
        assert!(matches!(
            table_bounds_from_header(b"#!/bin/sh\n", None).unwrap_err(),
            ElfError::Unparseable { .. }
        ));
        assert!(matches!(
            table_bounds_from_header(b"", None).unwrap_err(),
            ElfError::Unparseable { .. }
        ));
        assert_eq!(
            table_bounds_from_header(b"MZ stub", None).unwrap_err(),
            ElfError::NotElf {
                format: "Pe".to_string()
            }
        );
        let mut big_endian = header64(1, 56, 0, 64, 0);
        big_endian[5] = 2;
        assert_eq!(
            table_bounds_from_header(&big_endian, None).unwrap_err(),
            ElfError::NotLittleEndian
        );
        let mut bad_class = header64(1, 56, 0, 64, 0);
        bad_class[4] = 3;
        assert!(matches!(
            table_bounds_from_header(&bad_class, None).unwrap_err(),
            ElfError::Unparseable { .. }
        ));
    }

    #[test]
    fn unreadable_headers_admit_with_zero_bounds() {
        // Short header: admit, the parser fails fast.
        let short = header64(8, 56, 30, 64, 0x1000)[..32].to_vec();
        let bounds = table_bounds_from_header(&short, None).unwrap();
        assert_eq!(bounds.header_bytes, 0);
        assert_eq!(bounds.table_bytes(), 0);
        assert_eq!(bounds.table_entries(), 0);
        // Wrong entry sizes zero that table's count (PN_XNUM with a zero
        // program size must not bill a billion-entry walk).
        let zero_ph = header64(0xffff, 0, 0, 64, 0);
        let bounds = table_bounds_from_header(&zero_ph, None).unwrap();
        assert_eq!(bounds.program_entries, 0);
        assert_eq!(bounds.program_table_bytes, 0);
        assert_eq!(
            bounds.header_bytes, 64,
            "admitted with bounds, not unreadable"
        );
        let zero_sh = header64(1, 56, 100, 0, 0x1000);
        let bounds = table_bounds_from_header(&zero_sh, None).unwrap();
        assert_eq!(bounds.section_entries, 0);
        // Extended counts without section 0 admit.
        let xnum = header64(0xffff, 56, 0, 64, 0);
        let bounds = table_bounds_from_header(&xnum, None).unwrap();
        assert_eq!(bounds.table_entries(), 0);
        // Zero section count with no table offset: no section table.
        let no_table = header64(1, 56, 0, 64, 0);
        let bounds = table_bounds_from_header(&no_table, None).unwrap();
        assert_eq!(bounds.section_entries, 0);
        assert_eq!(bounds.section_table_bytes, 0);
    }

    #[test]
    fn extended_counts_read_section0() {
        let mut section0 = vec![0u8; 64];
        fixture::put_u32(&mut section0, 44, 1000); // sh_info: real phnum
        fixture::put_u64(&mut section0, 32, 40); // sh_size: real shnum
        let header = header64(0xffff, 56, 0, 64, 0x1000);
        let bounds = table_bounds_from_header(&header, Some(&section0)).unwrap();
        assert_eq!(bounds.program_entries, 1000);
        assert_eq!(bounds.program_table_bytes, 1000 * 56);
        assert_eq!(bounds.section_entries, 40);
        // A short section 0 admits instead of reading the counts.
        let bounds = table_bounds_from_header(&header, Some(&section0[..32])).unwrap();
        assert_eq!(bounds.table_entries(), 0);
    }

    #[test]
    fn span_refusal_checks_spans_before_the_total() {
        let bounds = ElfTableBounds {
            header_bytes: 64,
            program_table_bytes: 100,
            section_table_bytes: 100,
            dynsym_bytes: 10,
            dynstr_bytes: 20,
            dynamic_bytes: 30,
            program_entries: 2,
            section_entries: 2,
        };
        assert_eq!(bounds.span_refusal(1000), None);
        assert_eq!(
            bounds.span_refusal(25),
            Some(ElfError::DynamicSpan {
                span_bytes: 30,
                window_bytes: 25
            }),
            "dynsym(10) and dynstr(20) fit; dynamic(30) names the refusal"
        );
        assert_eq!(
            bounds.span_refusal(15),
            Some(ElfError::DynstrSpan {
                span_bytes: 20,
                window_bytes: 15
            })
        );
        assert_eq!(
            bounds.span_refusal(9),
            Some(ElfError::DynsymSpan {
                span_bytes: 10,
                window_bytes: 9
            })
        );
        // Every span fits but the walked total does not.
        assert_eq!(
            bounds.span_refusal(65),
            Some(ElfError::TablesSpan {
                table_bytes: 64 + 100 + 100 + 10 + 20 + 30,
                window_bytes: 65
            })
        );
        // A span exactly the window still fits (strict `>`): dynsym
        // 10 fits window 10, and the refusal names dynstr 20.
        assert_eq!(
            bounds.span_refusal(10),
            Some(ElfError::DynstrSpan {
                span_bytes: 20,
                window_bytes: 10
            })
        );
        // Exact fit admits.
        assert_eq!(bounds.span_refusal(64 + 100 + 100 + 10 + 20 + 30), None);
    }

    #[test]
    fn table_arithmetic_saturates() {
        let bounds = ElfTableBounds {
            header_bytes: u64::MAX,
            program_table_bytes: u64::MAX,
            section_table_bytes: u64::MAX,
            dynsym_bytes: u64::MAX,
            dynstr_bytes: u64::MAX,
            dynamic_bytes: u64::MAX,
            program_entries: u64::MAX,
            section_entries: u64::MAX,
        };
        assert_eq!(bounds.table_bytes(), u64::MAX);
        assert_eq!(bounds.table_entries(), u64::MAX);
    }

    #[test]
    fn probe_reads_only_the_header_and_section0() {
        let file = needed_like();
        let (outcome, moved) = read_table_bounds_with(
            |buf, offset| {
                use std::io::Read as _;
                let mut slice = &file[offset as usize..];
                slice.read(buf)
            },
            file.len() as u64,
        );
        let bounds = outcome.unwrap();
        // 64 header bytes + one 64-byte section 0 + the 30-entry table.
        assert_eq!(bounds.section_entries, 30);
        assert_eq!(bounds.program_entries, 5, "extended count via section 0");
        assert_eq!(moved, 64 + 64 + 30 * 64);
    }

    /// A header with a real section table: 30 entries, entry 1 a
    /// `SHT_DYNSYM` of 0x200 bytes linked at entry 2, entry 2 the
    ///256-byte string table, entry 3 a `SHT_DYNAMIC` of 0x80 bytes.
    fn needed_like() -> Vec<u8> {
        let mut file = vec![0u8; 0x1000 + 30 * 64];
        file[0..4].copy_from_slice(b"\x7fELF");
        file[4] = 2;
        file[5] = 1;
        file[6] = 1;
        fixture::put_u64(&mut file, 40, 0x1000); // e_shoff
        fixture::put_u16(&mut file, 54, 56);
        fixture::put_u16(&mut file, 56, 0xffff); // PN_XNUM: the probe reads section 0
        fixture::put_u16(&mut file, 58, 64);
        fixture::put_u16(&mut file, 60, 30);
        fixture::put_u32(&mut file, 0x1000 + 44, 5); // section 0 sh_info: real phnum
        let sh = |index: usize| 0x1000 + index * 64;
        fixture::put_u32(&mut file, sh(1) + 4, 11); // SHT_DYNSYM
        fixture::put_u64(&mut file, sh(1) + 32, 0x200);
        fixture::put_u32(&mut file, sh(1) + 40, 2); // sh_link
        fixture::put_u64(&mut file, sh(2) + 32, 0x100);
        fixture::put_u32(&mut file, sh(3) + 4, 6); // SHT_DYNAMIC
        fixture::put_u64(&mut file, sh(3) + 32, 0x80);
        file
    }

    #[test]
    fn probe_sizes_dynamic_spans_and_clamps_lying_ones() {
        let file = needed_like();
        let run = |bytes: &[u8], len: u64| {
            read_table_bounds_with(
                |buf, offset| {
                    use std::io::Read as _;
                    let mut slice = &bytes[offset as usize..];
                    slice.read(buf)
                },
                len,
            )
            .0
            .unwrap()
        };
        let bounds = run(&file, file.len() as u64);
        assert_eq!(bounds.dynsym_bytes, 0x200);
        assert_eq!(bounds.dynstr_bytes, 0x100);
        assert_eq!(bounds.dynamic_bytes, 0x80);
        // A span claiming more than the file is lying: sizes as zero.
        let bounds = run(&file, 0x40);
        assert_eq!(bounds.dynsym_bytes, 0);
        assert_eq!(bounds.dynstr_bytes, 0);
        assert_eq!(bounds.dynamic_bytes, 0);
        // The clamp is strict: a span exactly the file length stands.
        let bounds = run(&file, 0x100);
        assert_eq!(bounds.dynsym_bytes, 0, "0x200 > 0x100 still clamps");
        assert_eq!(bounds.dynstr_bytes, 0x100);
        assert_eq!(bounds.dynamic_bytes, 0x80);
        // A truncated section table sizes as zeros and admits.
        let bounds = run(&file[..0x1100], 0x1100);
        assert_eq!(bounds.dynsym_bytes, 0);
        assert_eq!(bounds.section_entries, 30, "counts still stand");
    }

    #[test]
    fn unlinked_dynsym_sizes_no_string_table() {
        // A SHT_DYNSYM with sh_link 0 names no string table: even when
        // section 0 itself carries a size, it contributes nothing.
        let mut file = needed_like();
        fixture::put_u64(&mut file, 0x1000 + 32, 0x50); // section 0 size
        fixture::put_u32(&mut file, 0x1000 + 64 + 40, 0); // dynsym link = 0
        let (outcome, _) = read_table_bounds_with(
            |buf, offset| {
                use std::io::Read as _;
                let mut slice = &file[offset as usize..];
                slice.read(buf)
            },
            file.len() as u64,
        );
        let bounds = outcome.unwrap();
        assert_eq!(bounds.dynsym_bytes, 0x200);
        assert_eq!(bounds.dynstr_bytes, 0, "link 0 sizes nothing");
    }

    #[test]
    fn section_table_range_needs_a_nonzero_offset() {
        let bounds = ElfTableBounds {
            header_bytes: 64,
            program_table_bytes: 56,
            section_table_bytes: 1920,
            dynsym_bytes: 0,
            dynstr_bytes: 0,
            dynamic_bytes: 0,
            program_entries: 1,
            section_entries: 30,
        };
        let no_offset = header64(1, 56, 30, 64, 0);
        assert_eq!(section_table_range(&no_offset, &bounds), None);
        let placed = header64(1, 56, 30, 64, 0x1000);
        assert_eq!(section_table_range(&placed, &bounds), Some((0x1000, 1920)));
        let empty = ElfTableBounds {
            section_table_bytes: 0,
            ..bounds
        };
        assert_eq!(section_table_range(&placed, &empty), None);
    }

    #[test]
    fn probe_reader_failure_refuses_as_a_read_error() {
        let (outcome, moved) =
            read_table_bounds_with(|_, _| Err(std::io::Error::other("stalled")), 1024);
        assert_eq!(
            outcome.unwrap_err(),
            ElfError::Read {
                detail: "stalled".to_string()
            }
        );
        assert_eq!(moved, 0);
    }
}
