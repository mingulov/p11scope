//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared decisions for synchronous and resumable ELF input. No file
//! access here. After each decision the caller owns exactly the state
//! needed to request the next bounded span.

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;

use super::{
    ElfAbi, ElfHeaderLayout, MAX_INTERPRETER_BYTES, RANGED_DYNAMIC_BYTES, RANGED_SYMBOL_SPAN_BYTES,
    RangedElf, RangedLoad, RangedSection, RangedTable, elf, elf_header_layout, half_at,
    loader_view, parse_load, parse_section, section_table_range, table_bounds_from_header, word_at,
};
use crate::elf::ElfTableBounds;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Class {
    abi: ElfAbi,
    class64: bool,
    pub layout: ElfHeaderLayout,
}

pub(crate) fn classify(ehdr: &[u8]) -> Result<Class, String> {
    if ehdr.len() < 16 || ehdr[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err("not an ELF object".into());
    }
    let class = ehdr[4];
    let layout =
        elf_header_layout(class).ok_or_else(|| "not a 32- or 64-bit ELF object".to_string())?;
    if ehdr.len() < layout.ehdr {
        return Err("not an ELF object".into());
    }
    let class64 = class == 2;
    if ehdr[5] != 1 {
        return Err("not a little-endian ELF object".into());
    }
    if ehdr[6] != 1 {
        return Err("not a current-version ELF object".into());
    }
    let machine = u16::from_le_bytes(ehdr[18..20].try_into().unwrap());
    let abi = match (class64, machine) {
        (true, 62) => ElfAbi::Lp64,
        (false, 3) => ElfAbi::Ilp32,
        _ => {
            return Err(format!(
                "not a conventional x86 Linux ELF object (class {}, machine {machine})",
                if class64 { 64 } else { 32 }
            ));
        }
    };

    Ok(Class {
        layout,
        class64,
        abi,
    })
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    pub class: Class,
    pub bounds: ElfTableBounds,
    pub phoff: u64,
    pub phdr_size: u64,
    pub sections: Option<(u64, usize)>,
    pub shstrndx: u64,
}

impl Class {
    pub(crate) fn header(self, ehdr: &[u8], section0: Option<&[u8]>) -> Result<Header, String> {
        let Self {
            layout, class64, ..
        } = self;
        let w_size = layout.w_size;
        let bounds = table_bounds_from_header(ehdr, section0)?;
        let phoff = word_at(ehdr, layout.o_phoff, w_size).unwrap_or(0);
        let phentsize = half_at(ehdr, layout.o_phentsize).unwrap_or(0);
        let phdr_size = if class64 { 56u64 } else { 32u64 };
        // `object` refuses a nonzero table with a wrong entry size —
        // including a zero size with extended counts naming entries —
        // while an empty table accepts any size. Extended counts that
        // name no section 0 refuse like the contiguous overflow errors.
        if phoff != 0 {
            let e_phnum = half_at(ehdr, layout.o_phnum).unwrap_or(0);
            let raw_phnum = if e_phnum != 0xffff {
                e_phnum
            } else if let Some(zero) = section0 {
                u32::from_le_bytes(
                    zero.get(layout.o_info..layout.o_info + 4)
                        .and_then(|slice| slice.try_into().ok())
                        .unwrap_or([0u8; 4]),
                ) as u64
            } else {
                return Err("program entry size mismatch".into());
            };
            if raw_phnum != 0 && phentsize != phdr_size {
                return Err("program entry size mismatch".into());
            }
        }
        let shoff = word_at(ehdr, layout.o_shoff, w_size).unwrap_or(0);
        if shoff != 0 {
            let shentsize = half_at(ehdr, layout.o_shentsize).unwrap_or(0);
            let shdr_size = if class64 { 64u64 } else { 40u64 };
            let e_shnum = half_at(ehdr, layout.o_shnum).unwrap_or(0);
            let raw_shnum = if e_shnum != 0 {
                e_shnum
            } else if let Some(zero) = section0 {
                word_at(zero, layout.o_size, w_size).unwrap_or(0)
            } else {
                return Err("section entry size mismatch".into());
            };
            if raw_shnum != 0 && shentsize != shdr_size {
                return Err("section entry size mismatch".into());
            }
        }

        Ok(Header {
            class: self,
            bounds,
            phoff,
            phdr_size,
            sections: section_table_range(ehdr, &bounds),
            shstrndx: half_at(ehdr, layout.o_shstrndx).unwrap_or(0),
        })
    }
}

#[derive(Debug)]
pub(crate) struct Programs {
    pub loads: Vec<RangedLoad>,
    pub dynamic_range: Option<(u64, u64)>,
    pub dynamic_count: usize,
    pub interp_range: Option<(u64, u64)>,
    pub executable_ranges: Vec<(u64, u64)>,
    pub file_len: u64,
}

impl Header {
    pub(crate) fn programs(&self, phdrs: &[u8], file_len: u64) -> Result<Programs, String> {
        let phnum = self.bounds.program_entries;
        let phdr_size = self.phdr_size;
        let class64 = self.class.class64;
        let w_size = self.class.layout.w_size;
        let mut loads = Vec::new();
        let mut dynamic_range = None;
        let mut dynamic_vaddr = None;
        let mut dynamic_count = 0;
        let mut interp_ranges = Vec::new();
        for index in 0..phnum {
            let at = (index as usize).saturating_mul(phdr_size as usize);
            let Some(entry) = phdrs.get(at..at + phdr_size as usize) else {
                return Err("program table extends past end of file".into());
            };
            let tag = u32::from_le_bytes(entry[0..4].try_into().unwrap());
            if tag == elf::PT_LOAD {
                let Some(load) = parse_load(entry, class64, w_size) else {
                    return Err("program entry extends past end of file".into());
                };
                loads.push(load);
            } else if tag == elf::PT_DYNAMIC {
                dynamic_count += 1;
                let Some(load) = parse_load(entry, class64, w_size) else {
                    return Err("program entry extends past end of file".into());
                };
                if dynamic_range.is_none() {
                    dynamic_range = Some((load.offset, load.filesz));
                    dynamic_vaddr = Some(load.vaddr);
                }
            } else if tag == elf::PT_INTERP {
                let Some(load) = parse_load(entry, class64, w_size) else {
                    return Err("program entry extends past end of file".into());
                };
                interp_ranges.push((load.offset, load.filesz));
            }
        }
        if interp_ranges.len() > 1 {
            return Err("ELF contains more than one PT_INTERP segment".into());
        }
        let interp_range = interp_ranges.first().copied();
        let mut executable_ranges = Vec::new();
        for load in &loads {
            load.vaddr
                .checked_add(load.memsz)
                .ok_or_else(|| "segment virtual-address range overflows u64".to_string())?;
            let end = load
                .offset
                .checked_add(load.filesz)
                .ok_or_else(|| "segment file range overflows u64".to_string())?;
            if end > file_len {
                return Err("segment file range extends past end of file".into());
            }
            if load.flags & elf::PF_X != 0 {
                executable_ranges.push((load.offset, end));
            }
        }
        // The loader reads the dynamic array at `p_vaddr` through the
        // loads, never at `p_offset`: a segment whose address does not
        // land exactly on its file range inside one load names a
        // different array than the fetched bytes. Refuse the fetch so
        // no ranged consumer can certify the decoy view.
        if let (Some((offset, filesz)), Some(vaddr)) = (dynamic_range, dynamic_vaddr)
            && !loader_view(&loads, dynamic_count).dynamic_segment_agrees(vaddr, offset, filesz)
        {
            return Err(
                "the dynamic segment's loader address disagrees with its file range; scattered proof unproven".into(),
            );
        }

        Ok(Programs {
            loads,
            dynamic_range,
            dynamic_count,
            interp_range,
            executable_ranges,
            file_len,
        })
    }

    pub(crate) fn parse_table(&self, table: &[u8]) -> Result<Vec<RangedSection>, String> {
        let mut sections = Vec::new();
        let bounds = self.bounds;
        let class64 = self.class.class64;
        if self.sections.is_some() {
            let shdr_size = if class64 { 64usize } else { 40usize };
            for index in 0..bounds.section_entries {
                let at = (index as usize).saturating_mul(shdr_size);
                let Some(entry) = table.get(at..at + shdr_size) else {
                    return Err("section table extends past end of file".into());
                };
                let Some(section) = parse_section(entry, class64) else {
                    return Err("section entry extends past end of file".into());
                };
                sections.push(section);
            }
        }
        Ok(sections)
    }
}

pub(crate) fn name_section(shstrndx: u64, sections: &[RangedSection]) -> Option<&RangedSection> {
    let index = if shstrndx == 0xffff {
        sections.first()?.link as usize
    } else {
        shstrndx as usize
    };
    (index != 0).then(|| sections.get(index)).flatten()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Dynsym,
    Dynstr,
    Symtab,
    Strings,
    Names,
    Dynamic,
    Interpreter,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Span {
    pub offset: u64,
    pub size: u64,
    pub cap: u64,
}

#[derive(Debug)]
pub(crate) struct Tables {
    pub header: Header,
    pub programs: Programs,
    pub sections: Vec<RangedSection>,
    pieces: Vec<(Vec<u8>, (u64, u64), RangedTable)>,
}

impl Tables {
    pub(crate) fn new(header: Header, programs: Programs, sections: Vec<RangedSection>) -> Self {
        Self {
            header,
            programs,
            sections,
            pieces: Vec::new(),
        }
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.programs.loads.capacity() * size_of::<RangedLoad>()
            + self.programs.executable_ranges.capacity() * size_of::<(u64, u64)>()
            + self.sections.capacity() * size_of::<RangedSection>()
            + self.pieces.capacity() * size_of::<(Vec<u8>, (u64, u64), RangedTable)>()
            + self
                .pieces
                .iter()
                .map(|(bytes, ..)| bytes.capacity())
                .sum::<usize>()
    }

    fn span(&self, part: Part) -> Result<Option<(u64, u64)>, String> {
        let sections = &self.sections;
        let of_type = |ty| sections.iter().find(|s| s.section_type == ty);
        let dynamic = matches!(part, Part::Dynsym | Part::Dynstr);
        let stride = if self.header.class.class64 { 24 } else { 16 };
        Ok(match part {
            Part::Dynsym | Part::Dynstr | Part::Symtab | Part::Strings => {
                let Some(section) = of_type(if dynamic {
                    elf::SHT_DYNSYM
                } else {
                    elf::SHT_SYMTAB
                }) else {
                    return Ok(None);
                };
                let name = if dynamic { "dynamic symbol" } else { "symbol" };
                if matches!(part, Part::Dynsym | Part::Symtab) {
                    if section.entry_size != 0 && section.entry_size != stride {
                        return Err(format!("{name} entry size mismatch"));
                    }
                    Some((section.offset, section.size))
                } else if section.link == 0 {
                    Some((0, 0))
                } else {
                    let linked = sections
                        .get(section.link as usize)
                        .ok_or_else(|| format!("{name} table links no string table"))?;
                    Some((linked.offset, linked.size))
                }
            }
            Part::Names => name_section(self.header.shstrndx, sections)
                .filter(|section| section.section_type != elf::SHT_NOBITS)
                .map(|section| (section.offset, section.size)),
            Part::Dynamic => self.programs.dynamic_range,
            Part::Interpreter => {
                if let Some((_, len)) = self.programs.interp_range
                    && (len == 0 || len > MAX_INTERPRETER_BYTES as u64)
                {
                    return Err(format!(
                        "PT_INTERP length {len} is outside 1..={MAX_INTERPRETER_BYTES}"
                    ));
                }
                self.programs.interp_range
            }
        })
    }

    pub(crate) fn next(&mut self) -> Result<Option<(Part, Span)>, String> {
        use Part::{Dynamic, Dynstr, Dynsym, Interpreter, Names, Strings, Symtab};
        while let Some(&part) =
            [Dynsym, Dynstr, Symtab, Strings, Names, Dynamic, Interpreter].get(self.pieces.len())
        {
            let span = self.span(part)?;
            if let Some((offset, size)) = span {
                if part == Names && offset.checked_add(size).is_none() {
                    self.pieces
                        .push((Vec::new(), (offset, size), RangedTable::Truncated));
                    continue;
                }
                let cap = match part {
                    Dynamic => RANGED_DYNAMIC_BYTES,
                    Interpreter => size,
                    _ => RANGED_SYMBOL_SPAN_BYTES,
                };
                return Ok(Some((part, Span { offset, size, cap })));
            }
            // An invalid name index with sections present declines to
            // the contiguous parser. A NOBITS table has no data.
            let state = if part == Names
                && !self.sections.is_empty()
                && name_section(self.header.shstrndx, &self.sections).is_none()
            {
                RangedTable::Truncated
            } else {
                RangedTable::Absent
            };
            self.pieces.push((Vec::new(), (0, 0), state));
        }
        Ok(None)
    }

    pub(crate) fn push(&mut self, span: Span, bytes: Vec<u8>) {
        let table = if bytes.len() as u64 == span.size {
            RangedTable::Complete
        } else {
            RangedTable::Truncated
        };
        self.pieces.push((bytes, (span.offset, span.size), table));
    }

    pub(crate) fn finish(self) -> Result<RangedElf, String> {
        let [
            (dynsym, dynsym_span, dynsym_table),
            (dynstr, dynstr_span, dynstr_table),
            (symtab, symtab_span, symtab_table),
            (symtab_strtab, symtab_strtab_span, symtab_strtab_table),
            (shstrtab, _, shstrtab_table),
            (dynamic_bytes, (_, dynamic_len), dynamic_table),
            (interp, _, _),
        ] = self
            .pieces
            .try_into()
            .map_err(|_| "incomplete ELF tables")?;
        let sections = self.sections;
        let Header {
            class:
                Class {
                    class64,
                    abi,
                    layout,
                },
            phoff,
            phdr_size,
            bounds,
            ..
        } = self.header;
        let phnum = bounds.program_entries;
        let Programs {
            loads,
            dynamic_range,
            dynamic_count,
            executable_ranges,
            file_len,
            ..
        } = self.programs;
        let dynamic_short = dynamic_range.is_some()
            && dynamic_len <= RANGED_DYNAMIC_BYTES
            && (dynamic_bytes.len() as u64) < dynamic_len;
        // Short of a span with a matching pin claimed bytes past EOF —
        // corruption, exactly as the contiguous parse refuses
        // out-of-range tables. Over-cap spans stay truncated (doubt).
        for (bytes, (_, want)) in [
            (&dynsym, dynsym_span),
            (&dynstr, dynstr_span),
            (&symtab, symtab_span),
            (&symtab_strtab, symtab_strtab_span),
        ] {
            if (bytes.len() as u64) < want.min(RANGED_SYMBOL_SPAN_BYTES) {
                return Err("symbol table extends past end of file".into());
            }
        }
        if dynamic_short {
            return Err("dynamic segment extends past end of file".into());
        }
        Ok(RangedElf {
            class64,
            abi,
            loads,
            dynamic_count,
            sections,
            dynamic_bytes,
            has_dynamic_segment: dynamic_range.is_some(),
            dynamic_table,
            dynsym,
            dynsym_span,
            dynsym_table,
            dynstr,
            dynstr_span,
            dynstr_table,
            symtab,
            symtab_table,
            symtab_strtab,
            symtab_strtab_table,
            interp,
            executable_ranges,
            shstrtab,
            shstrtab_table,
            ehdr_len: layout.ehdr as u64,
            phoff,
            phdr_bytes: phnum.saturating_mul(phdr_size),
            phnum,
            file_len,
        })
    }
}
