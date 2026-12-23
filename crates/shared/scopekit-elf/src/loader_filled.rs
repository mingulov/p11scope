//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which words of a file span the dynamic loader fills in, and whether a
//! copy of that span read from a process already holds the loader's values.
//! Until it does, the words are link-time numbers: they name nothing in the
//! process, but can look like addresses of whatever is mapped there. Most of
//! the loader's values follow from the file and the load address, so a copy
//! read too early can be completed instead of read again.

use crate::ElfAbi;
use crate::loader_view::{LoadSegment, LoaderView};
use object::elf;
use std::collections::BTreeMap;
use std::ops::Range;
use std::os::unix::fs::FileExt as _;

/// Mozilla's builds keep compact relocations under the standard tags with this
/// bit. The loader passes them over: the library's own start code fills the
/// words in, after the loader has reported the file as loaded.
const OWN_START_CODE_TAG: u64 = 0x0800_0000;
/// The page size a mapping's start is rounded down to.
const PAGE_BYTES: u64 = 4096;
/// Bound on one span.
const MAX_SPAN_BYTES: u64 = 64 * 1024 * 1024;
/// How much of each relocation table's end [`Extent::Ends`] reads.
const END_BYTES: u64 = 4096;
/// Bound on the program-header table and on the dynamic array.
const MAX_HEADER_TABLE_BYTES: u64 = 1024 * 1024;
/// Bound on one relocation table: real ones stay below 16 MiB.
const MAX_RELOCATION_BYTES: u64 = 64 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;

/// What the loader writes into one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fill {
    /// The load address plus this link-time address, or plus the word's own
    /// link-time number.
    Relative(Option<u64>),
    /// Another value, which only the loader knows (a symbol's address, an
    /// indirect function's result).
    Resolved,
    /// Nothing when the symbol is absent: a weak reference may stay zero.
    Optional,
}

/// Which relocations [`read_loader_filled_span`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extent {
    All,
    /// Only each table's last ones. The loader goes through a table in
    /// order, so these tell cheaply whether it has finished.
    Ends,
}

/// The words of one file span as the file holds them, with the ones the
/// loader fills in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaderFilledSpan {
    width: usize,
    /// The span's link-time address.
    vaddr: u64,
    /// The span's words with file bytes behind them.
    count: usize,
    /// The file's own words from the first loader-filled one to the last.
    words: Vec<u64>,
    fills: BTreeMap<usize, Fill>,
}

impl LoaderFilledSpan {
    /// Whether the loader fills in any word of the span.
    pub fn is_empty(&self) -> bool {
        self.fills.is_empty()
    }

    /// Completes `memory`, the span's words read at `address`: every word
    /// that still holds its link-time number and whose loaded value follows
    /// from the file gets that value. Returns how many words changed.
    pub fn complete(&self, memory: &mut [u64], address: u64) -> usize {
        let mut changed = 0;
        for (index, fill) in &self.fills {
            let (Some(now), Some(raw), Fill::Relative(target)) =
                (memory.get_mut(*index), self.raw(*index), fill)
            else {
                continue;
            };
            let loaded = self.loaded(target.unwrap_or(raw), address);
            if *now == raw && raw != loaded {
                *now = loaded;
                changed += 1;
            }
        }
        changed
    }

    fn loaded(&self, target: u64, address: u64) -> u64 {
        truncate(
            address.wrapping_sub(self.vaddr).wrapping_add(target),
            self.width,
        )
    }

    fn raw(&self, index: usize) -> Option<u64> {
        let (first, _) = self.fills.first_key_value()?;
        self.words.get(index.checked_sub(*first)?).copied()
    }

    /// Whether `memory`, the span's words read at `address`, still holds a
    /// link-time number in a word the loader fills in. A word the program
    /// changed later holds neither number and does not count.
    pub fn unfinished_in(&self, memory: &[u64], address: u64) -> bool {
        self.unfinished_among(0..memory.len(), memory, address)
    }

    /// [`Self::unfinished_in`] for the words `range` of the span only.
    pub fn unfinished_among(&self, range: Range<usize>, memory: &[u64], address: u64) -> bool {
        self.fills.range(range).any(|(index, fill)| {
            let (Some(&now), Some(raw)) = (memory.get(*index), self.raw(*index)) else {
                return false;
            };
            now == raw
                && match fill {
                    Fill::Relative(target) => now != self.loaded(target.unwrap_or(raw), address),
                    Fill::Resolved => true,
                    Fill::Optional => now != 0,
                }
        })
    }
}

fn truncate(value: u64, width: usize) -> u64 {
    if width == 4 {
        value & u64::from(u32::MAX)
    } else {
        value
    }
}

/// Reads the loader-filled words of `[offset, offset + len)` of `file`. Every
/// moved byte is reported to `charge`, which stops the read by an error.
/// The relocation tables come from the dynamic array, as the loader finds
/// them, never from section headers.
pub fn read_loader_filled_span(
    file: &std::fs::File,
    offset: u64,
    len: u64,
    extent: Extent,
    charge: &mut dyn FnMut(u64) -> Result<(), String>,
) -> Result<LoaderFilledSpan, String> {
    let mut reader = Reader {
        file,
        charge,
        extent,
    };
    let header = reader.header()?;
    let width = header.width;
    let view = LoaderView::new(header.loads.clone()).dynamic_segments(header.dynamics.len());
    if !view.is_plain() {
        return Err("the file's segments have no plain loader layout".into());
    }
    // A mapping starts at its segment's page, before the segment itself, and
    // that page can also hold the end of the segment before.
    let end = |load: &LoadSegment| load.offset + load.filesz.min(load.memsz);
    let shared = |load: &LoadSegment| {
        let start = offset.max(load.offset & !(PAGE_BYTES - 1));
        end(load)
            .min(offset.saturating_add(len))
            .saturating_sub(start)
    };
    let load = (header.loads.iter())
        .filter(|load| offset >= load.offset & !(PAGE_BYTES - 1) && offset < end(load))
        .max_by_key(|load| shared(load))
        .ok_or("the span is in no loaded segment")?;
    let vaddr = load.vaddr.wrapping_add(offset).wrapping_sub(load.offset);
    let backed = (end(load) - offset).min(len);
    let count = usize::try_from(backed / width as u64).map_err(|_| "the span is too large")?;
    if backed > MAX_SPAN_BYTES {
        return Err("the span is too large".into());
    }
    let mut span = LoaderFilledSpan {
        width,
        vaddr,
        count,
        words: Vec::new(),
        fills: BTreeMap::new(),
    };
    let Some(&(dynamic_at, dynamic_len)) = header.dynamics.first() else {
        return Ok(span);
    };
    let tags = reader.dynamic(dynamic_at, dynamic_len, width)?;
    let table = |at: u64, size: u64| -> Result<Option<(u64, u64)>, String> {
        let (Some(&at), Some(&size)) = (tags.get(&at), tags.get(&size)) else {
            return Ok(None);
        };
        if size == 0 {
            return Ok(None);
        }
        if size > MAX_RELOCATION_BYTES {
            return Err("a relocation table is too large".into());
        }
        view.file_offset(at, size)
            .map(|at| Some((at, size)))
            .ok_or_else(|| "a relocation table is in no loaded segment".into())
    };
    let (dt_rela, dt_relasz) = (elf::DT_RELA as u64, elf::DT_RELASZ as u64);
    let (dt_rel, dt_relsz) = (elf::DT_REL as u64, elf::DT_RELSZ as u64);
    let (dt_relr, dt_relrsz) = (elf::DT_RELR as u64, elf::DT_RELRSZ as u64);
    for own in [0, OWN_START_CODE_TAG] {
        if let Some((at, size)) = table(dt_relr | own, dt_relrsz | own)? {
            reader.relr(at, size, &mut span)?;
        }
    }
    let mut symbols = Vec::new();
    if let Some((at, size)) = table(dt_rela, dt_relasz)? {
        reader.entries(at, size, true, header.machine, &mut span, &mut symbols)?;
    }
    if let Some((at, size)) = table(dt_rel, dt_relsz)? {
        reader.entries(at, size, false, header.machine, &mut span, &mut symbols)?;
    }
    let symtab = tags.get(&(elf::DT_SYMTAB as u64)).copied();
    for (index, symbol) in symbols {
        let optional = symtab.is_some_and(|symtab| {
            reader
                .weak_undefined(&view, symtab, symbol, width)
                .unwrap_or(false)
        });
        if optional {
            span.fills.insert(index, Fill::Optional);
        }
    }
    let ends = (span.fills.first_key_value()).zip(span.fills.last_key_value());
    if let Some(((&first, _), (&last, _))) = ends {
        let at = offset + (first * width) as u64;
        span.words = reader.words(at, last - first + 1, width)?;
    }
    Ok(span)
}

struct Header {
    width: usize,
    machine: u16,
    loads: Vec<LoadSegment>,
    dynamics: Vec<(u64, u64)>,
}

struct Reader<'a> {
    file: &'a std::fs::File,
    charge: &'a mut dyn FnMut(u64) -> Result<(), String>,
    extent: Extent,
}

impl Reader<'_> {
    fn bytes(&mut self, at: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0u8; len];
        self.file
            .read_exact_at(&mut bytes, at)
            .map_err(|error| format!("reading the file's relocations failed: {error}"))?;
        (self.charge)(len as u64)?;
        Ok(bytes)
    }

    fn words(&mut self, at: u64, count: usize, width: usize) -> Result<Vec<u64>, String> {
        let bytes = self.bytes(at, count * width)?;
        Ok(bytes.chunks_exact(width).map(word).collect())
    }

    fn header(&mut self) -> Result<Header, String> {
        let ident = self.bytes(0, 16)?;
        let abi = match (&ident[..4], ident[4], ident[5]) {
            (b"\x7fELF", 1, 1) => ElfAbi::Ilp32,
            (b"\x7fELF", 2, 1) => ElfAbi::Lp64,
            _ => return Err("not a little-endian ELF file".into()),
        };
        let (width, header_len, entry_len) = match abi {
            ElfAbi::Ilp32 => (4, 52, 32),
            ElfAbi::Lp64 => (8, 64, 56),
        };
        let header = self.bytes(0, header_len)?;
        let half = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
        let (phoff, entry_at) = match abi {
            ElfAbi::Ilp32 => (word(&header[28..32]), 42),
            ElfAbi::Lp64 => (word(&header[32..40]), 54),
        };
        let count = half(entry_at + 2);
        if usize::from(half(entry_at)) != entry_len || count == u16::MAX {
            return Err("the program headers have no usual layout".into());
        }
        let table = self.bytes(phoff, usize::from(count) * entry_len)?;
        let mut loads = Vec::new();
        let mut dynamics = Vec::new();
        for entry in table.chunks_exact(entry_len) {
            // Field order differs: p_flags is second in ELF64, seventh in ELF32.
            let field = |at: usize| word(&entry[at..at + width]);
            let (offset, vaddr, filesz, memsz, flags) = match abi {
                ElfAbi::Ilp32 => (
                    field(4),
                    field(8),
                    field(16),
                    field(20),
                    word(&entry[24..28]),
                ),
                ElfAbi::Lp64 => (
                    field(8),
                    field(16),
                    field(32),
                    field(40),
                    word(&entry[4..8]),
                ),
            };
            match word(&entry[..4]) as u32 {
                elf::PT_LOAD => loads.push(LoadSegment {
                    vaddr,
                    offset,
                    filesz,
                    memsz,
                    executable: flags as u32 & elf::PF_X != 0,
                }),
                elf::PT_DYNAMIC => dynamics.push((offset, filesz)),
                _ => {}
            }
        }
        Ok(Header {
            width,
            machine: half(18),
            loads,
            dynamics,
        })
    }

    fn dynamic(&mut self, at: u64, len: u64, width: usize) -> Result<BTreeMap<u64, u64>, String> {
        if len > MAX_HEADER_TABLE_BYTES {
            return Err("the dynamic array is too large".into());
        }
        let words = self.words(at, len as usize / width, width)?;
        let mut tags = BTreeMap::new();
        for [tag, value] in words.as_chunks::<2>().0 {
            if *tag == u64::from(elf::DT_NULL as u32) {
                break;
            }
            tags.insert(*tag, *value);
        }
        Ok(tags)
    }

    /// Walks a table of `len` bytes in whole entries of `entry_len` words.
    fn table(
        &mut self,
        at: u64,
        len: u64,
        entry_len: usize,
        mut each: impl FnMut(&[u8]),
    ) -> Result<(), String> {
        let step = CHUNK_BYTES - CHUNK_BYTES % entry_len;
        let len = len - len % entry_len as u64;
        let mut done = match self.extent {
            Extent::All => 0,
            Extent::Ends => len.saturating_sub(END_BYTES - END_BYTES % entry_len as u64),
        };
        while len - done >= entry_len as u64 {
            let left = len - done;
            let take = left.min(step as u64) as usize;
            let bytes = self.bytes(at + done, take - take % entry_len)?;
            bytes.chunks_exact(entry_len).for_each(&mut each);
            done += bytes.len() as u64;
        }
        Ok(())
    }

    fn entries(
        &mut self,
        at: u64,
        len: u64,
        with_addend: bool,
        machine: u16,
        span: &mut LoaderFilledSpan,
        symbols: &mut Vec<(usize, u64)>,
    ) -> Result<(), String> {
        let width = span.width;
        let entry_len = width * if with_addend { 3 } else { 2 };
        self.table(at, len, entry_len, |entry| {
            let Some(index) = span.index_of(word(&entry[..width])) else {
                return;
            };
            let info = word(&entry[width..width * 2]);
            let (symbol, kind) = if width == 4 {
                (info >> 8, (info & 0xff) as u32)
            } else {
                (info >> 32, info as u32)
            };
            let fill = match relocation_kind(machine, kind) {
                Kind::Ignored => return,
                Kind::Relative => Fill::Relative(with_addend.then(|| word(&entry[width * 2..]))),
                Kind::Resolved => {
                    if symbol != 0 {
                        symbols.push((index, symbol));
                    }
                    Fill::Resolved
                }
            };
            span.fills.insert(index, fill);
        })
    }

    /// The compact relative table: an even word is an address, an odd one a
    /// bitmap over the words after the last address. Addends are in place.
    fn relr(&mut self, at: u64, len: u64, span: &mut LoaderFilledSpan) -> Result<(), String> {
        let width = span.width as u64;
        // A bitmap means nothing before the first address.
        let mut next = None;
        self.table(at, len, span.width, |entry| {
            let entry = word(entry);
            if entry & 1 == 0 {
                span.fill_in_place(entry);
                next = Some(entry.wrapping_add(width));
                return;
            }
            let Some(start) = next else {
                return;
            };
            let mut bits = entry >> 1;
            let mut address = start;
            while bits != 0 {
                if bits & 1 != 0 {
                    span.fill_in_place(address);
                }
                bits >>= 1;
                address = address.wrapping_add(width);
            }
            next = Some(start.wrapping_add(width * (width * 8 - 1)));
        })
    }

    /// Whether a symbol is a weak reference to something defined elsewhere.
    fn weak_undefined(
        &mut self,
        view: &LoaderView,
        symtab: u64,
        symbol: u64,
        width: usize,
    ) -> Option<bool> {
        let (len, info_at, section_at) = if width == 4 { (16, 12, 14) } else { (24, 4, 6) };
        let at = symtab.checked_add(symbol.checked_mul(len)?)?;
        let bytes = self.bytes(view.file_offset(at, len)?, len as usize).ok()?;
        let undefined = bytes[section_at] == 0 && bytes[section_at + 1] == 0;
        Some(undefined && bytes[info_at] >> 4 == elf::STB_WEAK)
    }
}

impl LoaderFilledSpan {
    fn index_of(&self, address: u64) -> Option<usize> {
        let distance = address.checked_sub(self.vaddr)?;
        let index = usize::try_from(distance / self.width as u64).ok()?;
        (distance.is_multiple_of(self.width as u64) && index < self.count).then_some(index)
    }

    fn fill_in_place(&mut self, address: u64) {
        if let Some(index) = self.index_of(address) {
            self.fills.insert(index, Fill::Relative(None));
        }
    }
}

enum Kind {
    Relative,
    Resolved,
    /// Lazily bound call slots, copies and padding: no table word.
    Ignored,
}

fn relocation_kind(machine: u16, kind: u32) -> Kind {
    let (relative, ignored): (&[u32], &[u32]) = match machine {
        elf::EM_X86_64 => (
            &[elf::R_X86_64_RELATIVE, elf::R_X86_64_RELATIVE64],
            &[elf::R_X86_64_JUMP_SLOT, elf::R_X86_64_COPY],
        ),
        elf::EM_386 => (
            &[elf::R_386_RELATIVE],
            &[elf::R_386_JMP_SLOT, elf::R_386_COPY],
        ),
        elf::EM_AARCH64 => (
            &[elf::R_AARCH64_RELATIVE],
            &[elf::R_AARCH64_JUMP_SLOT, elf::R_AARCH64_COPY],
        ),
        _ => (&[], &[]),
    };
    if kind == 0 || ignored.contains(&kind) {
        Kind::Ignored
    } else if relative.contains(&kind) {
        Kind::Relative
    } else {
        Kind::Resolved
    }
}

/// One little-endian word of four or eight bytes.
fn word(bytes: &[u8]) -> u64 {
    let mut value = [0u8; 8];
    value[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(value)
}

#[cfg(test)]
#[path = "loader_filled_tests.rs"]
mod tests;
