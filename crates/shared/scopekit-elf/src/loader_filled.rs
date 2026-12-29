//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which words of a mapped file the dynamic loader fills in, and whether a
//! copy of them read from a process already holds the loader's values. Until
//! it does, the words are link-time numbers: they name nothing in the
//! process, but can look like addresses of whatever is mapped there. Most of
//! the loader's values follow from the file and the load address, so a copy
//! read too early can be completed instead of read again.
//!
//! Every word is judged by itself. A copy is not taken at one moment, so what
//! one word says about the loader's progress tells nothing about another.

use crate::ElfAbi;
use crate::loader_view::{LoadSegment, LoaderView};
use crate::processor::processor;
use crate::work::{Spent, Work};
use object::elf;
use std::collections::BTreeMap;
use std::ops::Range;
use std::os::unix::fs::FileExt as _;

/// Mozilla's builds keep compact relocations under the standard tags with this
/// bit. The loader passes them over: the library's own start code fills the
/// words in, after the loader has reported the file as loaded.
const OWN_START_CODE_TAG: u64 = 0x0800_0000;
/// Bound on the program-header table and on the dynamic array.
const MAX_HEADER_TABLE_BYTES: u64 = 1024 * 1024;
/// Bound on one relocation table: real ones stay below 16 MiB.
const MAX_RELOCATION_BYTES: u64 = 64 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
/// Bound on the loaded segments: real files have about ten.
const MAX_LOADS: usize = 64;
/// Bound on the relocations matched against spans, one step for each pair.
/// The compact form tells 63 relocations in eight bytes, so a table's size
/// alone bounds little. A Chromium executable has 1.1 million relocations.
const MAX_STEPS: u64 = 32 * 1024 * 1024;
/// The bounds for a file that no process has loaded: anybody can put one
/// there. A step takes about 60 ns.
const FILE_STEPS: u64 = 4 * 1024 * 1024;
const FILE_WORDS: usize = 1024 * 1024;
const FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Why the loader's work on a file could not be told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderFilledError {
    /// The file has no readable relocations, or the caller stopped the read.
    Unreadable(String),
    /// The file asks for more work than any real one: nothing is known of the
    /// words its loader fills in.
    TooMuchWork,
}

impl From<Spent> for LoaderFilledError {
    fn from(_: Spent) -> Self {
        Self::TooMuchWork
    }
}

impl From<String> for LoaderFilledError {
    fn from(reason: String) -> Self {
        Self::Unreadable(reason)
    }
}

impl From<&str> for LoaderFilledError {
    fn from(reason: &str) -> Self {
        Self::Unreadable(reason.into())
    }
}

/// One mapping of the file in the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMapping {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
}

impl FileMapping {
    fn offset_of(&self, address: u64) -> Option<u64> {
        (self.start..self.end)
            .contains(&address)
            .then(|| self.offset + (address - self.start))
    }
}

/// What the loader writes into one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fill {
    /// The load address plus this link-time address, or plus the word's own
    /// link-time number.
    Relative(Option<u64>),
    /// Another value, which only the loader knows: the address of the symbol
    /// with this number (0: none), an indirect function's result.
    Resolved(u64),
    /// The address of the symbol with this number, plus this addend or the
    /// word's own link-time number.
    Symbol(u64, Option<u64>),
    /// Nothing when the symbol is absent: a weak reference may stay zero.
    Optional,
    /// The address of a function that another file has to define.
    FunctionElsewhere,
    /// The address of something that is no function in another file.
    DataElsewhere,
}

/// Who knows the value that the loader writes into a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilledBy {
    /// It follows from this file and its load address.
    TheFile,
    /// It is the address of a function in another file, which this one names.
    AnotherFile,
    /// It is an address in the data of another file.
    DataOfAnotherFile,
    /// Nobody before the loader has run.
    TheLoaderAlone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FilledWord {
    index: usize,
    /// The word in the file.
    raw: u64,
    fill: Fill,
}

/// The part of a span that one segment's file bytes stand behind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Piece {
    first: usize,
    count: usize,
    vaddr: u64,
    offset: u64,
}

/// The words of one span of a process's memory that the loader fills in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaderFilledSpan {
    width: usize,
    /// Load address minus link-time address. `None` when the process does not
    /// map the file the way a loader does: then no value can be told.
    bias: Option<u64>,
    pieces: Vec<Piece>,
    /// The words that belong to a segment, zero fill included. The rest of a
    /// page shows neighbouring file bytes that nothing uses.
    inside: Vec<Range<usize>>,
    /// In order of their index.
    filled: Vec<FilledWord>,
}

impl LoaderFilledSpan {
    /// Completes `memory`, the span's words: every word that still holds its
    /// link-time number and whose loaded value follows from the file gets that
    /// value. Returns how many words changed.
    pub fn complete(&self, memory: &mut [u64]) -> usize {
        let mut changed = 0;
        for word in &self.filled {
            if let Some(now) = memory.get_mut(word.index)
                && let Some(loaded) = self.loaded(word)
                && *now == word.raw
                && *now != loaded
            {
                *now = loaded;
                changed += 1;
            }
        }
        changed
    }

    fn loaded(&self, word: &FilledWord) -> Option<u64> {
        match word.fill {
            Fill::Relative(target) => Some(truncate(
                self.bias?.wrapping_add(target.unwrap_or(word.raw)),
                self.width,
            )),
            _ => None,
        }
    }

    /// Whether one of the words `range` of `memory`, the span's words, still
    /// holds a link-time number that the loader replaces. A word the program
    /// changed later holds neither number and does not count.
    pub fn unfinished(&self, range: Range<usize>, memory: &[u64]) -> bool {
        let first = self.filled.partition_point(|word| word.index < range.start);
        (self.filled[first..].iter())
            .take_while(|word| word.index < range.end)
            .any(|word| {
                memory.get(word.index) == Some(&word.raw)
                    && match word.fill {
                        Fill::Relative(_) => self.loaded(word) != Some(word.raw),
                        Fill::Resolved(_)
                        | Fill::Symbol(..)
                        | Fill::FunctionElsewhere
                        | Fill::DataElsewhere => true,
                        Fill::Optional => word.raw != 0,
                    }
            })
    }

    /// The same for the words `words` of the span alone.
    pub fn part(&self, words: Range<usize>) -> Self {
        let first = self.filled.partition_point(|word| word.index < words.start);
        let filled = (self.filled[first..].iter())
            .take_while(|word| word.index < words.end)
            .map(|word| FilledWord {
                index: word.index - words.start,
                ..*word
            });
        let inside = (self.inside.iter()).map(|inside| {
            let start = inside.start.max(words.start) - words.start;
            start..inside.end.min(words.end).saturating_sub(words.start)
        });
        Self {
            width: self.width,
            bias: self.bias,
            pieces: Vec::new(),
            inside: inside.filter(|inside| !inside.is_empty()).collect(),
            filled: filled.collect(),
        }
    }

    /// Who knows the value of the word `index` of the span. `None` for a word
    /// that keeps what the file holds.
    pub fn filled_by(&self, index: usize) -> Option<FilledBy> {
        let at = self.filled.binary_search_by_key(&index, |word| word.index);
        let word = &self.filled[at.ok()?];
        match word.fill {
            Fill::Optional => None,
            Fill::FunctionElsewhere => Some(FilledBy::AnotherFile),
            Fill::DataElsewhere => Some(FilledBy::DataOfAnotherFile),
            _ if self.loaded(word).is_some() => Some(FilledBy::TheFile),
            _ => Some(FilledBy::TheLoaderAlone),
        }
    }

    /// How many words of the span the loader fills in.
    pub fn filled_words(&self) -> usize {
        self.filled.len()
    }

    /// Clears the words that belong to no segment. Where a page holds the end
    /// of one segment and the start of the next, both segments' mappings show
    /// both, and one of the two copies is dead: neither the loader nor the
    /// program ever uses it, and it keeps its link-time numbers.
    pub fn clear_dead(&self, memory: &mut [u64]) {
        if self.bias.is_some() {
            for (index, word) in memory.iter_mut().enumerate() {
                if !self.inside.iter().any(|inside| inside.contains(&index)) {
                    *word = 0;
                }
            }
        }
    }

    fn index_of(&self, vaddr: u64) -> Option<usize> {
        self.pieces.iter().find_map(|piece| {
            let distance = vaddr.checked_sub(piece.vaddr)?;
            let index = usize::try_from(distance / self.width as u64).ok()?;
            (distance.is_multiple_of(self.width as u64) && index < piece.count)
                .then_some(piece.first + index)
        })
    }

    fn fill(&mut self, vaddr: u64, fill: Fill) {
        if let Some(index) = self.index_of(vaddr) {
            // A file can name one word any number of times.
            let words: usize = self.pieces.iter().map(|piece| piece.count).sum();
            if self.filled.len() >= 2 * words {
                self.compact();
            }
            self.filled.push(FilledWord {
                index,
                raw: 0,
                fill,
            });
        }
    }

    /// Orders the words and keeps one relocation of each: the loader applies
    /// them in turn, so the last one stays.
    fn compact(&mut self) {
        self.filled.sort_by_key(|word| word.index);
        self.filled.dedup_by(|later, kept| {
            let same = later.index == kept.index;
            if same {
                *kept = *later;
            }
            same
        });
    }

    fn file_offset(&self, index: usize) -> Option<u64> {
        let piece = (self.pieces.iter())
            .find(|piece| (piece.first..piece.first + piece.count).contains(&index))?;
        Some(piece.offset + ((index - piece.first) * self.width) as u64)
    }
}

fn truncate(value: u64, width: usize) -> u64 {
    if width == 4 {
        value & u64::from(u32::MAX)
    } else {
        value
    }
}

/// The load address (minus the link-time one) under which `address` belongs to
/// a load of the file: every segment must then be mapped where it says. A
/// guess from one mapping alone can be a page off, as two segments' mappings
/// often hold the same file page.
fn load_bias(loads: &[LoadSegment], mappings: &[FileMapping], address: u64) -> Option<u64> {
    let offset = (mappings.iter()).find_map(|mapping| mapping.offset_of(address))?;
    let backed = || loads.iter().filter(|load| load.filesz > 0);
    backed()
        .map(|load| {
            (address.wrapping_sub(offset)).wrapping_sub(load.vaddr.wrapping_sub(load.offset))
        })
        .find(|bias| {
            backed().all(|load| {
                let start = bias.wrapping_add(load.vaddr);
                (mappings.iter()).any(|mapping| mapping.offset_of(start) == Some(load.offset))
            })
        })
}

/// Reads the loader-filled words of the spans `[address, address + length)`
/// that the process maps from `file` by `mappings`, with one read of the
/// file's relocation tables for all of them. Every moved byte is reported to
/// `charge`, which stops the read by an error. The relocation tables come from
/// the dynamic array, as the loader finds them, never from section headers.
pub fn read_loader_filled(
    file: &std::fs::File,
    mappings: &[FileMapping],
    spans: &[(u64, u64)],
    charge: &mut dyn FnMut(u64) -> Result<(), String>,
) -> Result<Vec<LoaderFilledSpan>, LoaderFilledError> {
    let limits = Limits {
        steps: MAX_STEPS,
        words: usize::MAX,
    };
    read_filled(file, mappings, spans, charge, limits, false)
}

/// The same for a file that no process has loaded, as if one had mapped it by
/// `mappings`. The address of a symbol that the file defines itself is filled
/// in too: only a library loaded before with the same symbol could change it.
/// All the work together is bounded.
pub fn read_file_filled(
    file: &std::fs::File,
    mappings: &[FileMapping],
    spans: &[(u64, u64)],
) -> Result<Vec<LoaderFilledSpan>, LoaderFilledError> {
    let bytes = Work::new(FILE_BYTES);
    let mut charge = |read| bytes.spend(read).map_err(|Spent| String::new());
    let limits = Limits {
        steps: FILE_STEPS,
        words: FILE_WORDS,
    };
    let filled = read_filled(file, mappings, spans, &mut charge, limits, true);
    bytes.check()?;
    filled
}

struct Limits {
    /// Relocations matched against spans.
    steps: u64,
    /// Words kept over all spans.
    words: usize,
}

fn read_filled(
    file: &std::fs::File,
    mappings: &[FileMapping],
    spans: &[(u64, u64)],
    charge: &mut dyn FnMut(u64) -> Result<(), String>,
    limits: Limits,
    own_symbols: bool,
) -> Result<Vec<LoaderFilledSpan>, LoaderFilledError> {
    let mut reader = Reader { file, charge };
    let header = reader.header()?;
    let width = header.width;
    let view = LoaderView::new(header.loads.clone()).dynamic_segments(header.dynamics.len());
    if !view.is_plain() {
        return Err("the file's segments have no plain loader layout".into());
    }
    if header.loads.len() > MAX_LOADS {
        return Err(LoaderFilledError::TooMuchWork);
    }
    let mut spans: Vec<_> = (spans.iter())
        .map(|(address, len)| span_at(&header.loads, mappings, *address, *len, width))
        .collect();
    let Some(&(dynamic_at, dynamic_len)) = header.dynamics.first() else {
        return Ok(spans);
    };
    let tags = reader.dynamic(dynamic_at, dynamic_len, width)?;
    let table = |at: u64, size: u64| -> Result<Option<(u64, u64)>, LoaderFilledError> {
        let (Some(&at), Some(&size)) = (tags.get(&at), tags.get(&size)) else {
            return Ok(None);
        };
        if size == 0 {
            return Ok(None);
        }
        if size > MAX_RELOCATION_BYTES {
            return Err(LoaderFilledError::TooMuchWork);
        }
        view.file_offset(at, size)
            .map(|at| Some((at, size)))
            .ok_or_else(|| "a relocation table is in no loaded segment".into())
    };
    let (dt_rela, dt_relasz) = (elf::DT_RELA as u64, elf::DT_RELASZ as u64);
    let (dt_rel, dt_relsz) = (elf::DT_REL as u64, elf::DT_RELSZ as u64);
    let (dt_relr, dt_relrsz) = (elf::DT_RELR as u64, elf::DT_RELRSZ as u64);
    let steps = Work::new(limits.steps);
    let mut kept = 0;
    let mut fill = |vaddr, fill| {
        steps.spend(spans.len().max(1) as u64)?;
        for span in spans.iter_mut() {
            let before = span.filled.len();
            span.fill(vaddr, fill);
            kept = kept - before + span.filled.len();
        }
        if kept > limits.words {
            return Err(LoaderFilledError::TooMuchWork);
        }
        Ok(())
    };
    for own in [0, OWN_START_CODE_TAG] {
        if let Some((at, size)) = table(dt_relr | own, dt_relrsz | own)? {
            reader.relr(at, size, width, &mut fill)?;
        }
    }
    if let Some((at, size)) = table(dt_rela, dt_relasz)? {
        reader.entries(at, size, width, true, header.machine, &mut fill)?;
    }
    if let Some((at, size)) = table(dt_rel, dt_relsz)? {
        reader.entries(at, size, width, false, header.machine, &mut fill)?;
    }
    for span in &mut spans {
        span.compact();
        // A file can name one word a million times.
        span.filled.shrink_to_fit();
        reader.raw_words(span)?;
    }
    if let Some(&symtab) = tags.get(&(elf::DT_SYMTAB as u64)) {
        reader.symbols(&view, symtab, width, own_symbols, &mut spans);
    }
    Ok(spans)
}

/// The loaded segments of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSegments {
    pub abi: ElfAbi,
    /// Each with whether it is writable.
    pub loads: Vec<(LoadSegment, bool)>,
}

/// Reads which segments of `file` a loader maps, for the kind of file that
/// [`read_loader_filled`] can tell the words of.
pub fn read_loaded_segments(file: &std::fs::File) -> Result<LoadedSegments, String> {
    let mut reader = Reader {
        file,
        charge: &mut |_| Ok(()),
    };
    let header = reader.header()?;
    if header.loads.len() > MAX_LOADS {
        return Err("the file has too many loaded segments".into());
    }
    let view = LoaderView::new(header.loads.clone()).dynamic_segments(header.dynamics.len());
    if !view.is_plain() {
        return Err("the file's segments have no plain loader layout".into());
    }
    let abi = if header.width == 4 {
        ElfAbi::Ilp32
    } else {
        ElfAbi::Lp64
    };
    let loads = header.loads.into_iter().zip(header.writable).collect();
    Ok(LoadedSegments { abi, loads })
}

/// The file's dynamic array as the loader finds it: the last value of each
/// tag, empty for a file without one.
pub(crate) fn dynamic_tags(file: &std::fs::File) -> Result<BTreeMap<u64, u64>, String> {
    let mut reader = Reader {
        file,
        charge: &mut |_| Ok(()),
    };
    let header = reader.header()?;
    match header.dynamics.first() {
        Some(&(at, len)) => reader.dynamic(at, len, header.width),
        None => Ok(BTreeMap::new()),
    }
}

/// Which segment stands behind each word of `[address, address + len)`.
fn span_at(
    loads: &[LoadSegment],
    mappings: &[FileMapping],
    address: u64,
    len: u64,
    width: usize,
) -> LoaderFilledSpan {
    let bias = load_bias(loads, mappings, address);
    // Without a load address the words are matched by their place in the file.
    let offset = (mappings.iter()).find_map(|mapping| mapping.offset_of(address));
    let words = |start: u64, end: u64, base: u64| {
        let from = start.max(base);
        let first = (from - base).div_ceil(width as u64);
        let last = end.min(base + len).saturating_sub(base) / width as u64;
        first as usize..last.max(first) as usize
    };
    let mut span = LoaderFilledSpan {
        width,
        bias,
        pieces: Vec::new(),
        inside: Vec::new(),
        filled: Vec::new(),
    };
    for load in loads {
        let backed = load.filesz.min(load.memsz);
        let range = match (bias, offset) {
            (Some(bias), _) => {
                let base = address.wrapping_sub(bias);
                let inside = words(load.vaddr, load.vaddr + load.memsz, base);
                if !inside.is_empty() {
                    span.inside.push(inside);
                }
                (load.vaddr, base)
            }
            (None, Some(offset)) => (load.offset, offset),
            (None, None) => continue,
        };
        let (start, base) = range;
        let range = words(start, start + backed, base);
        if !range.is_empty() {
            let skipped = base + (range.start * width) as u64 - start;
            span.pieces.push(Piece {
                first: range.start,
                count: range.len(),
                vaddr: load.vaddr + skipped,
                offset: load.offset + skipped,
            });
        }
    }
    span
}

pub(crate) struct Header {
    pub(crate) width: usize,
    machine: u16,
    pub(crate) loads: Vec<LoadSegment>,
    /// For each of `loads`.
    writable: Vec<bool>,
    /// The file range of each `PT_DYNAMIC`.
    pub(crate) dynamics: Vec<(u64, u64)>,
    /// Where the first of them is loaded.
    pub(crate) dynamic_vaddr: Option<u64>,
}

pub(crate) struct Reader<'a> {
    pub(crate) file: &'a std::fs::File,
    /// Told of every byte, for an exact read before it is made.
    pub(crate) charge: &'a mut dyn FnMut(u64) -> Result<(), String>,
}

impl Reader<'_> {
    pub(crate) fn bytes(&mut self, at: u64, len: usize) -> Result<Vec<u8>, String> {
        (self.charge)(len as u64)?;
        let mut bytes = vec![0u8; len];
        self.file
            .read_exact_at(&mut bytes, at)
            .map_err(|error| format!("reading the file's relocations failed: {error}"))?;
        Ok(bytes)
    }

    /// At most `len` bytes: fewer where the file ends.
    fn up_to(&mut self, at: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0u8; len];
        let mut read = 0;
        while read < len {
            match self.file.read_at(&mut bytes[read..], at + read as u64) {
                Ok(0) => break,
                Ok(more) => read += more,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("reading the file failed: {error}")),
            }
        }
        bytes.truncate(read);
        (self.charge)(read as u64)?;
        Ok(bytes)
    }

    fn words(&mut self, at: u64, count: usize, width: usize) -> Result<Vec<u64>, String> {
        let bytes = self.bytes(at, count * width)?;
        Ok(bytes.chunks_exact(width).map(word).collect())
    }

    pub(crate) fn header(&mut self) -> Result<Header, String> {
        // One read for both classes: the program headers follow it.
        let header = self.bytes(0, 64)?;
        let abi = match (&header[..4], header[4], header[5]) {
            (b"\x7fELF", 1, 1) => ElfAbi::Ilp32,
            (b"\x7fELF", 2, 1) => ElfAbi::Lp64,
            _ => return Err("not a little-endian ELF file".into()),
        };
        let (width, entry_len) = match abi {
            ElfAbi::Ilp32 => (4, 32),
            ElfAbi::Lp64 => (8, 56),
        };
        let half = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
        let (phoff, entry_at) = match abi {
            ElfAbi::Ilp32 => (word(&header[28..32]), 42),
            ElfAbi::Lp64 => (word(&header[32..40]), 54),
        };
        let count = half(entry_at + 2);
        if count != 0 && usize::from(half(entry_at)) != entry_len || count == u16::MAX {
            return Err("the program headers have no usual layout".into());
        }
        let table = self.bytes(phoff, usize::from(count) * entry_len)?;
        let mut loads = Vec::new();
        let mut writable = Vec::new();
        let mut dynamics = Vec::new();
        let mut dynamic_vaddr = None;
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
                elf::PT_LOAD => {
                    loads.push(LoadSegment {
                        vaddr,
                        offset,
                        filesz,
                        memsz,
                        executable: flags as u32 & elf::PF_X != 0,
                    });
                    writable.push(flags as u32 & elf::PF_W != 0);
                }
                elf::PT_DYNAMIC => {
                    dynamics.push((offset, filesz));
                    dynamic_vaddr.get_or_insert(vaddr);
                }
                _ => {}
            }
        }
        Ok(Header {
            width,
            machine: half(18),
            loads,
            writable,
            dynamics,
            dynamic_vaddr,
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
        mut each: impl FnMut(&[u8]) -> Result<(), LoaderFilledError>,
    ) -> Result<(), LoaderFilledError> {
        let step = CHUNK_BYTES - CHUNK_BYTES % entry_len;
        let len = len - len % entry_len as u64;
        let mut done = 0;
        while done < len {
            let take = (len - done).min(step as u64) as usize;
            let bytes = self.bytes(at + done, take)?;
            bytes.chunks_exact(entry_len).try_for_each(&mut each)?;
            done += take as u64;
        }
        Ok(())
    }

    fn entries(
        &mut self,
        at: u64,
        len: u64,
        width: usize,
        with_addend: bool,
        machine: u16,
        fill: &mut dyn FnMut(u64, Fill) -> Result<(), LoaderFilledError>,
    ) -> Result<(), LoaderFilledError> {
        let entry_len = width * if with_addend { 3 } else { 2 };
        self.table(at, len, entry_len, |entry| {
            let info = word(&entry[width..width * 2]);
            let (symbol, kind) = if width == 4 {
                (info >> 8, (info & 0xff) as u32)
            } else {
                (info >> 32, info as u32)
            };
            let addend = || with_addend.then(|| word(&entry[width * 2..]));
            let what = match relocation_kind(machine, kind) {
                Kind::Ignored => return Ok(()),
                Kind::Relative => Fill::Relative(addend()),
                Kind::Symbol if symbol != 0 => Fill::Symbol(symbol, addend()),
                Kind::Symbol => Fill::Resolved(0),
                Kind::Resolved => Fill::Resolved(symbol),
            };
            fill(word(&entry[..width]), what)
        })
    }

    /// The compact relative table: an even word is an address, an odd one a
    /// bitmap over the words after the last address. Addends are in place.
    fn relr(
        &mut self,
        at: u64,
        len: u64,
        width: usize,
        fill: &mut dyn FnMut(u64, Fill) -> Result<(), LoaderFilledError>,
    ) -> Result<(), LoaderFilledError> {
        let step = width as u64;
        let mut next = 0u64;
        self.table(at, len, width, |entry| {
            let entry = word(entry);
            if entry & 1 == 0 {
                fill(entry, Fill::Relative(None))?;
                next = entry.wrapping_add(step);
                return Ok(());
            }
            let mut bits = entry >> 1;
            let mut address = next;
            while bits != 0 {
                if bits & 1 != 0 {
                    fill(address, Fill::Relative(None))?;
                }
                bits >>= 1;
                address = address.wrapping_add(step);
            }
            next = next.wrapping_add(step * (step * 8 - 1));
            Ok(())
        })
    }

    /// Fills in what the file holds in each of the span's words.
    fn raw_words(&mut self, span: &mut LoaderFilledSpan) -> Result<(), String> {
        let mut chunk = Chunk::default();
        for at in 0..span.filled.len() {
            let index = span.filled[at].index;
            let Some(offset) = span.file_offset(index) else {
                continue;
            };
            span.filled[at].raw = word(chunk.get(self, offset, span.width)?);
        }
        Ok(())
    }

    /// Looks up the symbols of the words. A weak reference to something no
    /// loaded file defines may stay zero. With `own`, a symbol that the file
    /// defines itself gives its word an address.
    fn symbols(
        &mut self,
        view: &LoaderView,
        symtab: u64,
        width: usize,
        own: bool,
        spans: &mut [LoaderFilledSpan],
    ) {
        let (len, value_at, info_at, section_at) = if width == 4 {
            (16, 4, 12, 14)
        } else {
            (24, 8, 4, 6)
        };
        let mut open: Vec<_> = (spans.iter_mut())
            .flat_map(|span| &mut span.filled)
            .filter_map(|word| match word.fill {
                Fill::Symbol(symbol, _) if own || word.raw == 0 => Some((symbol, word)),
                Fill::Resolved(symbol) if symbol != 0 && word.raw == 0 => Some((symbol, word)),
                _ => None,
            })
            .collect();
        open.sort_by_key(|(symbol, _)| *symbol);
        let mut chunk = Chunk::default();
        for (symbol, filled) in open {
            let at = (symbol.checked_mul(len)).and_then(|at| symtab.checked_add(at));
            let Some(offset) = at.and_then(|at| view.file_offset(at, len)) else {
                continue;
            };
            let Ok(entry) = chunk.get(self, offset, len as usize) else {
                return;
            };
            let undefined = entry[section_at] == 0 && entry[section_at + 1] == 0;
            if undefined {
                if entry[info_at] >> 4 == elf::STB_WEAK && filled.raw == 0 {
                    filled.fill = Fill::Optional;
                } else if let Fill::Symbol(_, addend) = filled.fill
                    && own
                {
                    // The linker copies the type from the other library. When
                    // it did not have that library, there is none.
                    let function = matches!(
                        entry[info_at] & 15,
                        elf::STT_NOTYPE | elf::STT_FUNC | elf::STT_GNU_IFUNC
                    );
                    if !function {
                        filled.fill = Fill::DataElsewhere;
                    } else if addend.unwrap_or(filled.raw) == 0 {
                        filled.fill = Fill::FunctionElsewhere;
                    }
                }
            } else if let Fill::Symbol(_, addend) = filled.fill
                && own
                && matches!(
                    entry[info_at] & 15,
                    elf::STT_NOTYPE | elf::STT_OBJECT | elf::STT_FUNC
                )
            {
                let value = word(&entry[value_at..value_at + width]);
                let target = value.wrapping_add(addend.unwrap_or(filled.raw));
                filled.fill = Fill::Relative(Some(target));
            }
        }
    }
}

/// The part of the file read last, for reads that go forward in small steps.
#[derive(Default)]
struct Chunk {
    offset: u64,
    bytes: Vec<u8>,
}

impl Chunk {
    fn get(&mut self, reader: &mut Reader<'_>, at: u64, len: usize) -> Result<&[u8], String> {
        let held = |chunk: &Self| {
            let from = usize::try_from(at.checked_sub(chunk.offset)?).ok()?;
            (from.checked_add(len)? <= chunk.bytes.len()).then_some(from)
        };
        let from = match held(self) {
            Some(from) => from,
            None => {
                self.bytes = reader.up_to(at, CHUNK_BYTES)?;
                self.offset = at;
                held(self).ok_or("the file ends inside a word")?
            }
        };
        Ok(&self.bytes[from..from + len])
    }
}

enum Kind {
    Relative,
    /// The address of a symbol.
    Symbol,
    Resolved,
    /// Lazily bound call slots, copies, thread variables and padding: no word
    /// of a function table.
    Ignored,
}

fn relocation_kind(machine: u16, kind: u32) -> Kind {
    let (symbol, relative, ignored): (&[u32], &[u32], &[u32]) = match processor(machine) {
        Some(known) => (known.symbol, known.relative, known.ignored),
        None => (&[], &[], &[]),
    };
    if kind == 0 || ignored.contains(&kind) {
        Kind::Ignored
    } else if relative.contains(&kind) {
        Kind::Relative
    } else if symbol.contains(&kind) {
        Kind::Symbol
    } else {
        Kind::Resolved
    }
}

/// One little-endian word of four or eight bytes.
pub(crate) fn word(bytes: &[u8]) -> u64 {
    let mut value = [0u8; 8];
    value[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(value)
}

#[cfg(test)]
#[path = "loader_filled_tests.rs"]
mod tests;
