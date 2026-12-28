//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The function tables that a provider file holds in its own data. Most of
//! what the loader writes into them follows from the file and the load
//! address. So the file is read as if it were mapped at an address where
//! nothing else is, and the search for tables in a process's memory runs over
//! that. The tables of a tool that ends before its memory can be read are
//! known this way too. It is never the last word: a provider can hand out a
//! table that it makes while it runs, and only a living process shows that.
//!
//! Anybody can put a file there, so the work and the memory for one file are
//! bounded, whatever is in it.

use super::*;
use scopekit_elf::{
    FileMapping, LoadSegment, LoaderFilledError, LoaderFilledSpan, is_program_file,
    read_file_filled, read_loaded_segments,
};

/// Data searched in one step.
const STEP: usize = 1024 * 1024;
/// What is searched of any file. Above that it depends on the bytes the file
/// really holds: one full of holes can claim any length. A file system that
/// packs its files names fewer bytes than there are, so several times as much
/// is searched.
const SEARCHED_OF_ANY_FILE: u64 = 64 * 1024 * 1024;
const SEARCHED_FOR_A_BYTE: u64 = 4;
/// To read what the loader fills in once more is work too, and counts like a
/// search through this many bytes, the most it can cost.
const SECOND_READING: u64 = 16 * 1024 * 1024;
/// Words that a resting search may keep, so that it need not read them again.
const KEPT_WORDS: usize = 16 * 1024;
/// Where the file is taken to be mapped. Its link-time numbers must not fall
/// there, or a word that the loader never fills in could pass for an address.
const PLACES: [(ElfAbi, u64); 4] = [
    (ElfAbi::Lp64, 0x7000_0000_0000),
    (ElfAbi::Lp64, 0x2000_0000_0000),
    (ElfAbi::Ilp32, 0x4000_0000),
    (ElfAbi::Ilp32, 0x9000_0000),
];
/// Stands for the file's path during the search, which copies it into every
/// entry it finds.
const ANY_PATH: &[u8] = b"/file";

/// The mappings a loader would make of the file, and the end of what the file
/// stands behind in each.
fn mappings_of(
    segments: &[(LoadSegment, bool)],
    abi: ElfAbi,
    key: ObjectKey,
) -> Option<Vec<(MapEntry, u64)>> {
    // The loader places segments by whole pages of this kernel.
    let page = scopekit_hostenv::kernel::page_size() as u64;
    let segments = || segments.iter().filter(|(load, _)| load.memsz > 0);
    let low = segments().map(|(load, _)| load.vaddr).min()? & !(page - 1);
    let mut high = low;
    for (load, _) in segments() {
        high = high.max(load.vaddr.checked_add(load.memsz)?);
    }
    let length = high.checked_next_multiple_of(page)? - low;
    let limit = match abi {
        ElfAbi::Lp64 => 1 << 47,
        ElfAbi::Ilp32 => 1 << 32,
    };
    let (_, place) = PLACES.into_iter().find(|(of, place)| {
        let end = place.checked_add(length).filter(|end| *end <= limit);
        *of == abi && end.is_some_and(|end| high <= *place || low >= end)
    })?;
    segments()
        .filter(|(load, _)| load.filesz > 0)
        .map(|(load, writable)| {
            let skew = load.vaddr % page;
            let start = place + (load.vaddr - skew - low);
            let backed_end = start + skew + load.filesz.min(load.memsz);
            let entry = MapEntry {
                start,
                end: backed_end.next_multiple_of(page),
                file_offset: load.offset.checked_sub(skew)?,
                permissions: [
                    b'r',
                    if *writable { b'w' } else { b'-' },
                    if load.executable { b'x' } else { b'-' },
                    b'p',
                ],
                device: key.device,
                inode: key.inode,
                raw_path: Some(ANY_PATH.to_vec()),
            };
            Some((entry, backed_end))
        })
        .collect()
}

/// The memory of the imagined process, before the loader has worked on it.
struct FileMemory<'a> {
    file: &'a File,
    maps: &'a [MapEntry],
    backed_ends: &'a [u64],
}

impl ScanMemory for FileMemory<'_> {
    fn read_memory_at(&self, bytes: &mut [u8], address: u64) -> std::io::Result<usize> {
        let mut maps = self.maps.iter().zip(self.backed_ends);
        let Some((entry, backed_end)) =
            maps.find(|(entry, _)| (entry.start..entry.end).contains(&address))
        else {
            return Ok(0);
        };
        let zeros = address >= *backed_end;
        let end = if zeros { entry.end } else { *backed_end };
        let len = bytes.len().min((end - address) as usize);
        if zeros {
            bytes[..len].fill(0);
            return Ok(len);
        }
        let offset = entry.file_offset + (address - entry.start);
        std::os::unix::fs::FileExt::read_at(self.file, &mut bytes[..len], offset)
    }
}

/// Why the tables of a file are not all known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EarlyEnd {
    /// The search used up what it may do for one file.
    AllowanceSpent,
    /// The file has more relocations or tables than are read of a provider.
    MoreThanAProvider,
}

/// A search through one file's data that can stop between two steps.
#[derive(Debug)]
pub(crate) struct FileTableSearch {
    maps: Vec<MapEntry>,
    backed_ends: Vec<u64>,
    /// The writable data: an index into `maps` and the words that the loader
    /// fills in. It writes nowhere else. `None` while the search rests.
    data: Option<Vec<(usize, LoaderFilledSpan)>>,
    facts: ElfExportFacts,
    module: ScannedModule,
    /// The tables are known and the interfaces that name them are looked for.
    for_interfaces: bool,
    /// The place of the next step: an index into `data` and a distance.
    next: (usize, usize),
    /// How many more bytes are searched.
    left: u64,
}

/// The writable data of `maps`, with the words that the loader fills in.
fn filled_data(
    file: &File,
    maps: &[MapEntry],
) -> Result<Vec<(usize, LoaderFilledSpan)>, LoaderFilledError> {
    let written = |entry: &MapEntry| entry.permissions[1..3] == *b"w-";
    let spans: Vec<_> = (maps.iter().filter(|entry| written(entry)))
        .map(|entry| (entry.start, entry.end - entry.start))
        .collect();
    let mappings: Vec<_> = (maps.iter())
        .map(|entry| FileMapping {
            start: entry.start,
            end: entry.end,
            offset: entry.file_offset,
        })
        .collect();
    let filled = read_file_filled(file, &mappings, &spans)?;
    let data = (0..maps.len()).filter(|index| written(&maps[*index]));
    Ok(data.zip(filled).collect())
}

impl FileTableSearch {
    /// An error when this way tells nothing about the file: it is a program,
    /// it cannot be read as a loader would map it, or, with a reason to name,
    /// it asks for more work than a real provider.
    pub(crate) fn start(
        file: &File,
        key: ObjectKey,
        path: &str,
        hooks: &HookRegistry,
        view: ProcessViewId,
    ) -> Result<Self, Option<EarlyEnd>> {
        if is_program_file(file) != Ok(false) {
            return Err(None);
        }
        let segments = read_loaded_segments(file).map_err(|_| None)?;
        let (maps, backed_ends): (Vec<_>, Vec<_>) = mappings_of(&segments.loads, segments.abi, key)
            .ok_or(None)?
            .into_iter()
            .unzip();
        let data = filled_data(file, &maps).map_err(|error| match error {
            LoaderFilledError::TooMuchWork => Some(EarlyEnd::MoreThanAProvider),
            LoaderFilledError::Unreadable(_) => None,
        })?;
        let held = file.metadata().map_err(|_| None)?;
        let held = std::os::unix::fs::MetadataExt::blocks(&held) * 512;
        let mut wanted = hooks.names();
        wanted.extend(p11scope_file_functions::function_names());
        wanted.sort_unstable();
        wanted.dedup();
        let facts = provider_facts_for(file, key, &wanted, &mut step_budget()).map_err(|_| None)?;
        let exports = (facts.exports.iter())
            .filter(|(name, _)| hooks.abi(name).is_some())
            .map(|(name, _)| name.clone())
            .collect();
        let module = ScannedModule {
            table_decode_attempted: true,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            view,
            mount_namespace: ScannedModule::READ_FROM_FILE,
            key,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            path: path.into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(facts.abi),
            exports,
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        Ok(Self {
            maps,
            backed_ends,
            data: Some(data),
            facts,
            module,
            for_interfaces: false,
            next: (0, 0),
            left: SEARCHED_OF_ANY_FILE.saturating_add(held.saturating_mul(SEARCHED_FOR_A_BYTE)),
        })
    }

    /// Goes on with the search until `deadline`, one step at least. Says
    /// whether it is at its end.
    pub(crate) fn pass(&mut self, file: &File, deadline: std::time::Instant) -> bool {
        loop {
            if self.step(file, STEP) {
                return true;
            }
            if crate::clock::now() >= deadline {
                return false;
            }
        }
    }

    /// Whether it can rest and go on without reading anything again.
    pub(crate) fn rests_easily(&self) -> bool {
        let data = self.data.iter().flatten();
        data.map(|(_, span)| span.filled_words()).sum::<usize>() <= KEPT_WORDS
    }

    /// Other files come first now. What takes much memory is read again later.
    pub(crate) fn rest(&mut self) {
        if !self.rests_easily() {
            self.data = None;
        }
    }

    /// Searches the next `size` bytes. Says whether the search is at its end.
    fn step(&mut self, file: &File, size: usize) -> bool {
        // More than that is no provider. What was found is not used then.
        if self.module.tables.len() > MAX_MERGED_TABLES_PER_MODULE
            || self.module.interfaces.len() > MAX_MERGED_TABLES_PER_MODULE
        {
            return true;
        }
        if self.data.is_none() {
            self.left = self.left.saturating_sub(SECOND_READING);
        }
        if self.left == 0 {
            return true;
        }
        if self.data.is_none() {
            self.data = filled_data(file, &self.maps).ok();
        }
        let Some(data) = &self.data else {
            // It could be read before, so it is no longer what it was.
            return true;
        };
        let Some((map, span)) = data.get(self.next.0) else {
            if self.for_interfaces || self.module.tables.is_empty() {
                return true;
            }
            // An interface can stand before its table.
            self.for_interfaces = true;
            self.next = (0, 0);
            return false;
        };
        let layout = target_layout(self.facts.abi);
        let mut budget = step_budget();
        let entry = &self.maps[*map];
        let length = (entry.end - entry.start) as usize;
        let from = self.next.1;
        let to = length.min(from + size);
        self.left = self.left.saturating_sub((to - from) as u64);
        // What starts near the end of a step is looked at in the next one,
        // which starts there.
        let overlap = if to == length {
            0
        } else {
            table_bytes(layout, 104).unwrap_or(0)
        };
        let next = to.saturating_sub(overlap);
        let next = if to == length || next <= from {
            (self.next.0 + 1, 0)
        } else {
            (self.next.0, next)
        };
        let width = layout.word_bytes();
        let span = span.part(from / width..to / width);
        // Tables and interfaces are made of addresses, and in a library the
        // loader writes every one of them. Other data has none, however much
        // there is.
        if span.filled_words() == 0 {
            self.next = next;
            return false;
        }
        let memory = FileMemory {
            file,
            maps: &self.maps,
            backed_ends: &self.backed_ends,
        };
        let part = MapEntry {
            end: entry.start + to as u64,
            ..entry.clone()
        };
        let mut io = 0;
        let (bytes, ..) = read_mapping_from(&memory, &part, from, &mut budget, &mut io);
        let mut shot = DataSnapshot {
            index: 0,
            base: entry.start + from as u64,
            bytes,
            truncated: false,
            read_start: from,
        };
        let work = LoaderWork::complete_with(span, &mut shot, layout);
        let Ok(index) = index_maps_or_refuse(&self.maps, &mut budget) else {
            self.next = (data.len(), 0);
            return false;
        };
        if self.for_interfaces {
            let (found, _) = scan_interfaces_for_layout(
                layout,
                &shot.bytes,
                shot.base,
                &memory,
                &self.module.tables,
                &index,
                self.module.key,
                &mut budget,
                &mut io,
                Some(self.module.view),
            );
            for interface in found {
                let known = &mut self.module.interfaces;
                if !known.iter().any(|it| same_interface(it, &interface)) {
                    known.push(ScannedInterface {
                        index: known.len(),
                        ..interface
                    });
                }
            }
        } else {
            let evidence = ObjectExports {
                object: self.module.key,
                symbols: &self.facts.definition_exports,
                getter_present: self.facts.getter_present,
                witness_fault: self.facts.witness_fault,
            };
            let (mut tables, _) = detect_tables_with_clock(
                layout,
                &shot.bytes,
                shot.base,
                &index,
                &mut budget,
                Some(&evidence),
                &self.facts.excluded_anchor_ranges,
                crate::attach::monotonic_ns,
            );
            work.drop_open(&mut tables, &shot, layout);
            let last = entry.start + (to - overlap) as u64;
            for table in tables {
                let inside = |known: &ScannedTable| {
                    let slots = known.decoded_slot_count() as u64 + 1;
                    table.address - known.address < slots * width as u64
                };
                let before = self.module.tables.iter();
                let covered = before
                    .filter(|known| known.address <= table.address)
                    .any(inside);
                if (overlap == 0 || table.address < last) && !covered {
                    self.module.tables.push(table);
                }
            }
        }
        self.next = next;
        false
    }

    /// The tables found by a search that is at its end, and why there can be
    /// more.
    pub(crate) fn finish(mut self) -> (Option<ScannedModule>, Option<EarlyEnd>) {
        let (tables, interfaces) = (&self.module.tables, &self.module.interfaces);
        let named: BTreeSet<_> = interfaces.iter().filter_map(|it| it.table).collect();
        // A proxy keeps its templates in its data too, many more than a
        // provider has tables. Its calls are seen at the provider behind it.
        let templates = tables.len() - named.len();
        let too_many = templates > crate::plan::MAX_TABLES_PER_OBJECT
            || tables.len().max(interfaces.len()) > MAX_MERGED_TABLES_PER_MODULE;
        let end = if self.left == 0 {
            Some(EarlyEnd::AllowanceSpent)
        } else {
            too_many.then_some(EarlyEnd::MoreThanAProvider)
        };
        if tables.is_empty() || too_many {
            return (None, end);
        }
        for table in &mut self.module.tables {
            // The addresses are of a process that does not exist. The place in
            // the file is what identifies a table.
            table.address = 0;
            for entry in &mut table.entries {
                entry.object_path.clone_from(&self.module.path);
            }
        }
        (Some(self.module), end)
    }
}

/// The search is work of its own: a file that is learned late must not find
/// the allowance of the capture used up.
fn step_budget() -> CaptureWorkBudget {
    CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: PROOF_PER_OPERATION_IO_BYTES,
        total_bytes: LEARNED_RETRY_TOTAL_IO_BYTES,
    })
}

#[cfg(test)]
#[path = "tests/file_tables.rs"]
mod tests;
