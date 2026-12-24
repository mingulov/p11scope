//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The function tables that a provider file holds in its own data. Most of
//! what the loader writes into them follows from the file and the load
//! address. So the file is read as if it were mapped at an address where
//! nothing else is, and the search for tables in a process's memory runs over
//! that. The tables of a tool that ends before its memory can be read are
//! known this way too. A table whose addresses only the loader knows is left
//! to a living process.

use super::*;
use scopekit_elf::{LoadSegment, is_program_file, read_loaded_segments};

/// Data searched in one step. A larger file takes more steps.
const WINDOW: usize = 8 * 1024 * 1024;
const PAGE: u64 = 4096;
/// Where the file is taken to be mapped. Its link-time numbers must not fall
/// there, or a word that the loader never fills in could pass for an address.
const PLACES: [(ElfAbi, u64); 4] = [
    (ElfAbi::Lp64, 0x7000_0000_0000),
    (ElfAbi::Lp64, 0x2000_0000_0000),
    (ElfAbi::Ilp32, 0x4000_0000),
    (ElfAbi::Ilp32, 0x9000_0000),
];

/// The mappings a loader would make of the file, and the end of what the file
/// stands behind in each.
fn mappings_of(
    segments: &[(LoadSegment, bool)],
    abi: ElfAbi,
    key: ObjectKey,
    path: &str,
) -> Option<Vec<(MapEntry, u64)>> {
    let mut segments: Vec<_> = segments.iter().filter(|(load, _)| load.memsz > 0).collect();
    segments.sort_by_key(|(load, _)| load.vaddr);
    let low = segments.first()?.0.vaddr & !(PAGE - 1);
    let mut high = low;
    for (load, _) in &segments {
        high = high.max(load.vaddr.checked_add(load.memsz)?);
    }
    let length = high.checked_next_multiple_of(PAGE)? - low;
    let limit = match abi {
        ElfAbi::Lp64 => 1 << 47,
        ElfAbi::Ilp32 => 1 << 32,
    };
    let (_, place) = PLACES.into_iter().find(|(of, place)| {
        let end = place.checked_add(length).filter(|end| *end <= limit);
        *of == abi && end.is_some_and(|end| high <= *place || low >= end)
    })?;
    let mut mappings: Vec<(MapEntry, u64)> = Vec::new();
    for (load, writable) in segments {
        let backed = load.filesz.min(load.memsz);
        if backed == 0 {
            continue;
        }
        let skew = load.vaddr % PAGE;
        let start = place + (load.vaddr - skew - low);
        let backed_end = start + skew + backed;
        // Two segments can share a page: the later mapping covers it.
        if let Some((before, _)) = mappings.last_mut() {
            before.end = before.end.min(start);
        }
        mappings.push((
            MapEntry {
                start,
                end: backed_end.next_multiple_of(PAGE),
                file_offset: load.offset.checked_sub(skew)?,
                permissions: [
                    b'r',
                    if *writable { b'w' } else { b'-' },
                    if load.executable { b'x' } else { b'-' },
                    b'p',
                ],
                device: key.device,
                inode: key.inode,
                raw_path: Some(path.as_bytes().to_vec()),
            },
            backed_end,
        ));
    }
    mappings.retain(|(entry, _)| entry.start < entry.end);
    Some(mappings)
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
        let len = bytes.len().min((end.min(entry.end) - address) as usize);
        if zeros {
            bytes[..len].fill(0);
            return Ok(len);
        }
        let offset = entry.file_offset + (address - entry.start);
        std::os::unix::fs::FileExt::read_at(self.file, &mut bytes[..len], offset)
    }
}

/// What a finished search has to say.
#[derive(Debug)]
pub(crate) struct FileTables {
    /// `None` when the file gave no table.
    pub(crate) module: Option<ScannedModule>,
    /// Nothing is left that only a living process can show.
    pub(crate) whole: bool,
}

/// A search through one file's data that can stop between two steps.
#[derive(Debug)]
pub(crate) struct FileTableSearch {
    maps: Vec<MapEntry>,
    backed_ends: Vec<u64>,
    /// The writable data among `maps`: the loader writes nowhere else.
    data: Vec<usize>,
    facts: ElfExportFacts,
    module: ScannedModule,
    /// The tables are known and the interfaces that name them are looked for.
    for_interfaces: bool,
    /// The place of the next step: an index into `data` and a distance.
    next: (usize, usize),
    /// Something was left to a living process.
    open: bool,
}

impl FileTableSearch {
    /// `None` when this way tells nothing about the file: it is a program, or
    /// it cannot be read as a loader would map it.
    pub(crate) fn start(
        file: &File,
        key: ObjectKey,
        path: &str,
        hooks: &HookRegistry,
        view: ProcessViewId,
    ) -> Option<Self> {
        if is_program_file(file) != Ok(false) {
            return None;
        }
        let segments = read_loaded_segments(file).ok()?;
        let (maps, backed_ends): (Vec<_>, Vec<_>) =
            mappings_of(&segments.loads, segments.abi, key, path)?
                .into_iter()
                .unzip();
        let data = (maps.iter().enumerate())
            .filter(|(_, entry)| entry.permissions[1] == b'w' && entry.permissions[2] != b'x')
            .map(|(index, _)| index)
            .collect();
        let mut wanted = hooks.names();
        wanted.extend(standard_function_names());
        wanted.sort_unstable();
        wanted.dedup();
        let facts = provider_facts_for(file, key, &wanted, &mut pass_budget()).ok()?;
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
        Some(Self {
            maps,
            backed_ends,
            data,
            facts,
            module,
            for_interfaces: false,
            next: (0, 0),
            open: false,
        })
    }

    /// Goes on with the search until about one window of data was read. Says
    /// whether it is at its end.
    pub(crate) fn pass(&mut self, file: &File) -> bool {
        self.pass_with(file, WINDOW)
    }

    fn pass_with(&mut self, file: &File, window: usize) -> bool {
        let mut budget = pass_budget();
        let mut read = 0;
        while read < window {
            let Some(index) = self.data.get(self.next.0).copied() else {
                if self.for_interfaces || self.module.tables.is_empty() {
                    return true;
                }
                self.for_interfaces = true;
                self.next = (0, 0);
                continue;
            };
            read += self.step(file, index, window, &mut budget);
        }
        self.data.get(self.next.0).is_none()
            && (self.for_interfaces || self.module.tables.is_empty())
    }

    /// Searches one window of one mapping. Returns how much of it was read.
    fn step(
        &mut self,
        file: &File,
        index: usize,
        window: usize,
        budget: &mut CaptureWorkBudget,
    ) -> usize {
        let layout = target_layout(self.facts.abi);
        let entry = &self.maps[index];
        let length = (entry.end - entry.start) as usize;
        let from = self.next.1;
        let to = length.min(from + window);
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
        let (bytes, short, _) = read_mapping_from(&memory, &part, from, budget, &mut io);
        let read = bytes.len();
        let mut shots = [DataSnapshot {
            index: 0,
            base: entry.start + from as u64,
            bytes,
            truncated: false,
            read_start: from,
        }];
        let group: Vec<_> = self.maps.iter().collect();
        let work = LoaderWork::complete(file, &group, layout, &mut shots, budget);
        let shot = &shots[0];
        let Ok(index) = index_maps_or_refuse(&self.maps, budget) else {
            self.open = true;
            self.next = (self.data.len(), 0);
            return read;
        };
        self.open |= short.is_some();
        // What starts near the end of a window is looked at in the next one,
        // which starts there.
        let overlap = if to == length {
            0
        } else {
            table_bytes(layout, 104).unwrap_or(0)
        };
        if self.for_interfaces {
            let (found, stopped) = scan_interfaces_for_layout(
                layout,
                &shot.bytes,
                shot.base,
                &memory,
                &self.module.tables,
                &index,
                self.module.key,
                budget,
                &mut io,
                Some(self.module.view),
            );
            let _ = budget.take_unlinked_triples();
            self.open |= !stopped.is_empty() || !budget.take_iface_swept().1;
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
            let (mut tables, stopped) = detect_tables_with_clock(
                layout,
                &shot.bytes,
                shot.base,
                &index,
                budget,
                Some(&evidence),
                &self.facts.excluded_anchor_ranges,
                crate::attach::monotonic_ns,
            );
            let _ = budget.take_table_anchors_out();
            self.open |= !stopped.is_empty() || !budget.take_table_swept().1;
            self.open |= work.drop_open(&mut tables, shot, layout);
            self.open |= work.refused_for_good();
            self.open |= work.holds_open_table(shot, layout, |word| {
                let mut maps = self.maps.iter();
                maps.any(|entry| {
                    entry.permissions[2] == b'x' && (entry.start..entry.end).contains(&word)
                })
            });
            let last = entry.start + (to - overlap) as u64;
            for table in tables {
                let inside = |known: &ScannedTable| {
                    let slots = known.decoded_slot_count() as u64 + 1;
                    table.address - known.address < slots * layout.word_bytes() as u64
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
        let next = to.saturating_sub(overlap);
        self.next = if to == length || next <= from || short.is_some() {
            (self.next.0 + 1, 0)
        } else {
            (self.next.0, next)
        };
        read
    }

    /// Whether what was found is what the exported getters hand out. A
    /// provider can also make a table while it runs, and its file then holds
    /// none of it.
    fn answers_the_getters(&self) -> bool {
        const GETTER: &str = "C_GetFunctionList";
        let mut exports = self.facts.exports.iter();
        let getter = exports.find(|(name, _)| name == GETTER);
        let listed = getter.is_none_or(|(_, offset)| {
            let mut entries = self.module.tables.iter().flat_map(|table| &table.entries);
            entries.any(|entry| entry.name == GETTER && entry.file_offset == *offset)
        });
        let mut interfaces = self.module.interfaces.iter();
        listed && (!self.facts.getter_present || interfaces.any(|it| it.table.is_some()))
    }

    /// The result of a search that is at its end.
    pub(crate) fn finish(mut self) -> FileTables {
        let named: BTreeSet<_> = (self.module.interfaces.iter())
            .filter_map(|interface| interface.table)
            .collect();
        // A proxy keeps its templates in its data too, many more than a
        // provider has tables. Its calls are seen at the provider behind it.
        let templates = self.module.tables.len() - named.len();
        if self.module.tables.is_empty() || templates > crate::plan::MAX_TABLES_PER_OBJECT {
            return FileTables {
                module: None,
                whole: false,
            };
        }
        let whole = !self.open && self.answers_the_getters();
        // The addresses are of a process that does not exist. The place in
        // the file is what identifies a table.
        for table in &mut self.module.tables {
            table.address = 0;
        }
        self.module.tables_scan_finished = whole;
        FileTables {
            module: Some(self.module),
            whole,
        }
    }
}

/// The search is work of its own: a file that is learned late must not find
/// the allowance of the capture used up.
fn pass_budget() -> CaptureWorkBudget {
    CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: PROOF_PER_OPERATION_IO_BYTES,
        total_bytes: LEARNED_RETRY_TOTAL_IO_BYTES,
    })
}

#[cfg(test)]
#[path = "tests/file_tables.rs"]
mod tests;
