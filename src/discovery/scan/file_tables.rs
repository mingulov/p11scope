//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The function tables that a provider file holds in its own data. Most of
//! what the loader writes into them follows from the file, so they can be read
//! at their link-time addresses, before any process has them. The tables of a
//! tool that ends before its memory can be read are known this way too. A
//! function of another library has a name in the file but no place; the table
//! keeps its others, unless that takes the proof from it that a process would
//! give. It is never the last word: a provider can hand out a table
//! that it makes while it runs, and only a living process shows that.
//!
//! What counts as a table is decided in `p11scope-file-functions`. Anybody can
//! put a file there, so the work and the memory for one file are bounded,
//! whatever is in it.

use super::{
    CaptureWorkBudget, ElfExportFacts, FilePlace, HookRegistry, LEARNED_RETRY_TOTAL_IO_BYTES,
    MAX_MERGED_TABLES_PER_MODULE, ObjectKey, PROOF_PER_OPERATION_IO_BYTES, ProcessViewId,
    ScanLimits, ScannedInterface, ScannedModule, ScannedTable, complete_words, interface_name,
    provider_facts_for, raw_anchor_overlaps_metadata, same_interface, scanned_table, target_layout,
};
use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
use p11scope_file_functions::{
    Field, INTERFACE_NAME_BYTES, Interface, Looked, MOST_FIELDS, Stopped, Table, TableSource, Work,
    sweep_interfaces, sweep_tables,
};
use pkcs11_module::{LinuxLayout, table_bytes};
use scopekit_elf::{
    FileMapping, FilledBy, LoadSegment, LoaderFilledError, LoaderFilledSpan, is_program_file,
    read_file_filled, read_loaded_segments, read_needed_names,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::FileExt as _;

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
/// The file's bytes at the link-time addresses that a loaded segment gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Part {
    start: u64,
    length: u64,
    /// How many zeros every loader puts behind it: up to its size in memory. What
    /// follows on that page is not known. glibc leaves the next bytes of the
    /// file there.
    zeros: u64,
    offset: u64,
    /// The program can change it, but not run it: there are the tables.
    data: bool,
    code: bool,
}

impl Part {
    fn of((load, writable): &(LoadSegment, bool), width: u64) -> Option<Self> {
        // Words are looked at where the loader sees whole ones.
        let skew = load.vaddr % width;
        let start = load.vaddr - skew;
        let length = load.filesz.min(load.memsz).checked_add(skew)?;
        start.checked_add(length)?;
        load.vaddr.checked_add(load.memsz)?;
        let zeros = if *writable {
            load.memsz.saturating_sub(load.filesz)
        } else {
            0
        };
        Some(Self {
            start,
            length,
            zeros,
            offset: load.offset.checked_sub(skew)?,
            data: *writable && !load.executable,
            code: load.executable,
        })
    }

    /// How far into this part `address` is.
    fn distance(&self, address: u64) -> Option<u64> {
        let distance = address.checked_sub(self.start)?;
        (distance < self.length).then_some(distance)
    }
}

/// The place in the file of a link-time address, and whether there is code.
fn place_of(parts: &[Part], address: u64) -> Option<(u64, bool)> {
    parts.iter().find_map(|part| {
        let distance = part.distance(address)?;
        Some((part.offset + distance, part.code))
    })
}

/// Why the tables of a file are not all known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EarlyEnd {
    /// The search used up what it may do for one file.
    AllowanceSpent,
    /// The file has more relocations or tables than are read of a provider.
    MoreThanAProvider,
    /// The file became shorter, or cannot be read any more.
    CutShort,
}

/// A search through one file's data that can stop between two steps.
#[derive(Debug)]
pub(crate) struct FileTableSearch {
    parts: Vec<Part>,
    /// The writable data, with the words that the loader fills in. It writes
    /// nowhere else. `None` while the search rests.
    data: Option<Vec<(Part, LoaderFilledSpan)>>,
    facts: ElfExportFacts,
    /// The `DT_NEEDED` sonames of the file, for table entries that lead
    /// into another library: a hint, never hooked. Empty when unreadable.
    needed: Vec<String>,
    /// The numbers of the functions that the file exports, by address.
    own_names: BTreeMap<u64, Vec<usize>>,
    module: ScannedModule,
    /// The tables are known and the interfaces that name them are looked for.
    for_interfaces: bool,
    /// The place of the next step: an index into `data` and a distance.
    next: (usize, usize),
    /// How many more bytes are searched.
    left: u64,
    /// The file could be read before, and now it cannot.
    cut_short: bool,
}

/// The writable data of `parts`, with the words that the loader fills in.
fn filled_data(
    file: &File,
    parts: &[Part],
) -> Result<Vec<(Part, LoaderFilledSpan)>, LoaderFilledError> {
    let data: Vec<_> = parts.iter().filter(|part| part.data).copied().collect();
    let spans: Vec<_> = data.iter().map(|part| (part.start, part.length)).collect();
    let mappings: Vec<_> = (parts.iter())
        .map(|part| FileMapping {
            start: part.start,
            end: part.start + part.length,
            offset: part.offset,
        })
        .collect();
    let filled = read_file_filled(file, &mappings, &spans)?;
    Ok(data.into_iter().zip(filled).collect())
}

/// One stretch of data in which tables or interfaces are looked for.
struct FileTables<'a> {
    search: &'a FileTableSearch,
    layout: LinuxLayout,
    /// The address of the first word of `filled`.
    base: u64,
    filled: &'a LoaderFilledSpan,
    budget: CaptureWorkBudget,
    /// The addresses of tables that are left to a process, with the first field
    /// that only a process tells. A table that ends before it is told whole.
    left_to_a_process: BTreeMap<u64, usize>,
}

impl FileTables<'_> {
    fn filled_by(&self, at: u64) -> Option<FilledBy> {
        let distance = at.checked_sub(self.base)?;
        self.filled
            .filled_by(distance as usize / self.layout.word_bytes())
    }

    /// The name at `address`, of which only the bytes of this file up to its
    /// end are read.
    fn name_at(&self, file: &File, address: u64) -> Option<Vec<u8>> {
        let (part, distance) =
            (self.search.parts.iter()).find_map(|part| Some((part, part.distance(address)?)))?;
        let mut name = [0; INTERFACE_NAME_BYTES];
        let most = (part.length - distance).min(name.len() as u64) as usize;
        let read = file
            .read_at(&mut name[..most], part.offset + distance)
            .ok()?;
        let end = name[..read].iter().position(|byte| *byte == 0)?;
        Some(name[..end].to_vec())
    }

    fn interface(&self, file: &File, found: Interface) -> Option<ScannedInterface> {
        let table = self.layout.interface().function_list_offset as u64;
        // A number that the loader leaves alone is no address.
        if self.filled_by(found.at + table) != Some(FilledBy::TheFile) {
            return None;
        }
        let tables = &self.search.module.tables;
        let table = tables.iter().position(|it| it.address == found.table)?;
        let name = match self.filled_by(found.at + self.layout.interface().name_offset as u64) {
            Some(FilledBy::TheFile) => Some(self.name_at(file, found.name)),
            Some(_) => Some(None),
            None => (found.name != 0).then_some(None),
        };
        let (name_class, name_lossy, name_private) = interface_name(name);
        Some(ScannedInterface {
            index: 0,
            name_class,
            name_lossy,
            name_private,
            flags: found.flags,
            table: Some(table),
        })
    }
}

impl Work for FileTables<'_> {
    fn spend(&mut self, words: u64) -> bool {
        self.budget.charge(words)
    }

    fn go_on(&mut self) -> bool {
        // One step is short, whatever is in the file.
        true
    }
}

impl TableSource for FileTables<'_> {
    type Place = FilePlace;
    type Kept = ScannedTable;

    #[expect(
        clippy::disallowed_fields,
        reason = "one program: its own mappings are compared"
    )]
    fn field(&mut self, table: u64, number: usize, value: u64) -> Field<FilePlace> {
        let at = table + ((number + 1) * self.layout.word_bytes()) as u64;
        match self.filled_by(at) {
            Some(FilledBy::AnotherFile) => {
                // A process shows which function the getter is, and that can
                // prove the table. A function that is hooked before only to
                // be counted would never show its mechanisms.
                let name = p11scope_file_functions::function_names()[number];
                if p11scope_file_functions::getter_kind(name).is_some() {
                    self.left_to_a_process.entry(table).or_insert(number);
                }
                Field::InAnotherLibrary(self.search.needed.clone())
            }
            Some(FilledBy::DataOfAnotherFile) => Field::NotCode,
            // Without this word the table would be the shorter one, or none.
            Some(FilledBy::TheLoaderAlone) => {
                // It decides how long the table is, so it counts as inside.
                self.left_to_a_process.insert(table, 0);
                Field::NotKnown
            }
            None if value == 0 => Field::Empty,
            // A number that the loader leaves alone is no address.
            None => Field::NotCode,
            Some(FilledBy::TheFile) => match place_of(&self.search.parts, value) {
                Some((offset, true)) => {
                    Field::Here(FilePlace::in_file(self.search.module.key, offset))
                }
                _ => Field::NotCode,
            },
        }
    }

    fn own_names(&self, at: u64, value: u64) -> Vec<usize> {
        let names = self.search.own_names.get(&value);
        let names = names.filter(|_| self.filled_by(at) == Some(FilledBy::TheFile));
        names.cloned().unwrap_or_default()
    }

    fn can_be_table(&self, at: u64) -> bool {
        let headers = &self.search.facts.excluded_anchor_ranges;
        let width = self.layout.word_bytes();
        place_of(&self.search.parts, at)
            .is_some_and(|(offset, _)| !raw_anchor_overlaps_metadata(headers, offset, width))
    }

    fn is_address(&self, at: u64) -> bool {
        self.filled_by(at).is_some()
    }

    fn keep(&mut self, at: u64, table: Table<FilePlace>) -> Result<ScannedTable, Stopped> {
        let fields = table.fields.len();
        if !self.budget.admit_decoded_table(fields) || !self.budget.admit_table(fields) {
            return Err(Stopped::InTable);
        }
        let offset = place_of(&self.search.parts, at).map(|(offset, _)| offset);
        Ok(scanned_table(at, offset, table))
    }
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
        let width = target_layout(segments.abi).word_bytes() as u64;
        let held_in_file = segments.loads.iter().filter(|(load, _)| load.filesz > 0);
        let parts: Option<Vec<_>> = held_in_file.map(|load| Part::of(load, width)).collect();
        let parts = parts.ok_or(None)?;
        let data = filled_data(file, &parts).map_err(|error| match error {
            LoaderFilledError::TooMuchWork => Some(EarlyEnd::MoreThanAProvider),
            LoaderFilledError::Unreadable(_) => None,
        })?;
        let held = file.metadata().map_err(|_| None)?;
        let held = std::os::unix::fs::MetadataExt::blocks(&held) * 512;
        let mut wanted = hooks.names();
        wanted.extend(p11scope_file_functions::export_spellings());
        wanted.sort_unstable();
        wanted.dedup();
        let facts = provider_facts_for(file, key, &wanted, &mut step_budget()).map_err(|_| None)?;
        // The sonames a forwarded table entry may live under. Silent on
        // every failure: without them the entry is still told, only not
        // by library name.
        let mut budget = step_budget();
        let needed = read_needed_names(
            file,
            crate::discovery::elf_needed::HINT_MAX_NEEDED_NAME_BYTES,
            &mut |bytes| budget.charge(bytes),
        )
        .map(|names| {
            names
                .needed
                .iter()
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .collect()
        })
        .unwrap_or_default();
        let exports = (facts.exports.iter())
            .filter(|(name, _)| hooks.abi(name).is_some())
            .map(|(name, _)| name.clone())
            .collect();
        let mut own_names = BTreeMap::<u64, Vec<usize>>::new();
        for (name, offset) in &facts.definition_exports {
            let Some(number) = p11scope_file_functions::function_id(name) else {
                continue;
            };
            for part in parts.iter().filter(|part| part.code) {
                let distance = offset.checked_sub(part.offset);
                if let Some(distance) = distance.filter(|distance| *distance < part.length) {
                    let numbers = own_names.entry(part.start + distance).or_default();
                    if !numbers.contains(&(number as usize)) {
                        numbers.push(number as usize);
                    }
                }
            }
        }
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
            parts,
            data: Some(data),
            facts,
            needed,
            own_names,
            module,
            for_interfaces: false,
            next: (0, 0),
            left: SEARCHED_OF_ANY_FILE.saturating_add(held.saturating_mul(SEARCHED_FOR_A_BYTE)),
            cut_short: false,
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
            self.data = filled_data(file, &self.parts).ok();
        }
        let Some(data) = &self.data else {
            self.cut_short = true;
            return true;
        };
        let Some((part, span)) = data.get(self.next.0) else {
            if self.for_interfaces || self.module.tables.is_empty() {
                return true;
            }
            // An interface can stand before its table.
            self.for_interfaces = true;
            self.next = (0, 0);
            return false;
        };
        let layout = target_layout(self.facts.abi);
        let part = *part;
        let length = part.length as usize;
        let from = self.next.1;
        let to = length.min(from + size);
        self.left = self.left.saturating_sub((to - from) as u64);
        // What starts near the end of a step is looked at in the next one,
        // which starts there.
        let overlap = if to == length {
            0
        } else {
            table_bytes(layout, MOST_FIELDS).unwrap_or(0)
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
        let base = part.start + from as u64;
        // What a process would see behind the data can show that a list ends
        // before its version says.
        let zeros = if to == length {
            part.zeros
                .min(table_bytes(layout, MOST_FIELDS).unwrap_or(0) as u64)
        } else {
            0
        };
        let mut bytes = vec![0; to - from + zeros as usize];
        if (file.read_exact_at(&mut bytes[..to - from], part.offset + from as u64)).is_err() {
            self.cut_short = true;
            return true;
        }
        complete_words(&span, &mut bytes, layout);
        let mut source = FileTables {
            search: self,
            layout,
            base,
            filled: &span,
            budget: step_budget(),
            left_to_a_process: BTreeMap::new(),
        };
        if self.for_interfaces {
            let mut found = Vec::new();
            sweep_interfaces(layout, &bytes, base, 0, &mut source, |source, interface| {
                found.extend(source.interface(file, interface));
                if found.len() > MAX_MERGED_TABLES_PER_MODULE {
                    return Looked::Stop;
                }
                Looked::Done
            });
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
            let (tables, _) = sweep_tables(layout, &bytes, base, 0, &mut source);
            let left_to_a_process = source.left_to_a_process;
            let last = part.start + (to - overlap) as u64;
            for table in tables {
                let open = left_to_a_process.get(&table.address);
                // A table only a process can prove is left to one: keeping
                // it would hook its functions for counting before their
                // mechanisms are shown. A table with no function in this
                // file hooks nothing, so it is kept and its foreign
                // functions are told, with the libraries they lead into.
                if open.is_some_and(|field| *field < table.decoded_slot_count())
                    && !table.entries.is_empty()
                {
                    continue;
                }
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
        // What an interface names is no template.
        let templates = tables.len() - named.len() > crate::plan::MAX_TABLES_PER_OBJECT;
        let endless = tables.len().max(interfaces.len()) > MAX_MERGED_TABLES_PER_MODULE;
        let end = if self.cut_short {
            Some(EarlyEnd::CutShort)
        } else if self.left == 0 {
            Some(EarlyEnd::AllowanceSpent)
        } else {
            (templates || endless).then_some(EarlyEnd::MoreThanAProvider)
        };
        if endless {
            return (None, end);
        }
        if templates {
            self.module.keep_tables(|index, _| named.contains(&index));
        }
        if self.module.tables.is_empty() {
            return (None, end);
        }
        for table in &mut self.module.tables {
            // No process has the table there. Its place in the file is what
            // identifies it.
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

/// The places at which a pinned library exports a function, each under the
/// standard name: empty when the file cannot be read.
#[expect(
    clippy::disallowed_fields,
    reason = "what was read from a file is kept by its numbers and times"
)]
pub(crate) fn exported_places(pins: &PinnedObjects, id: PinnedObjectId) -> BTreeSet<(String, u64)> {
    let (Some(file), Some(summary)) = (pins.file_for(id), pins.summary(id)) else {
        return BTreeSet::new();
    };
    let spellings: BTreeMap<String, &str> = p11scope_file_functions::spellings().collect();
    let wanted: Vec<&str> = spellings.keys().map(String::as_str).collect();
    let Ok(facts) = provider_facts_for(&file, summary.key, &wanted, &mut step_budget()) else {
        return BTreeSet::new();
    };
    (facts.definition_exports.iter())
        .filter_map(|(name, offset)| Some((spellings.get(name)?.to_string(), *offset)))
        .collect()
}

#[cfg(test)]
#[path = "tests/file_tables.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/manifest_script.rs"]
mod manifest_script_tests;
