//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Function tables read from a provider file itself, for files that were
//! learned while the capture runs and for files the operator named. They join
//! the tables learned from short-lived processes, so the functions behind them
//! are hooked for every later process, however short it lives. A living
//! process is still looked at: only that shows a table made at run time.

use super::*;
use crate::discovery::identity::kernel_key::{KernelFile, are_apart};
use crate::discovery::scan::{EarlyEnd, FileTableSearch};

/// The time that the search takes from one tick, after a step at least.
#[cfg(not(test))]
fn time_per_tick() -> std::time::Duration {
    std::time::Duration::from_millis(20)
}

/// The tests of the stops count on a small file being read in one turn, also on
/// a busy machine; a test of the turns sets a shorter one.
#[cfg(test)]
fn time_per_tick() -> std::time::Duration {
    turn_time::of_this_test()
}

/// A file that would have to be read again after a rest goes on for so many
/// ticks before another one has its turn.
const TICKS_BEFORE_A_REST: u8 = 4;

/// A file whose own data is still searched.
pub(in crate::discovery::engine) struct WaitingFile {
    key: ObjectKey,
    path: String,
    /// Begun already. It rests while other files have their turn.
    search: Option<FileTableSearch>,
    /// A program can use the file with its exports hooked only.
    late: bool,
    /// The ticks it had since its last rest.
    ticks: u8,
}

impl WaitingFile {
    pub(super) fn key(&self) -> ObjectKey {
        self.key
    }
}

impl LearnState {
    pub(in crate::discovery::engine) fn is_searched(&self, key: ObjectKey) -> bool {
        self.file_searches.iter().any(|waiting| waiting.key == key)
    }

    /// A program goes on while the file `key` is searched.
    pub(in crate::discovery::engine) fn note_late_search(&mut self, key: ObjectKey) {
        let mut waiting = self.file_searches.iter_mut();
        if let Some(waiting) = waiting.find(|waiting| waiting.key == key) {
            waiting.late = true;
        }
    }

    pub(super) fn late_searches(&self) -> Vec<ObjectKey> {
        let waiting = self.file_searches.iter();
        waiting.filter(|it| it.late).map(|it| it.key).collect()
    }

    /// How many files have a search that is not at its end.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn files_searched(&self) -> usize {
        self.file_searches.len()
    }

    /// The tables that were read from the file `key` itself. A changed copy is
    /// another file under the same key: `file` says which of them is meant.
    #[expect(
        clippy::disallowed_fields,
        reason = "a staged file is known by its number, and are_apart tells a copy from it"
    )]
    pub(in crate::discovery::engine) fn tables_read_from_file(
        &self,
        inputs: &CaptureInputs,
        key: ObjectKey,
        file: Option<KernelFile>,
    ) -> impl Iterator<Item = &ScannedTable> {
        let modules = self.run_learned_modules.iter();
        modules
            .filter(move |module| module.key == key && module.is_read_from_file())
            .filter(move |module| !are_apart(inputs.kernel_file(key, &module.path), file))
            .flat_map(|module| &module.tables)
    }
}

/// A file does not tell where a function of another library is, and a process
/// does. Its reading of such a table takes the place of the file's, once it
/// has all that the file says of it.
pub(in crate::discovery::engine) fn prefer_tables_of_processes(
    rows: &mut [ScannedModule],
    pins: &PinnedObjects,
) {
    for index in 0..rows.len() {
        let row = &rows[index];
        if !row.is_read_from_file() || !row.tables.iter().any(|it| it.has_functions_elsewhere()) {
            continue;
        }
        let object = pins.id_of_scanned(row);
        let shown: Vec<bool> = (0..row.tables.len())
            .map(|table| {
                let mut others = rows.iter().filter(|it| !it.is_read_from_file());
                row.tables[table].has_functions_elsewhere()
                    && object.is_some()
                    && others.any(|other| {
                        pins.id_of_scanned(other) == object && says_all_of(other, row, table)
                    })
            })
            .collect();
        rows[index].keep_tables(|table, _| !shown[table]);
    }
}

/// Whether the row of a process has all that the file says of its table.
fn says_all_of(process: &ScannedModule, file: &ScannedModule, table: usize) -> bool {
    let told = &file.tables[table];
    let mut tables = process.tables.iter().enumerate();
    tables.any(|(index, shown)| {
        #[expect(
            clippy::disallowed_fields,
            reason = "both numbers are of one scan of one program"
        )]
        let same_function = |a: &ScannedEntry, b: &ScannedEntry| {
            (a.name, a.file_offset, a.object) == (b.name, b.file_offset, process.key)
        };
        let named = |by: &ScannedModule, at: usize| -> Vec<_> {
            let names = by.interfaces.iter().filter(|it| it.table == Some(at));
            names.map(|it| (it.name_class, it.flags)).collect()
        };
        let names = named(process, index);
        shown.file_offset.is_some()
            && (shown.file_offset, shown.version) == (told.file_offset, told.version)
            && shown.decoded_slot_count() >= told.decoded_slot_count()
            && (told.entries.iter())
                .all(|entry| (shown.entries.iter()).any(|it| same_function(it, entry)))
            && named(file, table).iter().all(|name| names.contains(name))
    })
}

impl Engine {
    /// The staged file, by the pin that stands behind it.
    fn staged_file(
        &self,
        key: ObjectKey,
        path: &str,
    ) -> Option<(PinnedObjectId, std::sync::Arc<std::fs::File>)> {
        let pins = &self.inputs.prearm_input()?.pins;
        let id = pins.id_for_prearm(key, path)?;
        Some((id, pins.file_for(id)?))
    }

    /// The tables of a staged file are to be looked for in the file itself.
    pub(in crate::discovery::engine) fn search_file(&mut self, key: ObjectKey, path: &str) {
        // A changed copy is another file under the same key.
        let own = self.inputs.kernel_file(key, path);
        let same = |of: ObjectKey, at: &str| {
            of == key && !are_apart(self.inputs.kernel_file(key, at), own)
        };
        let mut read = self.learn.run_learned_modules.iter();
        let mut searched = self.learn.file_searches.iter();
        #[expect(
            clippy::disallowed_fields,
            reason = "a staged file is known by its number, and are_apart tells a copy from it"
        )]
        if read.any(|it| it.is_read_from_file() && !it.tables.is_empty() && same(it.key, &it.path))
            || searched.any(|it| same(it.key, &it.path))
        {
            return;
        }
        self.learn.file_searches.push(WaitingFile {
            key,
            path: path.into(),
            search: None,
            late: false,
            ticks: 0,
        });
    }

    /// Goes on with one file. One that is not done gets behind the others, so
    /// that a large file holds up none of them.
    pub(in crate::discovery::engine) fn go_on_with_file_tables(&mut self) {
        self.go_on_with_file_tables_for(time_per_tick());
    }

    pub(in crate::discovery::engine) fn go_on_with_file_tables_for(
        &mut self,
        time: std::time::Duration,
    ) {
        if self.learn.file_searches.is_empty() {
            return;
        }
        // A stopped program waits for no other file than its own.
        let mut waiting = self.learn.file_searches.iter();
        let awaited = waiting.position(|it| self.a_stopped_program_waits_for(it.key));
        let mut first = self.learn.file_searches.remove(awaited.unwrap_or(0));
        if !self.go_on_with_file(&mut first, time) {
            first.ticks = (first.ticks + 1).min(TICKS_BEFORE_A_REST);
            let others = !self.learn.file_searches.is_empty();
            let had_its_turn = |search: &FileTableSearch| {
                others && (search.rests_easily() || first.ticks == TICKS_BEFORE_A_REST)
            };
            if first.search.as_ref().is_some_and(had_its_turn) {
                first.search.iter_mut().for_each(FileTableSearch::rest);
                first.ticks = 0;
                self.learn.file_searches.push(first);
            } else {
                self.learn.file_searches.insert(0, first);
            }
        }
        // Nothing is late while the programs that load the file are stopped.
        let mut searches = std::mem::take(&mut self.learn.file_searches);
        for waiting in &mut searches {
            waiting.late |= !self.a_stopped_program_waits_for(waiting.key);
        }
        self.learn.file_searches = searches;
    }

    /// Which of the objects `among` is the staged file.
    pub(super) fn object_of_file(
        &self,
        key: ObjectKey,
        path: &str,
        among: BTreeSet<PinnedObjectId>,
    ) -> Option<PinnedObjectId> {
        // Several processes can have the file; it is one object all the same.
        let planned: Vec<_> = among.into_iter().collect();
        let pins = self.publish.pinned();
        let own = self.inputs.kernel_file(key, path);
        let only = pins
            .resolve_exact_note_target(key, &planned)
            .or_else(|| pins.resolve_split_note_target(key, &planned));
        only.filter(|id| !are_apart(pins.kernel_file(*id), own))
            .or_else(|| {
                let staged = pins.id_for_prearm(key, path)?;
                planned.contains(&staged).then_some(staged)
            })
    }

    /// Where the staged file has functions that are in the plan now.
    fn hooked_places(&self, key: ObjectKey, path: &str) -> Vec<u64> {
        let plan = self.publish.plan();
        let planned = plan.modules.iter().map(|module| module.object);
        let file = self.object_of_file(key, path, planned.collect());
        let slots = plan.slots.iter();
        slots
            .filter(|slot| Some(slot.object) == file && plan.is_active(slot.index))
            .map(|slot| slot.file_offset)
            .collect()
    }

    /// Whether every function that the tables in the file `key` name is in
    /// the plan.
    pub(in crate::discovery::engine) fn table_of_file_is_planned(&self, key: ObjectKey) -> bool {
        let modules = self.learn.run_learned_modules.iter();
        #[expect(
            clippy::disallowed_fields,
            reason = "a staged file is known by its number, and are_apart tells a copy from it"
        )]
        let mut read = modules.filter(|it| it.key == key && it.is_read_from_file());
        read.all(|module| {
            let hooked = self.hooked_places(key, &module.path);
            let hooked: BTreeSet<u64> = hooked.into_iter().collect();
            let mut entries = module.tables.iter().flat_map(|table| &table.entries);
            entries.all(|entry| hooked.contains(&entry.file_offset))
        })
    }

    /// Says whether the search of `waiting` is at its end.
    fn go_on_with_file(&mut self, waiting: &mut WaitingFile, time: std::time::Duration) -> bool {
        let (key, path) = (waiting.key, &waiting.path);
        let Some((id, file)) = self.staged_file(key, path) else {
            return true;
        };
        let mut search = match waiting.search.take() {
            Some(search) => search,
            None => {
                let (hooks, view) = (self.inputs.hooks(), Self::RUN_LEARNED_VIEW_ID);
                match FileTableSearch::start(&file, key, path, hooks, view) {
                    Ok(search) => search,
                    Err(end) => {
                        self.name_early_end(end);
                        return true;
                    }
                }
            }
        };
        if !search.pass(&file, crate::clock::now() + time) {
            waiting.search = Some(search);
            return false;
        }
        let (module, end) = search.finish();
        let pins = self.inputs.prearm_input().map(|input| &input.pins);
        let same = pins.is_some_and(|pins| {
            let changed = pins.changed_among([id]);
            changed.is_ok_and(|changed| changed.is_empty())
        });
        let full =
            self.learn.run_learned_modules.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP;
        self.name_early_end(end);
        let Some(module) = module.filter(|_| same && !full) else {
            return true;
        };
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: {} function tables read from the file {}",
                module.tables.len(),
                crate::render::escape_controls(path),
            );
        }
        // A scan can have hooked the table before.
        let mut hooked = self.proved_exports(key, path);
        hooked.extend(self.hooked_places(key, path));
        let mut entries = module.tables.iter().flat_map(|table| &table.entries);
        if waiting.late && entries.any(|entry| !hooked.contains(&entry.file_offset)) {
            self.name_unread_table(key);
        }
        self.learn.run_learned_modules.push(module);
        self.publish.note_plan_moved();
        self.learn.learned_unapplied = true;
        self.learn.learned_frame_owed = true;
        true
    }

    fn name_early_end(&mut self, end: Option<EarlyEnd>) {
        let reason = match end {
            None => return,
            Some(EarlyEnd::AllowanceSpent) => {
                crate::report_reasons::LEARNED_TABLE_SEARCH_ENDED_REASON
            }
            Some(EarlyEnd::MoreThanAProvider) => {
                crate::report_reasons::LEARNED_TABLE_TOO_MANY_REASON
            }
            Some(EarlyEnd::CutShort) => crate::report_reasons::LEARNED_TABLE_CUT_SHORT_REASON,
        };
        self.mark_partial(crate::render::LEARNED_SKIP_SUBJECT, reason);
    }

    /// Reads the files named by `--prearm-module` to their end, before the
    /// capture starts.
    pub(in crate::discovery::engine) fn read_tables_of_named_files(&mut self) {
        let named = self.inputs.prearm_input().into_iter();
        let named: Vec<_> = named
            .flat_map(|input| &input.inputs)
            .map(|input| (input.key, input.path.clone()))
            .collect();
        self.read_tables_of(&named, false);
        // The first plan takes them; nothing is owed to a later one.
        self.learn.learned_unapplied = false;
        self.learn.learned_frame_owed = false;
    }

    /// Reads the tables of these staged inputs. A pass that pins listed
    /// files late reads only what it pinned: inputs the startup already
    /// searched are not searched again. `late` marks the searches late:
    /// programs run while they are read, so their calls may be missing.
    /// The startup reads with nothing hooked yet, so nothing is late.
    pub(in crate::discovery::engine) fn read_tables_of(
        &mut self,
        named: &[(ObjectKey, String)],
        late: bool,
    ) {
        for (key, path) in named {
            self.search_file(*key, path);
            if late {
                self.learn.note_late_search(*key);
            }
            while !self.learn.file_searches.is_empty() {
                self.go_on_with_file_tables();
                // Every turn marks what still waits as late; at the start
                // no program runs beside unset hooks.
                if !late {
                    for waiting in &mut self.learn.file_searches {
                        waiting.late = false;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
pub(in crate::discovery::engine) mod turn_time {
    use std::{cell::Cell, time::Duration};

    thread_local! {
        static TIME: Cell<Duration> = const { Cell::new(Duration::from_secs(5)) };
    }

    pub(super) fn of_this_test() -> Duration {
        TIME.get()
    }

    pub(in crate::discovery::engine) fn set(time: Duration) {
        TIME.set(time);
    }
}
