//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Function tables read from a provider file itself, for files that were
//! learned while the capture runs and for files the operator named. They join
//! the tables learned from short-lived processes, so the functions behind them
//! are hooked for every later process, however short it lives.

use super::*;
use crate::discovery::scan::{FileTableSearch, FileTables};

/// A search that goes on in the next tick.
pub(in crate::discovery::engine) struct WaitingSearch {
    path: String,
    search: FileTableSearch,
}

/// How far the reading of one file came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FileReading {
    /// Every table of the file is known.
    Whole,
    /// It goes on in the next tick.
    Waits,
    /// Tables may be left that only a living process can show.
    Open,
}

impl LearnState {
    /// The tables that were read from the file `key` itself.
    pub(super) fn tables_read_from_file(
        &self,
        key: ObjectKey,
    ) -> impl Iterator<Item = &ScannedTable> {
        let modules = self.run_learned_modules.iter();
        modules
            .filter(move |module| module.key == key && module.is_read_from_file())
            .flat_map(|module| &module.tables)
    }
}

impl Engine {
    /// The staged file, by the pin that stands behind it.
    fn staged_file(&self, key: ObjectKey, path: &str) -> Option<(PinnedObjectId, &std::fs::File)> {
        let pins = &self.inputs.prearm_input()?.pins;
        let id = pins.id_for_prearm(key, path)?;
        Some((id, pins.file_for(id)?))
    }

    /// Looks for the tables of a staged file in the file itself, one pass for
    /// now.
    pub(super) fn read_tables_of_file(&mut self, key: ObjectKey, path: &str) -> FileReading {
        let mut known = self.learn.run_learned_modules.iter();
        if let Some(known) = known.find(|module| module.key == key && module.is_read_from_file()) {
            return if known.tables_scan_finished {
                FileReading::Whole
            } else {
                FileReading::Open
            };
        }
        if self.learn.file_searches.contains_key(&key) {
            return FileReading::Waits;
        }
        let hooks = self.inputs.hooks();
        let search = self.staged_file(key, path).and_then(|(_, file)| {
            FileTableSearch::start(file, key, path, hooks, Self::RUN_LEARNED_VIEW_ID)
        });
        match search {
            Some(search) => self.go_on_with_file(key, path.into(), search),
            None => FileReading::Open,
        }
    }

    fn go_on_with_file(
        &mut self,
        key: ObjectKey,
        path: String,
        mut search: FileTableSearch,
    ) -> FileReading {
        let Some((id, file)) = self.staged_file(key, &path) else {
            return FileReading::Open;
        };
        if !search.pass(file) {
            let waiting = WaitingSearch { path, search };
            self.learn.file_searches.insert(key, waiting);
            return FileReading::Waits;
        }
        let FileTables { module, whole } = search.finish();
        let pins = self.inputs.prearm_input().map(|input| &input.pins);
        let changed = pins.is_none_or(|pins| {
            pins.changed_among([id])
                .map_or(true, |changed| !changed.is_empty())
        });
        let Some(module) = module.filter(|_| !changed) else {
            return FileReading::Open;
        };
        if self.learn.run_learned_modules.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            // The tables of a living process are still read.
            return FileReading::Open;
        }
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: {} function tables read from the file {}{}",
                module.tables.len(),
                crate::render::escape_controls(&path),
                if whole {
                    ""
                } else {
                    "; others need a running program"
                },
            );
        }
        self.learn.run_learned_modules.push(module);
        self.publish.note_plan_moved();
        self.learn.learned_unapplied = true;
        self.learn.learned_frame_owed = true;
        if whole {
            FileReading::Whole
        } else {
            FileReading::Open
        }
    }

    /// Goes on with the files that are too large for one tick, one pass each.
    pub(in crate::discovery::engine) fn go_on_with_file_tables(&mut self) {
        for (key, waiting) in std::mem::take(&mut self.learn.file_searches) {
            if self.go_on_with_file(key, waiting.path, waiting.search) == FileReading::Whole {
                // Its exported functions were hooked before, the others are now.
                self.settle_file_read_late(key);
            }
        }
    }

    /// Reads the files named by `--prearm-module` to their end, before the
    /// capture starts.
    pub(in crate::discovery::engine) fn read_tables_of_named_files(&mut self) {
        let named = self.inputs.prearm_input().into_iter();
        let named: Vec<_> = named
            .flat_map(|input| &input.inputs)
            .map(|input| (input.key, input.path.clone()))
            .collect();
        for (key, path) in named {
            self.read_tables_of_file(key, &path);
        }
        while !self.learn.file_searches.is_empty() {
            self.go_on_with_file_tables();
        }
        // The first plan takes them; nothing is owed to a later one.
        self.learn.learned_unapplied = false;
        self.learn.learned_frame_owed = false;
    }
}
