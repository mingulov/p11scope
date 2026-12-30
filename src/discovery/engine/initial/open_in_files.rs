//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Tables that a file told only a part of. The report keeps all that was ever
//! known of a provider. What such a table lacks is known until a process shows
//! the table, and then it was never missing.

use super::*;

/// What the report has only because a file did not tell all of a table.
#[derive(Debug, Clone, Default, PartialEq)]
pub(in crate::discovery::engine) struct OpenInFiles {
    tables: Vec<TableOccurrence>,
    missing: Vec<DecodedOccurrence>,
}

impl CaptureHistory {
    /// Takes back what the last merge had from such tables. The merge that
    /// follows adds what is still open.
    pub(super) fn forget_open_tables(&mut self) {
        let open = std::mem::take(&mut self.open_in_files);
        for key in open.tables {
            self.tables.remove(&key);
        }
        for key in open.missing {
            self.decoded.remove(&key);
            self.skips.remove(&key);
        }
    }

    /// Whether a process showed the table that a file of `module` tells only a
    /// part of. That stays true when the process is gone.
    pub(super) fn was_shown(&self, module: plan::ModuleId, table: &ScannedTable) -> bool {
        // The file's own row was taken back before.
        table.has_functions_elsewhere()
            && self.tables.iter().any(|(key, known)| {
                matches!(key, TableOccurrence::Scan { .. })
                    && key.module() == module
                    && (known.version, known.file_offset) == (table.version, table.file_offset)
                    && known.entries >= table.entries.len()
            })
    }

    /// A place in a file holds one table. A reading that got fewer of its
    /// functions than another one is not a second table there. What it proved
    /// about the table stays.
    pub(super) fn drop_shorter_readings(&mut self) {
        let place = |key: &TableOccurrence| match *key {
            TableOccurrence::Scan {
                module,
                version,
                entries,
                file_offset: Some(at),
                ..
            } => Some(((module, version, at), entries)),
            _ => None,
        };
        let mut longest = BTreeMap::new();
        for (at, entries) in self.tables.keys().filter_map(place) {
            let most = longest.entry(at).or_insert(entries);
            *most = entries.max(*most);
        }
        let mut proven = BTreeMap::new();
        self.tables.retain(|key, table| {
            let Some((at, entries)) = place(key) else {
                return true;
            };
            let keep = longest.get(&at) == Some(&entries);
            if !keep {
                let (linked, agreeing) = proven.entry(at).or_insert(("heuristic", None));
                if table.linkage != "heuristic" {
                    *linked = table.linkage;
                }
                *agreeing = table.exports_agreeing.max(*agreeing);
            }
            keep
        });
        for (key, table) in &mut self.tables {
            let found = place(key).and_then(|(at, _)| proven.get(&at));
            let Some(&(linked, agreeing)) = found else {
                continue;
            };
            if table.linkage == "heuristic" {
                table.linkage = linked;
            }
            table.exports_agreeing = table.exports_agreeing.max(agreeing);
        }
    }

    pub(super) fn note_open_table(&mut self, key: TableOccurrence, table: &ScannedTable) {
        if table.has_functions_elsewhere() {
            self.open_in_files.tables.push(key);
        }
    }

    pub(super) fn note_missing(&mut self, key: &DecodedOccurrence, missing: &Skipped) {
        if crate::discovery::scan::is_another_library_reason(&missing.reason) {
            self.open_in_files.missing.push(key.clone());
        }
    }
}
