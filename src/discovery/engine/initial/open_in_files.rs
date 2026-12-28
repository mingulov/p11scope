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

    pub(super) fn note_open_table(&mut self, key: TableOccurrence, table: &ScannedTable) {
        if table.has_functions_elsewhere() {
            self.open_in_files.tables.push(key);
        }
    }

    pub(super) fn note_missing(&mut self, key: &DecodedOccurrence, missing: &Skipped) {
        if missing.reason == IN_ANOTHER_LIBRARY_REASON {
            self.open_in_files.missing.push(key.clone());
        }
    }
}
