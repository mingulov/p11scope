//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Provider data read while the program loader still works on the file. The
//! loader fills in most function addresses after it maps the file. A scan
//! can come in between: then the words are link-time numbers, and in a
//! program loaded at a low fixed address such a number can fall on one of
//! its functions.

use super::*;
use scopekit_elf::{FileMapping, LoaderFilledError, LoaderFilledSpan, read_loader_filled};

/// Skip reason for a file whose tables the loader has not finished. It is a
/// "no table found" reason, so the owed rescan withdraws it.
pub(crate) fn unfinished_tables_reason() -> String {
    format!(
        "{NO_TABLE_FOUND_MARKER} that the program loader had finished filling in; \
         calls through its tables were not observed"
    )
}

/// Skip reason for a table that waited for the loader when its process ended,
/// ran another program or dropped the file. Unlike a scan's own row, a later
/// table of the same file in another process does not make it untrue.
pub(crate) fn unread_tables_reason() -> String {
    "a function table was not read again before its process changed or ended; \
     calls through it may be missing"
        .into()
}

/// Skip reason for a file whose relocations are more than a scan reads. It
/// depends on the file alone, so no rescan is owed.
pub(crate) fn refused_tables_reason() -> String {
    "the file has more relocations than one scan reads, so its function tables \
     could not be checked; calls through them were not observed"
        .into()
}

/// Whether a row says that no function table of its file is known.
pub(crate) fn names_unknown_tables(reason: &str) -> bool {
    reason.contains(NO_TABLE_FOUND_MARKER)
        || reason == unread_tables_reason()
        || reason == refused_tables_reason()
}

/// The row for a file that gave no table: refused for its relocations, not
/// finished by the loader, or read to the end without one.
pub(in crate::discovery::scan) fn no_table_row(
    path: &str,
    hinted: bool,
    refused: bool,
    unfinished: bool,
) -> Skipped {
    let reason = if refused {
        refused_tables_reason()
    } else if unfinished {
        unfinished_tables_reason()
    } else {
        no_table_found_reason(path, hinted)
    };
    scan_skip(path, reason)
}

/// The words of one file's data that the loader fills in, for one scan.
#[derive(Debug, Default)]
pub(in crate::discovery::scan) struct LoaderWork {
    /// By snapshot index.
    spans: BTreeMap<usize, LoaderFilledSpan>,
    /// The pass had no allowance to look, or the file asks for too much:
    /// nothing read now is proven.
    refused: bool,
    /// The refusal is the file's: looking again changes nothing.
    too_much: bool,
}

impl LoaderWork {
    /// Reads what the loader fills in where the process maps `file` by
    /// `mappings`, and completes `snapshots`: each word whose loaded value
    /// follows from the file and its load address gets that value now, so its
    /// tables are known before the first call. A file whose relocations cannot
    /// be read is taken as it is.
    pub(in crate::discovery::scan) fn complete(
        file: &File,
        mappings: &[&MapEntry],
        layout: LinuxLayout,
        snapshots: &mut [DataSnapshot],
        budget: &mut CaptureWorkBudget,
    ) -> Self {
        let mut work = Self::default();
        let mappings: Vec<_> = (mappings.iter())
            .map(|entry| FileMapping {
                start: entry.start,
                end: entry.end,
                offset: entry.file_offset,
            })
            .collect();
        let ranges: Vec<_> = (snapshots.iter())
            .map(|snapshot| (snapshot.base, snapshot.bytes.len() as u64))
            .collect();
        let spans = read_loader_filled(file, &mappings, &ranges, &mut |bytes| {
            debit_window_io(budget, bytes).inspect_err(|_| work.refused = true)
        });
        if spans == Err(LoaderFilledError::TooMuchWork) {
            work.refused = true;
            work.too_much = true;
        }
        for (snapshot, span) in snapshots.iter_mut().zip(spans.unwrap_or_default()) {
            let mut words = words_of(snapshot, layout);
            span.clear_dead(&mut words);
            span.complete(&mut words);
            let width = layout.word_bytes();
            for (bytes, word) in snapshot.bytes.chunks_exact_mut(width).zip(words) {
                bytes.copy_from_slice(&word.to_le_bytes()[..width]);
            }
            work.spans.insert(snapshot.index, span);
        }
        work
    }

    /// Whether the file has more relocations than a scan reads.
    pub(in crate::discovery::scan) fn refused_for_good(&self) -> bool {
        self.too_much
    }

    /// Drops each of `tables`, decoded from `snapshot`, that holds a word only
    /// the loader can fill in and has not yet. Says whether there was one.
    pub(in crate::discovery::scan) fn drop_open(
        &self,
        tables: &mut Vec<ScannedTable>,
        snapshot: &DataSnapshot,
        layout: LinuxLayout,
    ) -> bool {
        let before = tables.len();
        if let Some(span) = self.spans.get(&snapshot.index) {
            let width = layout.word_bytes();
            let words = words_of(snapshot, layout);
            tables.retain(|table| {
                let first = table.address.saturating_sub(snapshot.base) as usize / width;
                let slots = first..first + table.decoded_slot_count() + 1;
                !span.unfinished(slots, &words)
            });
        } else if self.refused {
            tables.clear();
        }
        tables.len() < before && !self.too_much
    }

    /// Whether `snapshot` holds what looks like a function table whose first
    /// functions only the loader knows: a version, and then nothing but such
    /// words, empty ones and addresses of code. Such words are often zero, so
    /// no table is decoded there.
    pub(in crate::discovery::scan) fn holds_open_table(
        &self,
        snapshot: &DataSnapshot,
        layout: LinuxLayout,
        is_code: impl Fn(u64) -> bool,
    ) -> bool {
        const FEWEST_FUNCTIONS: usize = 67;
        let Some(span) = self.spans.get(&snapshot.index) else {
            return self.refused;
        };
        let words = words_of(snapshot, layout);
        let open = |slot: usize| span.unfinished(slot..slot + 1, &words);
        let mut tables = words.windows(FEWEST_FUNCTIONS + 1).enumerate();
        tables.any(|(at, table)| {
            table[0] >> 16 == 0
                && matches!(table[0] & 0xff, 2 | 3)
                && (at + 1..at + 5).all(open)
                && (table.iter().enumerate().skip(5))
                    .all(|(slot, word)| *word == 0 || is_code(*word) || open(at + slot))
        })
    }

    /// Whether words only the loader can fill in are still open anywhere: a
    /// table missing from this data may be there once it has finished.
    pub(in crate::discovery::scan) fn proves_no_absence(
        &self,
        snapshots: &[DataSnapshot],
        layout: LinuxLayout,
    ) -> bool {
        self.refused && !self.too_much
            || snapshots.iter().any(|snapshot| {
                (self.spans.get(&snapshot.index)).is_some_and(|span| {
                    let words = words_of(snapshot, layout);
                    span.unfinished(0..words.len(), &words)
                })
            })
    }
}

fn words_of(snapshot: &DataSnapshot, layout: LinuxLayout) -> Vec<u64> {
    let width = layout.word_bytes();
    (0..snapshot.bytes.len() / width)
        .map_while(|index| read_word_le(&snapshot.bytes, layout, index * width).ok())
        .collect()
}
