//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Provider data read while the program loader still works on the file. The
//! loader fills in most function addresses after it maps the file. A scan
//! can come in between: then the words are link-time numbers, and in a
//! program loaded at a low fixed address such a number can fall on one of
//! its functions.

use super::*;
use scopekit_elf::{Extent, LoaderFilledSpan, read_loader_filled_span};

/// Skip reason for a file whose tables the loader has not finished. It is a
/// "no table found" reason, so the owed rescan withdraws it.
pub(crate) fn unfinished_tables_reason() -> String {
    format!(
        "{NO_TABLE_FOUND_MARKER} that the program loader had finished filling in; \
         calls through its tables were not observed"
    )
}

/// What the loader still has to do in one file's data, as read by one scan.
#[derive(Debug, Default)]
pub(in crate::discovery::scan) struct LoaderWork {
    /// By snapshot index. Empty once the loader has finished.
    spans: BTreeMap<usize, LoaderFilledSpan>,
    /// The pass had no allowance to look: nothing read now is proven.
    refused: bool,
}

impl LoaderWork {
    /// Looks whether the loader still works on `file` (the object `key`), and
    /// if so completes `snapshots`: each word whose loaded value follows from
    /// the file and its load address gets that value now, so its tables are
    /// known before the first call. A file whose relocations cannot be read
    /// is taken as it is.
    pub(in crate::discovery::scan) fn complete(
        file: &File,
        key: ObjectKey,
        layout: LinuxLayout,
        snapshots: &mut [DataSnapshot],
        maps: &MapIndex<'_>,
        budget: &mut CaptureWorkBudget,
    ) -> Self {
        let mut work = Self::default();
        let mut read = |snapshot: &DataSnapshot, extent| {
            let Resolved::File {
                device,
                inode,
                file_offset,
                ..
            } = maps.resolve(snapshot.base)
            else {
                return None;
            };
            if (ObjectKey { device, inode }) != key {
                return None;
            }
            let len = snapshot.bytes.len() as u64;
            read_loader_filled_span(file, file_offset, len, extent, &mut |bytes| {
                debit_window_io(budget, bytes).inspect_err(|_| work.refused = true)
            })
            .ok()
        };
        // The loader's last words tell. When none of them is in this data,
        // only the whole list can.
        let ends: Vec<_> = (snapshots.iter())
            .filter_map(|snapshot| Some((snapshot, read(snapshot, Extent::Ends)?)))
            .collect();
        let at_work = ends
            .iter()
            .any(|(snapshot, span)| span.unfinished_in(&words_of(snapshot, layout), snapshot.base))
            || ends.iter().all(|(_, span)| span.is_empty());
        if !at_work {
            return work;
        }
        let mut spans = BTreeMap::new();
        for snapshot in snapshots {
            let Some(span) = read(snapshot, Extent::All) else {
                continue;
            };
            let mut words = words_of(snapshot, layout);
            if span.complete(&mut words, snapshot.base) > 0 {
                let width = layout.word_bytes();
                for (bytes, word) in snapshot.bytes.chunks_exact_mut(width).zip(words) {
                    bytes.copy_from_slice(&word.to_le_bytes()[..width]);
                }
            }
            spans.insert(snapshot.index, span);
        }
        work.spans = spans;
        work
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
                !span.unfinished_among(slots, &words, snapshot.base)
            });
        } else if self.refused {
            tables.clear();
        }
        tables.len() < before
    }

    /// Whether words only the loader can fill in are still open anywhere: a
    /// table missing from this data may be there once it has finished.
    pub(in crate::discovery::scan) fn proves_no_absence(
        &self,
        snapshots: &[DataSnapshot],
        layout: LinuxLayout,
    ) -> bool {
        self.refused
            || snapshots.iter().any(|snapshot| {
                (self.spans.get(&snapshot.index)).is_some_and(|span| {
                    span.unfinished_in(&words_of(snapshot, layout), snapshot.base)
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
