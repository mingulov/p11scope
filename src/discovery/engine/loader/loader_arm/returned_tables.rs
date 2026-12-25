//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Tables a getter was seen returning, kept across a memory scan.

use super::*;

/// The modules of `view` that a complete scan would lose tables of.
///
/// A scan reads file-backed data only. A table that a provider builds in
/// `.bss` or on the heap is known from its getter's return alone, so a scan
/// that does not show it says nothing about it: without this its hooks were
/// removed at the next library load, while the program went on calling through
/// it. The file must still be mapped: the scan found it, or names it as a file
/// whose tables it cannot know.
pub(super) fn returned_tables_not_scanned<'a>(
    retained: impl IntoIterator<Item = &'a ScannedModule>,
    found: &[ScannedModule],
    skipped: &[Skipped],
    view: ProcessViewId,
) -> Vec<ScannedModule> {
    let mut lost = Vec::new();
    for module in retained {
        if module.view != view || !module.tables.iter().any(|table| table.live_return) {
            continue;
        }
        let same_file = found
            .iter()
            .find(|scanned| !is_newly_observed_module(std::slice::from_ref(module), scanned));
        let mapped = same_file.is_some()
            || skipped.iter().any(|skip| {
                skip.subject == module.path
                    && crate::discovery::scan::names_unknown_tables(&skip.reason)
            });
        if !mapped {
            continue;
        }
        let mut kept = module.clone();
        let mut places = Vec::with_capacity(module.tables.len());
        kept.tables.clear();
        for table in &module.tables {
            let lost = table.live_return
                && !same_file.is_some_and(|scanned| scanned.tables.contains(table));
            places.push(lost.then_some(kept.tables.len()));
            if lost {
                kept.tables.push(table.clone());
            }
        }
        if kept.tables.is_empty() {
            continue;
        }
        kept.interfaces.retain_mut(|interface| {
            interface.table = interface
                .table
                .and_then(|index| places.get(index).copied().flatten());
            interface.table.is_some()
        });
        lost.push(kept);
    }
    lost
}

#[cfg(test)]
#[path = "returned_tables_tests.rs"]
mod tests;
