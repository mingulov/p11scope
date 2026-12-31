//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Tables a getter was seen returning, kept across a memory scan.

use super::*;
use crate::discovery::scan::duplicate_exec_load_count;

/// The modules of `view` that a complete scan would lose tables of.
///
/// A scan reads file-backed data only. A table that a provider builds in
/// `.bss` or on the heap is known from its getter's return alone, so a scan
/// that does not show it says nothing about it: without this its hooks were
/// removed at the next library load, while the program went on calling through
/// it. A module that is not in `found` is given back whole: whether its file is
/// still mapped is for the caller to see, because a scan leaves out a file that
/// exports no getter without a word.
fn returned_tables_not_scanned<'a>(
    retained: impl IntoIterator<Item = &'a ScannedModule>,
    found: &[ScannedModule],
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
        let mut kept = module.clone();
        // How often the file is loaded and where its search stopped is for the
        // new scan to say; a merge would keep the old answer for ever.
        if same_file.is_some() {
            set_loads(&mut kept, 1);
        }
        kept.tables_decode_stopped = false;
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

fn set_loads(module: &mut ScannedModule, loads: u32) {
    module.same_file_loads = loads;
    module.double_loaded = loads >= 2;
}

impl Engine {
    /// Puts back into `found`, the new scan of the view at `position`, the
    /// returned tables that a scan cannot see. Their files must still be
    /// mapped, and are opened and identified again, so a changed one is not
    /// carried on.
    pub(in crate::discovery::engine) fn keep_returned_tables(
        &mut self,
        position: usize,
        found: &mut Vec<ScannedModule>,
        fresh_pins: &mut PinnedObjects,
        skipped: &mut Vec<Skipped>,
    ) {
        let view = &self.view_table.views()[position];
        let view_id = view.id();
        let mut returned = returned_tables_not_scanned(
            self.publish.modules().iter().map(|module| &module.scanned),
            found,
            view_id,
        );
        let not_found = |module: &ScannedModule| is_newly_observed_module(found, module);
        // The path does not tell: a replaced file has the path of the old one.
        // A map that cannot be read does not say that a file is gone.
        if returned.iter().any(not_found)
            && let Ok(maps) = Self::read_maps(view, &mut self.budget)
            && !maps.is_empty()
        {
            returned.retain_mut(|module| {
                if !not_found(module) {
                    return true;
                }
                #[expect(
                    clippy::disallowed_fields,
                    reason = "one program: its own mappings are compared"
                )]
                let rows: Vec<_> = maps
                    .iter()
                    .filter(|row| ObjectKey::of(row) == module.key)
                    .collect();
                set_loads(module, duplicate_exec_load_count(&rows));
                !rows.is_empty()
            });
        }
        if returned.is_empty() {
            return;
        }
        match pin_scanned_view_objects_with_table(
            view,
            &returned,
            &mut self.budget,
            None,
            self.handles.filer(),
            DeferredReason::Live,
        ) {
            Ok((pins, pin_skips)) => {
                skipped.extend(pin_skips);
                skipped.extend(fresh_pins.absorb(pins));
                for module in returned {
                    self.merge_tables_marked(found, module);
                }
            }
            // A process that ended makes no more calls through them.
            Err(_) if self.exit_proven(view_id) => {}
            Err(error) => self.mark_partial("live export discovery", &error),
        }
    }
}

#[cfg(test)]
#[path = "returned_tables_tests.rs"]
mod tests;
