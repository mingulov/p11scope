//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Whether a scan read the function lists of a library to their end.

use std::collections::BTreeMap;

/// The gap row of a library whose function list the scan did not read whole.
pub(super) const LIST_NOT_READ: &str = "calls may be missing: its function list was not fully read";

/// A place in a file holds one table: the longest reading of it counts, as in
/// the other commands, and a shorter one is not a second list.
pub(super) fn list_not_read(object: &crate::inspect_system::CatalogObject) -> bool {
    let mut places: BTreeMap<_, (usize, bool)> = BTreeMap::new();
    let tables = object.observations.iter().flat_map(|seen| {
        let judged = |(index, table)| (table, seen.walks.get(index).copied());
        seen.tables.iter().enumerate().map(judged)
    });
    for (table, judged) in tables {
        let walk = judged.unwrap_or(table.walk);
        let read = crate::manifest_input::walk_read_the_table(walk);
        let at = (table.version, table.file_offset);
        let best = places.entry(at).or_insert((table.entries.len(), read));
        if table.entries.len() > best.0 {
            *best = (table.entries.len(), read);
        } else if table.entries.len() == best.0 {
            best.1 |= read;
        }
    }
    places.values().any(|(_, read)| !read)
}
