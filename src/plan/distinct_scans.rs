//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Repeated scans of one provider file.

use super::*;
use crate::discovery::scan::ScannedModule;
use std::sync::Arc;

/// The scans that can change the plan, in order: a scan that repeats an
/// earlier one of the same object is left out. A system scan lists a provider
/// once for every process that maps it, and those copies add nothing: merge
/// joins targets, tables, surfaces and skips of one object as sets. Without
/// this every rebuild would lower and join the whole table set once for each
/// process on the machine.
pub(super) fn distinct_scans(scanned: &[ReconciledModule]) -> Vec<&ReconciledModule> {
    #[cfg(test)]
    if reclaim_visits::uses_reference() {
        return scanned.iter().collect();
    }
    let mut kept: BTreeMap<PinnedObjectId, Vec<&ReconciledModule>> = BTreeMap::new();
    scanned
        .iter()
        .filter(|module| {
            let known = kept.entry(module.object).or_default();
            let repeated = known.iter().any(|earlier| repeats(earlier, module));
            if !repeated {
                known.push(module);
            }
            !repeated
        })
        .collect()
}

/// Whether two scans of one object say the same to the plan. The patterns
/// name every field, so a new one must be placed: what only tells whose scan
/// it is and where the file was mapped stays out, all else must be equal.
fn repeats(earlier: &ReconciledModule, later: &ReconciledModule) -> bool {
    let ReconciledModule {
        scanned,
        object,
        entry_objects,
        forward_verified,
        exports,
        getter_present,
        witness_fault,
    } = earlier;
    let ScannedModule {
        mapped_identity: _,
        key_is_identity: _,
        view: _,
        mount_namespace: _,
        key,
        double_loaded,
        module_hint,
        same_file_loads,
        pre_copy_up: _,
        path,
        tables_scan_finished,
        tables_decode_stopped: _,
        table_decode_attempted: _,
        decoder_abi: _,
        exports: _,
        tables,
        interfaces,
    } = scanned;
    let other = &later.scanned;
    *object == later.object
        && *key == other.key
        && *double_loaded == other.double_loaded
        && *module_hint == other.module_hint
        && *same_file_loads == other.same_file_loads
        && *tables_scan_finished == other.tables_scan_finished
        && *getter_present == later.getter_present
        && *witness_fault == later.witness_fault
        && *path == other.path
        && *interfaces == other.interfaces
        && (Arc::ptr_eq(exports, &later.exports) || *exports == later.exports)
        && *entry_objects == later.entry_objects
        && *forward_verified == later.forward_verified
        && tables.len() == other.tables.len()
        && tables
            .iter()
            .zip(&other.tables)
            .all(|(earlier, later)| table_repeats(earlier, later))
}

/// A table without a file offset is never a repeat: nothing proves that two
/// processes show the same one, so merge admits each on its own.
fn table_repeats(earlier: &ScannedTable, later: &ScannedTable) -> bool {
    let ScannedTable {
        version,
        walk,
        entries,
        null_entries,
        unpinned,
        address: _,
        file_offset,
        live_return,
        manifest_supported,
        extension_impossible,
    } = earlier;
    file_offset.is_some()
        && *file_offset == later.file_offset
        && *version == later.version
        && *walk == later.walk
        && *live_return == later.live_return
        && *manifest_supported == later.manifest_supported
        && *extension_impossible == later.extension_impossible
        && *entries == later.entries
        && *null_entries == later.null_entries
        && *unpinned == later.unpinned
}
