//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

fn table(address: u64, live_return: bool) -> ScannedTable {
    ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address,
        file_offset: (!live_return).then_some(address),
        live_return,
        manifest_supported: false,
        extension_impossible: false,
    }
}

fn module(tables: Vec<ScannedTable>, linked: Option<usize>) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: true,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables,
        interfaces: vec![ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: linked,
        }],
    }
}

fn lost(known: ScannedModule, found: &[ScannedModule], skipped: &[Skipped]) -> Vec<ScannedModule> {
    returned_tables_not_scanned([&known], found, skipped, ProcessViewId::for_test(0))
}

fn skip(reason: &str) -> Vec<Skipped> {
    vec![Skipped {
        subject: "/opt/p.so".into(),
        reason: reason.into(),
    }]
}

/// The scan names the file but cannot see its table: the table stays, with
/// the interface that leads to it, and nothing the scan could have seen does.
#[test]
fn a_returned_table_outlives_a_scan_that_cannot_see_it() {
    let known = module(vec![table(1, false), table(2, true)], Some(1));
    let named = skip(crate::discovery::scan::NO_TABLE_FOUND_MARKER);
    for (found, skipped) in [(vec![], named), (vec![module(vec![], None)], vec![])] {
        let kept = lost(known.clone(), &found, &skipped);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].tables, [table(2, true)]);
        assert_eq!(kept[0].interfaces[0].table, Some(0));
    }
}

/// An unloaded file, a table the scan found itself, one that only a scan ever
/// showed, and a table of another process are not carried on.
#[test]
fn a_scan_still_ends_what_it_can_judge() {
    let returned = module(vec![table(2, true)], None);
    assert!(lost(returned.clone(), &[], &[]).is_empty(), "unloaded");
    assert!(lost(returned.clone(), &[], &skip("another reason")).is_empty());
    assert!(lost(returned.clone(), std::slice::from_ref(&returned), &[]).is_empty());
    let scanned = module(vec![table(1, false)], Some(0));
    assert!(lost(scanned, &[module(vec![], None)], &[]).is_empty());
    let mut other = returned;
    other.view = ProcessViewId::for_test(1);
    assert!(lost(other, &[module(vec![], None)], &[]).is_empty());
}
