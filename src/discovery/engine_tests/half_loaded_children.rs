//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Children of a run that load the same provider one after another, each
//! first seen while the program loader still works on it.
use super::*;
use crate::test_support::half_loaded::{HalfLoadable, Symbols};

/// Watches `child`, scans it once and returns (still watched, learned
/// tables).
fn scan(engine: &mut Engine, cgroup: &std::path::Path, child: u32, now: u64) -> (bool, usize) {
    let me = std::process::id();
    std::fs::write(cgroup.join("cgroup.procs"), format!("{me}\n{child}\n")).unwrap();
    engine.owned_tree_watch(Some(now));
    let tables = (engine.learn.run_learned_modules.iter())
        .map(|module| module.tables.len())
        .sum();
    (
        engine.owned_watch.owned_watch_unproven.contains_key(&child),
        tables,
    )
}

#[test]
fn a_file_is_not_learned_from_children_whose_loader_is_still_at_work() {
    let files = HalfLoadable::new(Symbols::InTheList);
    let first = files.start();
    let (dir, mut engine) = watch_engine_with_member(first.pid());
    let mut now = 1_000;
    let mut scan = |child: u32| {
        now += 1_000_000_000;
        scan(&mut engine, dir.path(), child, now)
    };
    // The first child ends unfinished: nothing is learned from it.
    assert_eq!(scan(first.pid()), (true, 0));
    drop(first);
    // The second is read again until its loader is done.
    let mut second = files.start();
    assert_eq!(scan(second.pid()), (true, 0));
    second.fill_half();
    assert_eq!(scan(second.pid()), (true, 0));
    second.fill_half();
    assert_eq!(scan(second.pid()), (false, 1));
    drop(second);
    // Later children find the file learned, whatever their own state is.
    let third = files.start();
    assert_eq!(scan(third.pid()).1, 1);
}

#[test]
fn a_file_the_scan_can_complete_is_learned_from_the_first_child() {
    let files = HalfLoadable::new(Symbols::None);
    let first = files.start();
    let (dir, mut engine) = watch_engine_with_member(first.pid());
    assert_eq!(
        scan(&mut engine, dir.path(), first.pid(), 2_000),
        (false, 1)
    );
}

#[test]
fn a_finished_list_is_learned_at_once_and_the_open_one_later() {
    let files = HalfLoadable::new(Symbols::InASecondList);
    let mut child = files.start();
    let (dir, mut engine) = watch_engine_with_member(child.pid());
    let mut now = 1_000;
    let mut scan = |child: u32| {
        now += 1_000_000_000;
        scan(&mut engine, dir.path(), child, now)
    };
    assert_eq!(scan(child.pid()), (true, 1), "learned and still watched");
    child.fill_half();
    child.fill_half();
    assert_eq!(scan(child.pid()), (false, 2));
}

/// A provider of which a scan has read no table.
pub(super) fn module_without_tables(path: &str) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view: ProcessViewId(9),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: path.into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![],
        interfaces: vec![],
    }
}

/// The same provider, read whole.
pub(super) fn module_with_a_table(path: &str) -> ScannedModule {
    let mut module = module_without_tables(path);
    module.tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });
    module
}
