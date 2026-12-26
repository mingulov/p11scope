//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Two containers may hold different files under one path: the functions
//! found in one say nothing about the other.

use super::*;

/// One file at the path every file of these tests has, and its pins.
fn file(minor: u64, with_table: bool) -> (ScannedModule, PinnedObjects) {
    let mut module = overlay_module(overlay_key(minor));
    if !with_table {
        module.tables.clear();
    }
    let mut pins = overlay_pins(&[(module.key, &format!("{minor:08x}"), 1)]);
    own_all_raws(&mut pins);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    (module, pins)
}

/// Publishes exactly these files, as a rescan of the running programs does.
fn publish(engine: &mut Engine, files: &[(u64, bool)]) {
    let mut modules = Vec::new();
    let mut pins = PinnedObjects::empty();
    for &(minor, with_table) in files {
        let (module, own) = file(minor, with_table);
        assert!(pins.absorb(own).is_empty());
        modules.push(module);
    }
    let (modules, skipped) = bind_scanned_modules(&modules, &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish
        .capture_facts
        .bind_plan_module_ids(
            &mut engine.publish.plan,
            &engine.publish.modules,
            &[],
            &engine.publish.pinned,
        )
        .unwrap();
    engine.publish.fold_skips();
    engine.publish_current_capture_facts().unwrap();
}

fn no_table() -> Skipped {
    let path = overlay_module(overlay_key(1)).path;
    Skipped {
        reason: crate::discovery::scan::no_table_found_reason(&path, false),
        subject: path,
    }
}

fn engine_with_the_gap() -> Engine {
    let mut engine = Engine::empty();
    engine.publish.counters.object_skips = vec![no_table()];
    engine
}

#[test]
fn a_hooked_file_does_not_answer_for_another_file_at_its_path() {
    let mut engine = engine_with_the_gap();
    publish(&mut engine, &[(71, true), (72, false)]);
    assert_eq!(engine.publish.plan.slots.len(), 1, "one of them is hooked");
    assert_eq!(engine.publish.plan.skipped, [no_table()]);
    // Its program ends, then the other one's too.
    publish(&mut engine, &[(71, true)]);
    assert_eq!(engine.publish.plan.skipped, [no_table()]);
    publish(&mut engine, &[]);
    assert_eq!(engine.publish.plan.skipped, [no_table()]);
}

#[test]
fn the_order_in_which_two_files_at_one_path_come_does_not_matter() {
    let mut engine = engine_with_the_gap();
    publish(&mut engine, &[(73, false)]);
    publish(&mut engine, &[(74, true)]);
    assert_eq!(engine.publish.plan.skipped, [no_table()]);

    // The first file's gap was answered before the second file came.
    let mut engine = engine_with_the_gap();
    publish(&mut engine, &[(75, false)]);
    publish(&mut engine, &[(75, true)]);
    assert_eq!(engine.publish.plan.skipped, []);
    publish(&mut engine, &[(75, true), (76, false)]);
    assert_eq!(engine.publish.plan.skipped, [no_table()]);
}

#[test]
fn a_gap_is_answered_when_every_file_at_the_path_has_its_table() {
    let mut engine = engine_with_the_gap();
    publish(&mut engine, &[(77, true), (78, false)]);
    assert_eq!(engine.publish.plan.skipped, [no_table()]);
    publish(&mut engine, &[(77, true), (78, true)]);
    assert_eq!(engine.publish.plan.skipped, []);
    publish(&mut engine, &[]);
    assert_eq!(
        engine.publish.plan.skipped,
        [],
        "ended programs change nothing"
    );
}
