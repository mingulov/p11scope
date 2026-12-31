// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

// Two containers of one image: the joined file goes by the number that the first
// one shows, and the program of these tests is in the second one.

/// `object` was seen first in another container, which goes on running.
fn first_seen_in_another_container(engine: &mut Engine, object: PinnedObjectId) {
    use crate::discovery::identity::let_object_go_by_for_test;
    let mut key = engine.publish.pinned.summary(object).unwrap().key;
    key.device.minor += 1000;
    let_object_go_by_for_test(&mut engine.publish.pinned, object, key);
    assert_eq!(engine.publish.pinned.summary(object).unwrap().key, key);
}

#[test]
fn a_loader_hit_in_the_second_container_is_taken() {
    let (_fixture, mut engine, context, mut record, mut session) =
        armed_seed_route_with_retained_provider(1);
    let loader = engine.loader_registry.context(context).unwrap().spec.loader;
    first_seen_in_another_container(&mut engine, loader);
    record.announced_count = 0;
    engine.update_counter_snapshot(&session).unwrap();
    let outcome = engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert!(!matches!(outcome, DiscoveryRecordOutcome::Rejected(_)), "{outcome:?}");
    assert_eq!(engine.loader.loader_records_accepted, 1);
}

#[test]
fn a_selected_table_in_the_second_container_is_claimed() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
    mo_entry_script_table_read(&engine, &mut session, binding);
    let record = mo_entry_selection_record(&engine, binding);
    first_seen_in_another_container(&mut engine, binding.object);
    let outcome = engine
        .process_selection_record_with_session(
            &QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(outcome, DiscoveryRecordOutcome::applied(true, true));
    assert!(!engine.selection.selection_claims.is_empty());
}

#[test]
fn a_known_table_in_the_second_container_is_recognised() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let address = selection_provider_address(&engine, binding);
    let pid = engine.view_table.views[0].pid();
    let maps = parse_maps(&std::fs::read(format!("/proc/{pid}/maps")).unwrap()).unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let Resolved::File { file_offset, .. } = index.resolve(address) else {
        panic!("the provider is mapped");
    };
    let module = &mut engine.publish.modules[0];
    module.scanned.tables.push(ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: Vec::new(),
        null_entries: vec!["C_Initialize"],
        unpinned: Vec::new(),
        address,
        file_offset: Some(file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });
    module.entry_objects.push(Vec::new());
    module.forward_verified.push(Vec::new());
    engine.publish_current_capture_facts().unwrap();
    let record = mo_entry_selection_record(&engine, binding);
    first_seen_in_another_container(&mut engine, binding.object);
    engine.process_selection_record(&QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    });
    let selections = &engine.publish.capture_facts.history.selections;
    assert!(!selections.last().unwrap().inventory_matches.is_empty());
}
