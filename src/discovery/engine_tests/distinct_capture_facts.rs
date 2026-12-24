//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The capture facts count a repeated scan of one provider file once.

use super::*;

/// One more process's scan of `known`: elsewhere in memory, sometimes with
/// one fact that differs, so that it is not a repeat.
fn another_scan(
    known: &ReconciledModule,
    process: u32,
    other: PinnedObjectId,
    pick: u64,
) -> ReconciledModule {
    let mut module = known.clone();
    module.scanned.view = ProcessViewId::for_test(process);
    for table in &mut module.scanned.tables {
        table.address += u64::from(process) * 0x10_0000;
    }
    let tables = &mut module.scanned.tables;
    match pick {
        0 => tables[0].live_return ^= true,
        1 => tables[0].file_offset = None,
        2 => tables[0].entries[0].name = "C_Verify",
        3 => tables[0].entries[0].file_offset += 8,
        4 => tables[0].null_entries.push("C_Sign"),
        5 => tables[0].unpinned.push(Skipped {
            subject: "C_Login".into(),
            reason: "no pin".into(),
        }),
        6 => module.entry_objects[0][0] = other,
        7 => module.scanned.interfaces.push(ScannedInterface {
            index: 7,
            name_class: "other",
            name_lossy: None,
            name_private: process.is_multiple_of(2).then(|| b"vendor".to_vec()),
            flags: u64::from(process % 3),
            table: Some(0),
        }),
        8 => module.scanned.exports.push("C_GetInterface".into()),
        9 => {
            let mut table = tables[0].clone();
            table.version = (2, 11);
            table.file_offset = Some(0x20);
            module.entry_objects.push(module.entry_objects[0].clone());
            module
                .forward_verified
                .push(module.forward_verified[0].clone());
            tables.push(table);
        }
        10 => module.exports = Default::default(),
        11 => module.scanned.path.push_str(".other-name"),
        12 => {
            tables[0].entries.clear();
            module.entry_objects[0].clear();
            module.forward_verified[0].clear();
        }
        _ => {}
    }
    module
}

#[test]
fn capture_facts_of_distinct_scans_equal_the_facts_of_every_scan() {
    const TEST: &str = "discovery::engine::tests::distinct_capture_facts::capture_facts_of_distinct_scans_equal_the_facts_of_every_scan";
    if !crate::test_support::isolation::enter(TEST, "distinct-scan-facts") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view);
    let mut additions = true;
    e07_rescan(
        &mut engine,
        &mut ScriptedSession::default(),
        context,
        &mut additions,
        &mut PendingViewRetirements::new(),
    );
    let plan = engine.publish.plan.clone();
    let pins = engine.publish.pinned.clone();
    let counters = engine.publish.counters.clone();
    let known = engine
        .publish
        .modules
        .iter()
        .find(|module| {
            module
                .scanned
                .tables
                .iter()
                .any(|table| !table.entries.is_empty())
        })
        .expect("the rescan decodes the provider's table")
        .clone();
    let other = pins
        .pinned()
        .map(|summary| summary.id)
        .find(|id| *id != known.object && pins.has_owned_timing_key(*id))
        .unwrap_or(known.object);
    let merge = |facts: &mut CaptureFacts, modules: &[ReconciledModule]| {
        facts
            .merge_current(
                &plan,
                &pins,
                modules,
                &[],
                &[],
                &counters,
                &crate::prearm_module::PrearmState::empty(),
                &BTreeMap::new(),
            )
            .expect("real candidate inputs merge");
    };

    // Forty processes with the same library: one scan carries the file's facts.
    let same: Vec<_> = (0..40)
        .map(|process| another_scan(&known, process, other, 99))
        .collect();
    let distinct = repeated_scans(&same)
        .iter()
        .filter(|repeated| !**repeated)
        .count();
    assert_eq!(
        distinct, 1,
        "the number of processes adds no work per target"
    );

    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |limit: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 20) % limit
    };
    let mut repeats = 0;
    for case in 0..40 {
        let mut facts = engine.publish.capture_facts.clone();
        let mut reference = facts.clone();
        for step in 0..5 {
            let mut modules: Vec<ReconciledModule> = vec![known.clone()];
            for process in 0..below(8) as u32 {
                let from = below(modules.len() as u64) as usize;
                let usable = !modules[from].scanned.tables[0].entries.is_empty();
                let base = if usable { &modules[from] } else { &known };
                let module = another_scan(base, process + 1, other, below(20));
                modules.insert(below(modules.len() as u64 + 1) as usize, module);
            }
            repeats += repeated_scans(&modules)
                .iter()
                .filter(|repeated| **repeated)
                .count();
            merge(&mut facts, &modules);
            crate::discovery::identity::every_scan::with(|| merge(&mut reference, &modules));
            assert!(
                facts.history == reference.history,
                "case {case}, step {step}"
            );
        }
    }
    assert!(repeats > 100, "repeated scans are exercised: {repeats}");
}
