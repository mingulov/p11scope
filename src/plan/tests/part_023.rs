// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
// Refusal text: bounded holder lists and counts that read back. Proof of a
// table that a getter returned.

/// A capacity refusal names at most three holders and counts the rest.
#[test]
fn slot_holders_name_three_and_count_the_rest() {
    let holders = [("h1", 5), ("h2", 4), ("h3", 3), ("h4", 2), ("h5", 1)];
    for (count, tail) in [
        (1, "; held by h1 5)"),
        (3, "; held by h1 5, h2 4, h3 3)"),
        (4, "; held by h1 5, h2 4, h3 3, and 1 more module)"),
        (5, "; held by h1 5, h2 4, h3 3, and 2 more modules)"),
    ] {
        let text = slot_use(511, 3, &holders[..count]);
        assert_eq!(text, format!("511 are in use (508 active, 3 retired{tail}"));
    }
    // More retired than in use saturates instead of wrapping.
    assert_eq!(slot_use(3, 9, &[]), "3 are in use (0 active, 9 retired)");
}

/// The counts a written reason states are the counts its reader returns,
/// and a lowering stays partial coverage.
#[test]
fn a_capacity_lowering_reason_reads_back_its_count() {
    for lowered in [1, 2, 100] {
        let reason = capacity_lowering_reason(lowered, AdmissionPolicy::detailed(), 90, 80, 10);
        assert!(is_capacity_lowering(&reason), "{reason}");
        assert!(is_partial_coverage(&reason), "{reason}");
        assert_eq!(capacity_lowered_count(&reason), Some(lowered), "{reason}");
        assert_eq!(whole_refusal_needed_count(&reason), None, "{reason}");
    }
}

/// The provider's one table, also held as `C_GetFunctionList` returned it.
fn also_returned(mut module: ReconciledModule) -> ReconciledModule {
    let mut returned = module.scanned.tables[0].clone();
    returned.live_return = true;
    module.scanned.tables.push(returned);
    module.entry_objects.push(module.entry_objects[0].clone());
    module.forward_verified.push(module.forward_verified[0].clone());
    module
}

/// Every step of a capture: finished scan, unfinished rescan, finished again.
/// The probes stay as they were attached, so no call goes unseen between two
/// sets of probes and no session is taken up in the middle.
fn assert_probes_stay(first: ReconciledModule, later: ReconciledModule, context: &str) {
    let mut plan = build_from_sources(std::slice::from_ref(&first), &[], &PinnedObjects::empty());
    let attached: Vec<_> = plan.slots.iter().map(|slot| slot.descriptor_index).collect();
    assert_eq!(plan.semantic_unverified_slot_count(), getters(&plan), "{context}: first");
    for finished in [false, true, false] {
        let mut module = later.clone();
        module.scanned.tables_scan_finished = finished;
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
        let delta = plan.extend_exact(rebuilt).unwrap();
        assert!(
            delta.new.is_empty() && delta.retire.is_empty() && delta.replace.is_empty(),
            "{context}: a rescan (finished: {finished}) must leave the probes alone"
        );
        let now: Vec<_> = plan.slots.iter().map(|slot| slot.descriptor_index).collect();
        assert_eq!(now, attached, "{context}: finished {finished}");
    }
}

/// Getters read no argument whatever the proof.
fn getters(plan: &AttachPlan) -> usize {
    plan.slots
        .iter()
        .filter(|slot| slot.descriptor_index == 0 && slot.semantic_authorized)
        .count()
}

#[test]
fn a_table_held_twice_keeps_its_probes_across_an_unfinished_rescan() {
    let mut labelled = sole_complete_module();
    labelled.scanned.tables[0].version = (3, 2);
    labelled.scanned.tables[0].walk = "known_prefix";
    labelled.scanned.tables[0].extension_impossible = true;
    let mut twice = also_returned(labelled.clone());
    twice.scanned.tables[1].walk = "full";
    assert_probes_stay(labelled, twice, "SoftHSM 2.7");

    // The returned row is not bound yet: it proves nothing and withdraws nothing.
    let mut waiting = also_returned(sole_complete_module());
    let entry = waiting.scanned.tables[1].entries.pop().unwrap();
    waiting.entry_objects[1].pop();
    waiting.forward_verified[1].pop();
    waiting.scanned.tables[1].unpinned.push(Skipped {
        subject: entry.name.to_string(),
        reason: "target not pinned to a comparable object".into(),
    });
    assert_probes_stay(sole_complete_module(), waiting, "unbound returned row");
}

#[test]
fn two_reads_that_name_different_functions_prove_nothing_and_say_so() {
    let mut torn = also_returned(sole_complete_module());
    torn.scanned.tables[1].entries[42].file_offset += 0x4000;
    let plan = build_from_sources(std::slice::from_ref(&torn), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "two reads that disagree");
    let told: Vec<_> = plan
        .skipped
        .iter()
        .filter(|skip| skip.reason == CONTRADICTED_TABLE_REASON)
        .map(|skip| skip.subject.as_str())
        .collect();
    assert_eq!(told, ["/opt/p11.so"], "named once");

    // Another address is another table, and a position not filled in yet is
    // no contradiction.
    torn.scanned.tables[1].address += 0x4000;
    let plan = build_from_sources(std::slice::from_ref(&torn), &[], &PinnedObjects::empty());
    assert!(plan.skipped.iter().all(|skip| skip.reason != CONTRADICTED_TABLE_REASON));
    let mut late = also_returned(sole_complete_module());
    let entry = late.scanned.tables[0].entries.remove(0);
    late.entry_objects[0].remove(0);
    late.forward_verified[0].remove(0);
    late.scanned.tables[0].null_entries.push(entry.name);
    let plan = build_from_sources(std::slice::from_ref(&late), &[], &PinnedObjects::empty());
    assert_eq!(plan.semantic_unverified_slot_count(), getters(&plan));
}
