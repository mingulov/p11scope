// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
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

/// The provider's tables, and its first one also as `C_GetFunctionList`
/// returned it.
fn also_returned(mut module: ReconciledModule) -> ReconciledModule {
    let mut read = module.scanned.tables[0].clone();
    read.walk = "full";
    read.extension_impossible = false;
    let scanned = &module.scanned;
    let returned =
        crate::discovery::engine::tests::returned_function_list(scanned.key, &scanned.path, read);
    module.scanned.tables.extend(returned.tables);
    module.entry_objects.push(module.entry_objects[0].clone());
    module.forward_verified.push(module.forward_verified[0].clone());
    module
}

/// SoftHSM 2.7: the version field says 3.2, and the table has 68 functions.
fn softhsm_module() -> ReconciledModule {
    let mut module = sole_complete_module();
    module.scanned.tables[0].version = (3, 2);
    module.scanned.tables[0].walk = "known_prefix";
    module.scanned.tables[0].extension_impossible = true;
    module
}

/// Takes one entry out of a row and gives its name.
fn drop_entry(module: &mut ReconciledModule, table: usize, position: usize) -> &'static str {
    module.entry_objects[table].remove(position);
    module.forward_verified[table].remove(position);
    module.scanned.tables[table].entries.remove(position).name
}

/// How many functions of the plan read arguments.
fn reading(plan: &AttachPlan) -> usize {
    plan.slots
        .iter()
        .filter(|slot| slot.descriptor_index != 0)
        .count()
}

fn plan_of(module: &ReconciledModule) -> AttachPlan {
    build_from_sources(std::slice::from_ref(module), &[], &PinnedObjects::empty())
}

/// The next look at the same provider.
fn look_again(plan: &mut AttachPlan, module: &ReconciledModule) -> AttachDelta {
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(module), &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap()
}

/// Every step of a capture: finished scan, unfinished rescan, finished again.
/// The probes stay as they were attached, so no call goes unseen between two
/// sets of probes and no session is taken up in the middle.
fn assert_probes_stay(first: ReconciledModule, later: ReconciledModule, context: &str) {
    let mut plan = plan_of(&first);
    let attached: Vec<_> = plan.slots.iter().map(|slot| slot.descriptor_index).collect();
    assert_eq!(reading(&plan), reading(&plan_of(&sole_complete_module())), "{context}");
    for finished in [false, true, false] {
        let mut module = later.clone();
        module.scanned.tables_scan_finished = finished;
        let delta = look_again(&mut plan, &module);
        assert!(
            delta.new.is_empty() && delta.retire.is_empty() && delta.replace.is_empty(),
            "{context}: a rescan (finished: {finished}) must leave the probes alone"
        );
        let now: Vec<_> = plan.slots.iter().map(|slot| slot.descriptor_index).collect();
        assert_eq!(now, attached, "{context}: finished {finished}");
    }
}

#[test]
fn a_table_held_twice_keeps_its_probes_across_an_unfinished_rescan() {
    assert_probes_stay(softhsm_module(), also_returned(softhsm_module()), "SoftHSM 2.7");

    // The returned row is not bound yet: it proves nothing and withdraws nothing.
    let mut waiting = also_returned(sole_complete_module());
    let name = drop_entry(&mut waiting, 1, 67);
    waiting.scanned.tables[1].unpinned.push(Skipped {
        subject: name.to_string(),
        reason: "target could not be reconciled to a comparable pinned object; entry was not attached"
            .into(),
    });
    assert_probes_stay(sole_complete_module(), waiting, "unbound returned row");

    // The provider filled its table in after the first read: two rows of one
    // table, and the later one proves it.
    let mut late = sole_complete_module();
    late.scanned.tables.push(late.scanned.tables[0].clone());
    late.entry_objects.push(late.entry_objects[0].clone());
    late.forward_verified.push(late.forward_verified[0].clone());
    let name = drop_entry(&mut late, 0, 42);
    late.scanned.tables[0].null_entries.push(name);
    assert_probes_stay(sole_complete_module(), late, "table filled in late");
}

/// The getter alone proves its table: the scan may not have read the file yet.
#[test]
fn the_table_that_the_getter_returned_is_proven_without_a_scan() {
    let mut module = also_returned(softhsm_module());
    module.scanned.tables.remove(0);
    module.entry_objects.remove(0);
    module.forward_verified.remove(0);
    module.scanned.tables_scan_finished = false;
    assert_eq!(reading(&plan_of(&module)), reading(&plan_of(&sole_complete_module())));
}

/// Two reads of one table name different functions at one place. The file says
/// which read is right: the one that names what it exports.
#[test]
fn of_two_reads_that_differ_the_exports_of_the_file_decide() {
    let mut torn = also_returned(sole_complete_module());
    let wrong = torn.scanned.tables[1].entries[42].file_offset + 0x4000;
    torn.scanned.tables[1].entries[42].file_offset = wrong;
    let mut plan = plan_of(&torn);
    assert_eq!(reading(&plan), reading(&plan_of(&sole_complete_module())));
    let odd = plan.slots.iter().find(|slot| slot.file_offset == wrong).unwrap();
    assert_eq!(odd.descriptor_index, 0, "no argument is read at the odd place");
    let delta = look_again(&mut plan, &sole_complete_module());
    assert!(delta.replace.is_empty(), "{:?}", delta.replace);
}

/// A rescan that did not finish keeps the probes, but the next finished one
/// is believed when it disagrees. What was read until then stays in the
/// report, so the row says that it was read at first.
#[test]
fn a_finished_scan_that_disagrees_takes_the_probes_back_after_a_kept_rescan() {
    use crate::metrics::ArgumentReads;
    let mut plan = plan_of(&sole_complete_module());
    let before = plan.clone();
    let mut unfinished = sole_complete_module();
    unfinished.scanned.tables_scan_finished = false;
    assert!(look_again(&mut plan, &unfinished).replace.is_empty());

    let mut rival = sole_complete_module();
    let mut second = rival.scanned.tables[0].clone();
    second.address += 0x4000;
    second.file_offset = second.file_offset.map(|offset| offset + 0x4000);
    rival.scanned.tables.push(second);
    rival.entry_objects.push(rival.entry_objects[0].clone());
    rival.forward_verified.push(rival.forward_verified[0].clone());
    assert!(rival.scanned.tables_scan_finished);
    let delta = look_again(&mut plan, &rival);
    assert_eq!(delta.replace.len(), reading(&before));
    assert_eq!(reading(&plan), 0);
    for (now, old) in plan.slots.iter().zip(&before.slots) {
        let expected = match before.argument_reads(old) {
            ArgumentReads::Always => ArgumentReads::AtFirst,
            other => other,
        };
        assert_eq!(plan.argument_reads(now), expected, "{:?}", now.names);
    }

    // The proof is back, but the attached probes stay as they are.
    look_again(&mut plan, &sole_complete_module());
    let sign = plan.slots.iter().find(|slot| slot.names == ["C_SignInit"]).unwrap();
    assert!(sign.semantic_authorized);
    assert_eq!(plan.argument_reads(sign), ArgumentReads::AtFirst);
}

/// One read gives two functions each other's place. Each then has two names,
/// so only these two stop being read.
#[test]
fn functions_seen_under_two_names_stop_being_read_and_no_others() {
    use crate::metrics::ArgumentReads;
    let mut plan = plan_of(&sole_complete_module());
    let mut swapped = also_returned(sole_complete_module());
    let entries = &mut swapped.scanned.tables[1].entries;
    let place = |entries: &[ScannedEntry], name| {
        entries.iter().position(|entry| entry.name == name).unwrap()
    };
    let (one, two) = (place(entries, "C_SignInit"), place(entries, "C_FindObjects"));
    let offset = entries[one].file_offset;
    entries[one].file_offset = entries[two].file_offset;
    entries[two].file_offset = offset;
    assert_eq!(look_again(&mut plan, &swapped).replace.len(), 2);
    for slot in &plan.slots {
        let expected = if slot.names.len() == 2 {
            ArgumentReads::AtFirst
        } else {
            ArgumentReads::Always
        };
        assert_eq!(plan.argument_reads(slot), expected, "{:?}", slot.names);
    }
}

/// A library with more functions than places keeps the newer PKCS#11
/// calls (post-quantum key transport, message and signature
/// verification calls, user login, session cancel) as it keeps their
/// older relatives, and leaves the calls that matter less.
#[test]
fn partial_admission_keeps_newer_functions_like_their_older_relatives() {
    let other = [
        "C_GetInfo",
        "C_GetFunctionList",
        "C_InitToken",
        "C_InitPIN",
        "C_SetPIN",
        "C_GetOperationState",
        "C_CopyObject",
        "C_GetObjectSize",
        "C_SetAttributeValue",
        "C_SeedRandom",
        "C_GetFunctionStatus",
        "C_CancelFunction",
        "C_WaitForSlotEvent",
    ];
    let newer = [
        "C_LoginUser",
        "C_SessionCancel",
        "C_MessageEncryptInit",
        "C_EncryptMessage",
        "C_EncryptMessageBegin",
        "C_EncryptMessageNext",
        "C_MessageEncryptFinal",
        "C_EncapsulateKey",
        "C_DecapsulateKey",
        "C_VerifySignatureInit",
        "C_VerifySignature",
        "C_VerifySignatureUpdate",
        "C_VerifySignatureFinal",
    ];
    let names: Vec<&'static str> = ["C_Initialize"]
        .iter()
        .chain(&other)
        .chain(&newer)
        .copied()
        .collect();
    let mut provider = provider_with_linked_tables(56, "/opt/newer.so", 1, names.len());
    let targets: Vec<(&'static str, u32, u64)> = names
        .iter()
        .enumerate()
        .map(|(entry, name)| (*name, 56, (entry * 8) as u64))
        .collect();
    replace_table_targets(&mut provider, 0, &targets);
    let free = newer.len() + 1;
    let crowded = MAX_SLOTS as usize - free;
    // Fillers smaller than the provider are decided first.
    let mut modules: Vec<ReconciledModule> = (0..101usize)
        .map(|filler| {
            let entries = crowded / 101 + usize::from(filler < crowded % 101);
            provider_with_tables(100 + filler as u32, "/opt/filler.so", 1, entries, true)
        })
        .collect();
    modules.push(provider);
    let shared = scoped_plan(&modules, AdmissionScope::Shared);
    let attached: BTreeSet<&str> = shared
        .slots
        .iter()
        .filter(|slot| slot.object == PinnedObjectId(56))
        .flat_map(|slot| slot.names.iter().map(String::as_str))
        .collect();
    let expected: BTreeSet<&str> = ["C_Initialize"].iter().chain(&newer).copied().collect();
    assert_eq!(attached, expected);
}
