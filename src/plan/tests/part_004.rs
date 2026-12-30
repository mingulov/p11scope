
fn observed_event(slot: u32, mechanism: u64, capture: u32) -> p11scope_ebpf_common::Event {
    p11scope_ebpf_common::Event {
        ts_ns: 100,
        duration_ns: 10,
        pid_tgid: 100u64 << 32,
        session: 7,
        mechanism,
        rv: 0,
        slot,
        capture,
        target_function: p11scope_ebpf_common::FUNCTION_NONE,
        ..p11scope_ebpf_common::Event::default()
    }
}

#[test]
fn rejected_standard_layout_init_never_publishes_via_confirmed_operation() {
    // Mixed authority (per-target merge shape): C_SignInit is
    // standard-layout-only, C_Sign is manifest-confirmed. An
    // unregistered value read at the Init is gated there; the
    // later confirmed operation must not publish it either —
    // publication authority belongs to the slot that read the
    // number, not the slot that later uses the binding.
    let module = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let slot_named = |plan: &AttachPlan, name: &str| {
        plan.slots
            .iter()
            .find(|slot| slot.names == [name])
            .unwrap_or_else(|| panic!("{name} slot"))
            .index
    };
    let sign_init = slot_named(&plan, "C_SignInit");
    let sign = slot_named(&plan, "C_Sign");
    assert!(plan.is_standard_layout_slot(sign_init));
    plan.standard_layout_slots.remove(&sign);
    assert!(!plan.is_standard_layout_slot(sign), "C_Sign confirmed");
    let init_ev = |mechanism: u64, extra: u32| {
        observed_event(
            sign_init,
            mechanism,
            p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL
                | extra,
        )
    };
    let sign_ev = || observed_event(sign, 0, p11scope_ebpf_common::capture::OUTPUT_NON_NULL);
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&init_ev(
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    state.observe(&sign_ev());
    assert!(
        !state.mechanisms().contains_key(&0xCE53_43A9),
        "gated Init value keeps no global row after a confirmed operation"
    );
    assert!(
        state
            .cgroups()
            .values()
            .all(|stat| !stat.mechanisms.contains_key(&0xCE53_43A9)),
        "gated Init value keeps no cgroup cell"
    );
    assert!(
        state
            .semantic_evidence()
            .unregistered_standard_layout_mechanisms
            >= 1,
        "the gated value is counted without its number"
    );
    // A withheld Init also replaces any earlier binding: a
    // registered Init followed by a gated Init on the same
    // session must not leave the old mechanism active.
    state.observe(&init_ev(0x40, 0)); // CKM_SHA256_RSA_PKCS
    state.observe(&init_ev(
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    let before = state.mechanisms()[&0x40].calls;
    state.observe(&sign_ev());
    assert_eq!(
        state.mechanisms()[&0x40].calls,
        before,
        "the gated Init replaced the earlier binding"
    );
    assert!(!state.mechanisms().contains_key(&0xCE53_43A9));
}

#[test]
fn confirmed_init_mechanism_still_publishes_via_standard_layout_operation() {
    // Reverse authority: a vendor/unknown value read through a
    // manifest-confirmed Init publishes today and keeps
    // publishing through a later standard-layout operation —
    // the gate follows the reading slot, so confirmed behavior
    // is not silently narrowed.
    let module = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let slot_named = |plan: &AttachPlan, name: &str| {
        plan.slots
            .iter()
            .find(|slot| slot.names == [name])
            .unwrap_or_else(|| panic!("{name} slot"))
            .index
    };
    let sign_init = slot_named(&plan, "C_SignInit");
    let sign = slot_named(&plan, "C_Sign");
    plan.standard_layout_slots.remove(&sign_init);
    assert!(!plan.is_standard_layout_slot(sign_init), "Init confirmed");
    assert!(
        plan.is_standard_layout_slot(sign),
        "operation standard-layout"
    );
    let mut state = crate::semantics::State::new(&plan);
    state.observe(&observed_event(
        sign_init,
        0xCE53_43A9,
        p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL
            | p11scope_ebpf_common::capture::MECHANISM_UNREGISTERED,
    ));
    state.observe(&observed_event(
        sign,
        0,
        p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
    ));
    let stat = state
        .mechanisms()
        .get(&0xCE53_43A9)
        .expect("confirmed Init publishes its vendor mechanism");
    assert_eq!(stat.calls, 2, "Init and operation both recorded");
    assert_eq!(
        state
            .semantic_evidence()
            .unregistered_standard_layout_mechanisms,
        0,
        "nothing was gated: the reading slot was confirmed"
    );
}

#[test]
fn cgroup_mechanism_cells_carry_their_own_attribution_basis() {
    // Per-cgroup basis (review F3): the same mechanism observed
    // through a standard-layout Init in one cgroup and a
    // confirmed Init in another keeps each cgroup's own
    // authority; the merged root row cannot substitute for it.
    let module = sole_complete_module();
    let mut plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    let slot_named = |plan: &AttachPlan, name: &str| {
        plan.slots
            .iter()
            .find(|slot| slot.names == [name])
            .unwrap_or_else(|| panic!("{name} slot"))
            .index
    };
    let sign_init = slot_named(&plan, "C_SignInit");
    let encrypt_init = slot_named(&plan, "C_EncryptInit");
    assert!(plan.is_standard_layout_slot(sign_init));
    plan.standard_layout_slots.remove(&encrypt_init);
    assert!(
        !plan.is_standard_layout_slot(encrypt_init),
        "confirmed Init"
    );
    let mut state = crate::semantics::State::new(&plan);
    let mut standard_ev = observed_event(
        sign_init,
        0x40, // CKM_SHA256_RSA_PKCS
        p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
    );
    standard_ev.cgroup_id = 111;
    state.observe(&standard_ev);
    let mut confirmed_ev = observed_event(
        encrypt_init,
        0x40,
        p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
    );
    confirmed_ev.cgroup_id = 222;
    state.observe(&confirmed_ev);
    let standard_cell = state.cgroups()[&111].mechanisms[&0x40];
    assert!(standard_cell.attributed_standard_layout);
    assert!(!standard_cell.attributed_confirmed);
    let confirmed_cell = state.cgroups()[&222].mechanisms[&0x40];
    assert!(confirmed_cell.attributed_confirmed);
    assert!(!confirmed_cell.attributed_standard_layout);
    let root = &state.mechanisms()[&0x40];
    assert!(root.attributed_standard_layout && root.attributed_confirmed);
}

#[test]
fn late_verified_frozen_slots_report_as_unverified() {
    // Review F2 (option (c)): a table verified only after probes
    // linked keeps its frozen count-only cookie, so no mechanism
    // can flow; the slot must still report as unverified instead
    // of silently claiming verified coverage.
    let mut early = sole_complete_module();
    early.scanned.double_loaded = true;
    let mut plan = build_from_sources(std::slice::from_ref(&early), &[], &PinnedObjects::empty());
    assert!(plan.slots.iter().all(|slot| !slot.semantic_authorized));
    let late = sole_complete_module();
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&late), &[], &PinnedObjects::empty());
    assert!(rebuilt.slots.iter().all(|slot| slot.semantic_authorized));
    plan.extend_exact(rebuilt).expect("extend onto frozen plan");
    let frozen = plan
        .slots
        .iter()
        .find(|slot| slot.names == ["C_SignInit"])
        .expect("C_SignInit slot");
    assert!(frozen.semantic_authorized, "userspace verified it late");
    let row = crate::metrics::slot_report(&plan, frozen, SlotStats::ZERO, BTreeMap::new(), 0);
    assert_eq!(
        row.argument_reads,
        crate::metrics::ArgumentReads::Never,
        "the report must not name it as a source of mechanisms"
    );
    assert_eq!(
        frozen.descriptor_index, 0,
        "but its attach cookie stayed count-only"
    );
    assert_eq!(
        plan.semantic_unverified_slot_count(),
        plan.slots.len(),
        "frozen late-verified slots report as unverified"
    );
}

#[test]
fn sole_complete_second_table_refuses() {
    let mut module = sole_complete_module();
    let mut second = module.scanned.tables[0].clone();
    second.address = 0x8000;
    second.file_offset = Some(0x1000);
    module.scanned.tables.push(second);
    module
        .entry_objects
        .push(vec![module.object; module.scanned.tables[0].entries.len()]);
    module
        .forward_verified
        .push(vec![false; module.scanned.tables[0].entries.len()]);
    assert!(
        !sole_scan_semantic(&module),
        "a second table candidate refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_vendor_interface_claim_refuses() {
    let mut module = sole_complete_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    assert!(
        !sole_scan_semantic(&module),
        "a vendor layout claim on the table refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_known_prefix_walk_refuses() {
    let mut module = sole_complete_module();
    module.scanned.tables[0].walk = "known_prefix";
    assert!(
        !sole_scan_semantic(&module),
        "a non-full walk refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_short_table_refuses() {
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let dropped = table.entries.pop().expect("68 entries");
    assert_eq!(dropped.name, "C_WaitForSlotEvent");
    module.entry_objects[0].pop();
    module.forward_verified[0].pop();
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a 67-slot table refuses the 68-slot sole-table grant"
    );
}

#[test]
fn sole_complete_verified_forward_exempts() {
    // Amendment 22:45 2026-11-11: a `C_GetFunctionList` entry
    // resolving outside the provider's own object keeps the layout
    // proof — bind kept it, so the pinned target's own `.dynsym`
    // defines that same name at that exact offset (ordinary linker
    // interposition under p11-kit-proxy). The 67 own-object slots
    // gain authority; the forwarded bootstrap slot itself stays
    // count-only (a getter descriptor never reads arguments), and
    // every mechanism-published slot stays own-object + unambiguous.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetFunctionList")
        .expect("bootstrap entry");
    let other_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    table.entries[position].object = other_key;
    table.entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    // The binder's per-entry proof this fixture stands in for:
    // the pinned target's own `.dynsym` defines this same name
    // at this exact offset.
    module.forward_verified[0][position] = true;
    assert!(
        sole_scan_semantic(&module),
        "a verified forwarded bootstrap keeps the sole-table grant"
    );
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "the main plan carries the exempted grant for mechanism attribution"
    );
    let (forwarded, local): (Vec<_>, Vec<_>) = plan
        .slots
        .iter()
        .partition(|slot| slot.names == ["C_GetFunctionList"]);
    assert_eq!(forwarded.len(), 1);
    assert_eq!(
        forwarded[0].semantics,
        p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        "the exempted bootstrap slot never reads arguments"
    );
    assert_eq!(forwarded[0].object, PinnedObjectId(43));
    assert_eq!(local.len(), 67);
    for slot in &local {
        assert_eq!(
            slot.object, module.object,
            "every mechanism-published slot stays own-object: {slot:?}"
        );
        assert!(
            !slot.aliased,
            "every mechanism-published slot stays unambiguous"
        );
    }
}

#[test]
fn sole_complete_unverified_forward_refuses() {
    // The unverified twin: bind refuses a forward the pinned
    // target's own `.dynsym` does not define at the forwarded
    // offset, moving it aside unpinned — and an unpinned non-NULL
    // slot refuses the whole table, exactly as before.
    let mut module = sole_complete_module();
    move_entry_aside(&mut module, "C_GetFunctionList", true);
    assert!(
        !sole_scan_semantic(&module),
        "an unverified (bind-refused) forward refuses the sole-table grant"
    );
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "unverified forward");
}

#[test]
fn sole_complete_unverified_retained_forward_refuses() {
    // B5 (2026-11-12): a retained cross-object getter entry
    // the binder did NOT verify — a `ReconciledModule` produced on
    // a path that bypassed bind verification — must not take the
    // verified-forward exemption. Only a binder-verified forward
    // keeps the layout proof; anything else stays count-only,
    // exactly as before the exemption.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetFunctionList")
        .expect("bootstrap entry");
    let other_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    table.entries[position].object = other_key;
    table.entries[position].object_path = "/opt/other.so".into();
    module.entry_objects[0][position] = PinnedObjectId(43);
    assert!(
        !sole_scan_semantic(&module),
        "an unverified retained forward refuses the sole-table grant"
    );
    let plan = build_from_sources(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert_plan_count_only(&plan, "unverified retained forward");
}

#[test]
fn sole_complete_required_null_refuses() {
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_SignInit")
        .expect("required entry");
    table.entries.remove(position);
    table.null_entries.push("C_SignInit");
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a NULL required key-operation entry refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_nonrequired_null_still_mints() {
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("non-required entry");
    table.entries.remove(position);
    table.null_entries.push("C_GetInfo");
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    module.exports = std::sync::Arc::from(exports);
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.slots.len(), 67);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a NULL non-required entry keeps the sole-table grant with no probe there"
    );
}

#[test]
fn sole_complete_missing_getfunctionlist_export_refuses() {
    // The coupled removal is deliberate: dropping only the export
    // symbol would also break full export agreement, refusing via
    // name authorization instead of isolating (d). Removing the
    // entry too keeps agreement complete over the retained entries
    // (`C_GetFunctionList` is not in the required 20, the slot count
    // stays 68 through the NULL hole, and the `C_GetInfo` twin proves
    // a NULL non-required entry mints), so this twin refuses via the
    // (d) export check alone.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetFunctionList")
        .expect("getter entry");
    table.entries.remove(position);
    table.null_entries.push("C_GetFunctionList");
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    let exports: Vec<(String, u64)> = table
        .entries
        .iter()
        .map(|entry| (entry.name.to_string(), entry.file_offset))
        .collect();
    assert!(
        !exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
        "the getter export is gone with its entry"
    );
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a missing C_GetFunctionList export refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_double_loaded_refuses() {
    let mut module = sole_complete_module();
    module.scanned.double_loaded = true;
    module.scanned.same_file_loads = 2;
    assert!(
        !sole_scan_semantic(&module),
        "a double-loaded file refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_proven_prefix_3x_mints() {
    // A 3.2 label with the proven complete 68-slot legacy prefix
    // (decoder `known_prefix` + `extension_impossible`) mints: the
    // legacy prefix carries the 2.x layout, so the version gate
    // accepts it exactly like a 2.x table.
    let mut module = sole_complete_module();
    module.scanned.tables[0].version = (3, 2);
    module.scanned.tables[0].walk = "known_prefix";
    module.scanned.tables[0].extension_impossible = true;
    let plan = build_from_sources_scan_authorized(
        std::slice::from_ref(&module),
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.slots.len(), 68);
    assert!(
        plan.slots.iter().all(|slot| slot.semantic_authorized),
        "a proven 3.x legacy prefix mints the sole-table grant"
    );
}

#[test]
fn sole_complete_unproven_3x_refuses() {
    // The same 3.2 `known_prefix` shape without the prefix proof:
    // the published walk stays `known_prefix`, so the grant refuses.
    let mut module = sole_complete_module();
    module.scanned.tables[0].version = (3, 2);
    module.scanned.tables[0].walk = "known_prefix";
    assert!(
        !sole_scan_semantic(&module),
        "an unproven 3.x prefix refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_full_walk_3x_without_proof_refuses() {
    // The version gate's `extension_impossible` conjunct: a 3.x table
    // reporting a full walk without the prefix proof still refuses.
    // (The decoder never emits this shape today — 3.x full walks are
    // 92/104 slots — but the predicate stays conservative on it.)
    let mut module = sole_complete_module();
    module.scanned.tables[0].version = (3, 2);
    assert!(
        !module.scanned.tables[0].extension_impossible,
        "the helper carries no prefix proof"
    );
    assert!(
        !sole_scan_semantic(&module),
        "a full-walk 3.x table without the prefix proof refuses the grant"
    );
}

#[test]
fn sole_complete_getter_present_refuses() {
    // A 3.x interface getter in any symbol type refuses the
    // legacy-prefix reading the sole-table grant relies on.
    let mut module = sole_complete_module();
    module.getter_present = true;
    assert!(
        !sole_scan_semantic(&module),
        "a 3.x interface getter refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_witness_fault_refuses() {
    // A faulted exports walk may hide a getter or a disagreeing
    // export, so the export witness cannot prove the table.
    let mut module = sole_complete_module();
    module.witness_fault = true;
    assert!(
        !sole_scan_semantic(&module),
        "a faulted export witness refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_unpinned_entry_refuses() {
    // A record reconciliation moved aside stays unusable: the slot
    // count still covers it, but the grant needs every slot bound.
    // The moved entry's export symbol goes with it, so export
    // disagreement cannot also refuse — the twin isolates the
    // unpinned gate.
    let mut module = sole_complete_module();
    let table = &mut module.scanned.tables[0];
    let position = table
        .entries
        .iter()
        .position(|entry| entry.name == "C_GetInfo")
        .expect("non-required entry");
    let entry = table.entries.remove(position);
    module.entry_objects[0].remove(position);
    module.forward_verified[0].remove(position);
    table.unpinned.push(Skipped {
        subject: entry.name.to_string(),
        reason: "target could not be reconciled to a comparable pinned object; entry was not attached"
            .into(),
    });
    let exports: Vec<(String, u64)> = module
        .exports
        .iter()
        .filter(|(name, _)| *name != "C_GetInfo")
        .cloned()
        .collect();
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "an unpinned entry refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_null_interface_claim_refuses() {
    // A null interface record claiming the table refuses like the
    // vendor claim: only an exact-standard linkage proves the layout.
    let mut module = sole_complete_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "null",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    assert!(
        !sole_scan_semantic(&module),
        "a null interface claim refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_unreadable_interface_claim_refuses() {
    // An unreadable interface record claiming the table refuses like
    // the vendor claim: only an exact-standard linkage proves it.
    let mut module = sole_complete_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "unreadable",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    assert!(
        !sole_scan_semantic(&module),
        "an unreadable interface claim refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_partial_export_agreement_refuses() {
    // Every retained entry must agree with the object's exports: one
    // dropped export symbol refuses via name authorization even with
    // all 68 entries present and the (d) export retained.
    let mut module = sole_complete_module();
    let exports: Vec<(String, u64)> = module
        .exports
        .iter()
        .filter(|(name, _)| *name != "C_Sign")
        .cloned()
        .collect();
    assert!(
        exports.iter().any(|(name, _)| name == "C_GetFunctionList"),
        "the (d) export stays, so only agreement refuses"
    );
    module.exports = std::sync::Arc::from(exports);
    assert!(
        !sole_scan_semantic(&module),
        "a missing export agreement refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_heap_resident_table_refuses() {
    // Name authorization needs a file-backed table: a heap-resident
    // table (no version-word file offset) refuses even with all 68
    // entries agreeing.
    let mut module = sole_complete_module();
    module.scanned.tables[0].file_offset = None;
    assert!(
        !sole_scan_semantic(&module),
        "a heap-resident table refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_required_names_match_object_descriptors() {
    let computed: BTreeSet<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .filter(|name| crate::kinds::object_descriptor(name).is_some())
        .collect();
    let pinned: BTreeSet<&str> = SOLE_COMPLETE_REQUIRED_2X.into_iter().collect();
    assert_eq!(
        pinned, computed,
        "the sole-table required set tracks the decoder read set"
    );
}

#[test]
fn sole_complete_unfinished_tables_scan_refuses() {
    // "Exactly one table" is only proven when the scan that found one
    // finished with no truncation, I/O, budget or table-cap stop. An
    // otherwise perfect single table from an unfinished scan refuses.
    let mut module = sole_complete_module();
    module.scanned.tables_scan_finished = false;
    assert!(
        !sole_scan_semantic(&module),
        "an unfinished tables scan refuses the sole-table grant"
    );
}

#[test]
fn sole_complete_finished_tables_scan_mints() {
    // Healthy twin: the same single table from a finished scan mints.
    let mut module = sole_complete_module();
    module.scanned.tables_scan_finished = true;
    module.scanned.tables_decode_stopped = false;
    assert!(
        sole_scan_semantic(&module),
        "a finished single-table scan mints the sole-table grant"
    );
}

#[test]
fn native_short_prefix_without_bad_targets_remains_semantically_incomplete() {
    for words in [0, 1, 3, 67] {
        let mut module = scanned_with(
            TEST_OBJECT,
            "/opt/p11.so",
            if words == 0 { vec![] } else { vec![0x10] },
        );
        let table = &mut module.scanned.tables[0];
        for entry in &mut table.entries {
            entry.name = "C_Initialize";
        }
        table.walk = "known_prefix";
        table.live_return = true;
        table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .take(words)
            .skip(1)
            .map(|field| field.name)
            .collect();
        assert!(table.unpinned.is_empty());
        let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
        assert_eq!(plan.slots.len(), usize::from(words > 0));
        assert_eq!(plan.entries_seen, words);
        assert!(plan.slots.iter().all(|slot| !slot.semantic_authorized));
        let claims =
            semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
        assert!(
            claims.incomplete.contains(&module.object),
            "{words} observed words cannot prove the missing tail"
        );
        if words > 0 {
            assert_eq!(plan.slots[0].names, ["C_Initialize"]);
            assert!(claims.providers[&module.object].contains(&AttachKey {
                object: module.object,
                file_offset: 0x10,
            }));
        }
    }
}

#[test]
fn native_complete_all_null_inventory_remains_a_complete_empty_observation() {
    for version in [(2, 40), (3, 0), (3, 1), (3, 2), (4, 19)] {
        let mut module = scanned_with(TEST_OBJECT, "/opt/p11.so", []);
        let table = &mut module.scanned.tables[0];
        table.live_return = true;
        table.version = version;
        table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| field.name)
            .collect();
        let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
        assert!(plan.slots.is_empty());
        assert_eq!(plan.entries_seen, 68);
        let claims = semantic_source_claims(&[module], &[], &PinnedObjects::empty());
        assert!(claims.incomplete.is_empty());
    }
}

/// A 3.2-labelled 68-slot prefix the scan proved complete: the full
/// declared extent was readable with the first structural failure in
/// `68..92`, no 3.x getter is exported, and every retained entry
/// agrees with its export. Every surface publisher reports it `full`.
fn proven_legacy_module() -> ReconciledModule {
    use crate::discovery::scan::ScannedEntry;

    let mut module = scanned_with(TEST_OBJECT, "/opt/p11.so", []);
    module.scanned.tables[0].version = (3, 2);
    module.scanned.tables[0].walk = "known_prefix";
    module.scanned.tables[0].entries = (0..68)
        .map(|ordinal| ScannedEntry {
            name: pkcs11_module::function_name(ordinal).unwrap(),
            object: TEST_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: 0x500 + ordinal as u64 * 8,
        })
        .collect();
    module.scanned.tables[0].extension_impossible = true;
    module.entry_objects = vec![vec![module.object; 68]];
    module.forward_verified = vec![vec![false; 68]];
    module.exports = (0..68)
        .map(|ordinal| {
            (
                pkcs11_module::function_name(ordinal).unwrap().to_string(),
                0x500 + ordinal as u64 * 8,
            )
        })
        .collect();
    module
}

#[test]
fn a_proven_legacy_prefix_is_not_semantically_incomplete() {
    // The scan proof, the plan surface and semantic completeness agree:
    // one proven table is `full` everywhere, never refused as an
    // incomplete provider in one place while reported `full` in another.
    let module = proven_legacy_module();
    let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
    assert_eq!(plan.surfaces.len(), 1);
    assert_eq!(plan.surfaces[0].walk, "full");
    let claims =
        semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert!(
        !claims.incomplete.contains(&module.object),
        "a proven prefix is semantically complete"
    );
}

#[test]
fn a_proven_legacy_prefix_with_a_getter_or_a_fault_stays_semantically_incomplete() {
    // The proof's refusals reach semantic completeness too: a getter in
    // any symbol type, or a faulted exports walk, keeps the module in
    // `incomplete` exactly as it keeps the surface `known_prefix`.
    for (getter_present, witness_fault) in [(true, false), (false, true)] {
        let mut module = proven_legacy_module();
        module.getter_present = getter_present;
        module.witness_fault = witness_fault;
        let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
        assert_eq!(plan.surfaces[0].walk, "known_prefix");
        let claims =
            semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
        assert!(
            claims.incomplete.contains(&module.object),
            "getter={getter_present} fault={witness_fault} stays incomplete"
        );
    }
}

#[test]
fn a_proven_prefix_linked_by_an_interface_record_publishes_no_full_walk() {
    // An interface record linking the table keeps the raw decoder walk
    // on the table surface too: one table never publishes both `full`
    // and `known_prefix`.
    use crate::discovery::scan::ScannedInterface;

    let mut module = proven_legacy_module();
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    let plan = build_from_reconciled_modules(std::slice::from_ref(&module));
    assert_eq!(plan.surfaces.len(), 2);
    assert!(
        plan.surfaces
            .iter()
            .all(|surface| surface.walk == "known_prefix"),
        "no surface publishes full for a linked table: {:?}",
        plan.surfaces
            .iter()
            .map(|surface| &surface.walk)
            .collect::<Vec<_>>()
    );
    let claims =
        semantic_source_claims(std::slice::from_ref(&module), &[], &PinnedObjects::empty());
    assert!(
        claims.incomplete.contains(&module.object),
        "a linked table stays semantically incomplete"
    );
}
