
fn pinnable_null_manifest() -> Manifest {
    let path = "/bin/true";
    let file = p11scope_manifest::identity::open_object(std::path::Path::new(path)).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    let identity = p11scope_manifest::identity::inspect_file(&file)
        .unwrap()
        .identity;
    let mut manifest = manifest_with(
        pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| rec(field.name, Resolution::NullPointer))
            .collect(),
    );
    manifest.module_path = path.into();
    manifest.objects[0].path = path.into();
    manifest.objects[0].identity = identity.clone();
    manifest.provenance_objects[0] = ProvenanceObject {
        path: path.into(),
        device_major: key.device_major,
        device_minor: key.device_minor,
        inode: key.inode,
        identity,
    };
    manifest.surfaces[0].version = Some(Version {
        major: 2,
        minor: 40,
    });
    manifest
}

#[test]
fn normalized_historical_full_prefix_has_partial_walk_and_no_complete_authority() {
    let mut manifest = pinnable_null_manifest();
    let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    manifest.surfaces[0].version = Some(Version { major: 2, minor: 0 });
    manifest.surfaces[0].functions.truncate(67);
    let plan = build_from_sources(&[], std::slice::from_ref(&manifest), &pins);
    assert_eq!(plan.surfaces[0].walk, "known_prefix");
    assert_eq!(plan.entries_seen, 67);
    assert!(!crate::manifest_input::selection_surface_usable(
        &manifest.surfaces[0]
    ));
    let claims = semantic_source_claims(&[], &[manifest], &pins);
    assert_eq!(claims.incomplete.len(), 1);
}

#[test]
fn normalized_header_uncertainty_does_not_invent_missing_function_demand() {
    let mut manifest = pinnable_null_manifest();
    let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
    manifest.surfaces[0].version = None;
    manifest.surfaces[0].walk = WalkOutcome::Unreadable {
        detail: "version header unavailable".into(),
    };
    let claims = semantic_source_claims(&[], std::slice::from_ref(&manifest), &pins);
    assert!(
        claims.incomplete.is_empty(),
        "all 68 function words are observed"
    );
    assert!(!crate::manifest_input::selection_surface_usable(
        &manifest.surfaces[0]
    ));
    manifest.surfaces[0].functions.pop();
    let claims = semantic_source_claims(&[], &[manifest], &pins);
    assert_eq!(
        claims.incomplete.len(),
        1,
        "a missing function word remains unknown"
    );
}

#[test]
fn manifest_missing_tail_prevents_provider_completeness_but_metadata_does_not() {
    let mut manifest = pinnable_null_manifest();
    manifest.surfaces[0].version = Some(Version {
        major: 0,
        minor: 255,
    });
    manifest.surfaces[0].walk = WalkOutcome::KnownPrefix;
    for interface in [false, true] {
        let mut manifest = manifest.clone();
        let surface_index = usize::from(interface);
        if interface {
            manifest.surfaces[0].source = SurfaceSource::Interface {
                index: 0,
                raw_name_hex: Some("504b4353203131".into()),
                name_lossy: Some("PKCS 11".into()),
                name_error: None,
                flags: 0,
                classification: InterfaceClassification::ExactStandard,
            };
            manifest.surfaces.insert(
                0,
                SurfaceRecord {
                    source: SurfaceSource::LegacyFunctionList,
                    acquisition: Acquisition::Absent,
                    version: None,
                    walk: WalkOutcome::NotWalked,
                    functions: vec![],
                },
            );
            manifest.interface_list = Acquisition::Ok;
        }
        let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let claims = semantic_source_claims(&[], std::slice::from_ref(&manifest), &pins);
        assert!(
            claims.incomplete.is_empty(),
            "complete common inventory is independent of version metadata"
        );
        manifest.surfaces[surface_index].walk = WalkOutcome::Unreadable {
            detail: "slot 3 unavailable".into(),
        };
        manifest.surfaces[surface_index].functions.truncate(3);
        let pins = crate::discovery::identity::pin_manifest_objects(&manifest).unwrap();
        let claims = semantic_source_claims(&[], &[manifest], &pins);
        assert_eq!(
            claims.incomplete.len(),
            1,
            "observed NULLs cannot certify the unavailable tail"
        );
    }
}

fn scanned_with_heuristic_tables(count: usize) -> ReconciledModule {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let mut scanned = scanned_with(TEST_OBJECT, "/opt/heuristic.so", []);
    let object = scanned.object;
    scanned.scanned.tables = (0..count)
        .map(|index| ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Sign",
                object: TEST_OBJECT,
                object_path: "/opt/heuristic.so".into(),
                file_offset: index as u64 * 8,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000 + index as u64 * 0x1000,
            file_offset: Some(index as u64 * 0x1000),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        })
        .collect();
    scanned.entry_objects = vec![vec![object]; count];
    scanned.forward_verified = vec![vec![false]; count];
    scanned
}

fn inventory_policy(endpoint_limit: u64) -> AdmissionPolicy {
    AdmissionPolicy::inventory(
        crate::capacity::InventoryBudget::new(
            endpoint_limit,
            endpoint_limit.checked_mul(8).unwrap(),
        )
        .unwrap(),
    )
}

fn inventory_plan(
    slots: Vec<Slot>,
    modules: Vec<ModuleSummary>,
    endpoint_limit: u64,
) -> AttachPlan {
    let mut plan =
        AttachPlan::from_slots_with_policy(slots, inventory_policy(endpoint_limit)).unwrap();
    plan.modules = modules;
    plan.entries_seen = plan.slots.len();
    plan
}

fn object_slot(index: u32, names: &[&str], descriptor_index: u32) -> Slot {
    Slot {
        index,
        descriptor_index,
        object: PinnedObjectId(7),
        object_path: "/opt/p11.so".into(),
        file_offset: 0x1000 + u64::from(index),
        names: names.iter().map(|name| name.to_string()).collect(),
        aliased: names.len() >= 2,
        semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(0)],
    }
}

fn object_plan(slots: Vec<Slot>) -> AttachPlan {
    AttachPlan::from_slots_with_policy(slots, AdmissionPolicy::detailed()).unwrap()
}

#[test]
fn counter_policy_conversion_preserves_plan() {
    let mut detailed = object_plan(vec![
        object_slot(0, &["C_SignInit"], 43),
        object_slot(1, &["C_Sign"], 43),
        object_slot(2, &["C_Verify"], 43),
    ]);
    detailed.deactivate(1);
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    let converted = detailed.with_counters_policy(budget).unwrap();
    assert!(matches!(
        converted.admission_policy(),
        AdmissionPolicy::Counters(budget) if budget.endpoint_limit() == 8192
    ));
    assert_eq!(converted.slots, detailed.slots);
    assert_eq!(converted.modules, detailed.modules);
    for index in 0..3 {
        assert_eq!(
            converted.is_active(index),
            detailed.is_active(index),
            "activity survives conversion"
        );
    }
    assert!(!converted.is_active(1));
    // Over-budget conversion refuses without mutating the source.
    let tight = crate::capacity::CounterBudget::new(2).unwrap();
    assert!(detailed.with_counters_policy(tight).is_err());
    assert!(matches!(
        detailed.admission_policy(),
        AdmissionPolicy::Detailed(_)
    ));
}

#[test]
fn counter_readmission_demotes_manifest_slots_before_policy_flip() {
    // A Detailed discovery plan over manifest inputs carries
    // semantic slots; counter re-admission must shed the
    // argument-read authority (counters never read arguments)
    // while keeping every slot's identity and names.
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Encrypt", 0x20)]);
    let detailed =
        build_from_test_sources_with_policy(&[], &[manifest], AdmissionPolicy::detailed());
    assert!(
        detailed.slots.iter().any(|slot| slot.descriptor_index != 0),
        "precondition: the manifest discovery plan carries semantic slots"
    );
    let mut counters = detailed.clone();
    counters.demote_slots_to_count_only();
    for slot in &counters.slots {
        assert_eq!(slot.descriptor_index, 0, "slot {} demoted", slot.index);
        assert_eq!(slot.semantics, SlotSemantics::COUNT_ONLY);
        assert!(
            !slot.semantic_authorized,
            "slot {} unauthorized",
            slot.index
        );
    }
    assert_eq!(
        counters.slots.len(),
        detailed.slots.len(),
        "demotion keeps every slot"
    );
    for (before, after) in detailed.slots.iter().zip(counters.slots.iter()) {
        assert_eq!(before.index, after.index);
        assert_eq!(before.object, after.object);
        assert_eq!(before.file_offset, after.file_offset);
        assert_eq!(before.names, after.names, "names survive for selection");
        assert_eq!(before.module_ids, after.module_ids);
    }
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    let converted = counters.with_counters_policy(budget).unwrap();
    converted
        .validate_slot_index()
        .expect("a demoted plan validates under Counters");
}

#[test]
fn counter_readmission_helper_admits_semantic_slots_under_budget() {
    // The shared re-admission triple both engine sites call: the
    // budget refuses before any mutation, semantic slots demote,
    // the policy flips, and the demoted plan validates.
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Encrypt", 0x20)]);
    let mut plan =
        build_from_test_sources_with_policy(&[], &[manifest], AdmissionPolicy::detailed());
    assert!(
        plan.slots.iter().any(|slot| slot.descriptor_index != 0),
        "precondition: the manifest discovery plan carries semantic slots"
    );
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    plan.admit_counters_under_budget(budget).unwrap();
    assert!(
        matches!(
            plan.admission_policy(),
            AdmissionPolicy::Counters(kept) if kept == budget
        ),
        "the helper flips to Counters under the budget"
    );
    for slot in &plan.slots {
        assert_eq!(slot.descriptor_index, 0, "slot {} demoted", slot.index);
        assert_eq!(slot.semantics, SlotSemantics::COUNT_ONLY);
        assert!(
            !slot.semantic_authorized,
            "slot {} unauthorized",
            slot.index
        );
    }
    plan.validate_slot_index()
        .expect("a helper-admitted plan validates under Counters");
    // Over-budget admission refuses without mutating the source.
    let manifest = manifest_with(vec![resolved("C_Sign", 0x10), resolved("C_Encrypt", 0x20)]);
    let mut over =
        build_from_test_sources_with_policy(&[], &[manifest], AdmissionPolicy::detailed());
    let before = over.clone();
    let tight_limit = u64::try_from(over.slots.len().saturating_sub(1)).unwrap();
    let tight = crate::capacity::CounterBudget::new(tight_limit).unwrap();
    assert!(over.admit_counters_under_budget(tight).is_err());
    assert_eq!(over.slots, before.slots, "slots untouched on refusal");
    assert!(
        matches!(over.admission_policy(), AdmissionPolicy::Detailed(_)),
        "refusal leaves the Detailed plan untouched"
    );
}

#[test]
fn counter_consumed_adoption_restores_staged_prefix() {
    let rebuilt = object_plan(vec![
        object_slot(0, &["C_SignInit"], 43),
        object_slot(1, &["C_Sign"], 43),
        object_slot(2, &["C_Verify"], 43),
    ]);
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    let mut rebuilt = rebuilt.with_counters_policy(budget).unwrap();
    assert_eq!(rebuilt.counter_consumed_end(), 0);
    rebuilt.adopt_counter_consumed(2).unwrap();
    assert_eq!(rebuilt.counter_consumed_end(), 2);
    assert!(rebuilt.adopt_counter_consumed(4).is_err());
    assert_eq!(rebuilt.counter_consumed_end(), 2);
}

#[test]
fn object_producer_plan_eligibility_requires_current_authority() {
    use ObjectSlotEligibility::{Eligible, Refused};
    let plan = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 43
        }
    );
    // Missing slots and index/owner bookkeeping refuse without authority.
    assert!(matches!(
        plan.object_slot_eligibility(7),
        Refused {
            reason: SemanticRefusal::IncompleteProvider,
            ..
        }
    ));
    let mut moved = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    moved.slots[0].index = 5;
    assert!(matches!(
        moved.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::IncompleteProvider,
            ..
        }
    ));
    let mut unowned = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    unowned.slots[0].module_ids.clear();
    assert!(matches!(
        unowned.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::IncompleteProvider,
            ..
        }
    ));
    let mut rival = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    rival.slots[0].module_ids.push(ModuleId(1));
    assert!(matches!(
        rival.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
    // Attestation and S1 consistency gate before any protocol reading.
    let mut unattested = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    unattested.slots[0].semantic_authorized = false;
    assert!(matches!(
        unattested.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Unattested,
            ..
        }
    ));
    let mut vague = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    vague.slots[0].semantic_ambiguous = true;
    assert!(matches!(
        vague.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
    let mut drifted = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    drifted.slots[0].semantics = SlotSemantics::COUNT_ONLY;
    assert!(matches!(
        drifted.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
    let mut wild = object_plan(vec![object_slot(0, &["C_SignInit"], 43)]);
    wild.slots[0].descriptor_index = 105;
    assert!(matches!(
        wild.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            ..
        }
    ));
}

#[test]
fn object_producer_plan_eligibility_refuses_count_only_none_and_ambiguous() {
    use crate::kinds::AliasAgreement;
    use ObjectSlotEligibility::{Eligible, Refused};
    // Eligible names never upgrade a frozen count-only slot.
    let plan = object_plan(vec![object_slot(0, &["C_CreateObject"], 0)]);
    assert!(matches!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    ));
    // Ordinary functions carry no object protocol.
    let plan = object_plan(vec![object_slot(0, &["C_Sign"], 44)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    );
    // S1 ambiguity, object disagreement and unknown names refuse.
    let plan = object_plan(vec![object_slot(0, &["C_SignInit", "C_VerifyInit"], 43)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::S1Ambiguous,
        }
    );
    let plan = object_plan(vec![object_slot(
        0,
        &["C_DestroyObject", "C_GetObjectSize"],
        23,
    )]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::ObjectDisagree,
        }
    );
    let plan = object_plan(vec![object_slot(0, &["C_Nonexistent"], 43)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::S1Ambiguous,
        }
    );
    // Vacuous agreement on empty names grants nothing without a cookie.
    let plan = object_plan(vec![object_slot(0, &[], 0)]);
    assert!(matches!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    ));
    // Control: the agreeing alias pair stays eligible.
    let plan = object_plan(vec![object_slot(
        0,
        &["C_VerifyInit", "C_VerifySignatureInit"],
        49,
    )]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 49
        }
    );
}

#[test]
fn object_producer_plan_eligibility_preserves_frozen_cookie_and_rechecks_extensions() {
    use crate::kinds::AliasAgreement;
    use ObjectSlotEligibility::{Eligible, Refused};
    // An agreeing alias added by extension changes the lowest index,
    // but eligibility keeps the frozen cookie.
    let mut plan = object_plan(vec![object_slot(0, &["C_VerifySignatureInit"], 95)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 95
        }
    );
    plan.slots[0].names.push("C_VerifyInit".into());
    assert_eq!(
        plan.object_slot_eligibility(0),
        Eligible {
            descriptor_index: 95
        }
    );
    // A disagreeing extension is rechecked and refused.
    plan.slots[0].names.push("C_SignInit".into());
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::S1Ambiguous,
        }
    );
    // A cookie whose function left the names refuses.
    let plan = object_plan(vec![object_slot(0, &["C_VerifyInit"], 95)]);
    assert_eq!(
        plan.object_slot_eligibility(0),
        Refused {
            reason: SemanticRefusal::Descriptor,
            agreement: AliasAgreement::Agree,
        }
    );
}

#[test]
fn scanned_interfaces_are_published_as_classified_surfaces() {
    use crate::discovery::scan::ScannedInterface;

    let mut scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);
    scanned.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });

    let plan = build_from_test_sources(&[scanned], &[]);
    assert_eq!(plan.modules[0].interfaces, 1);
    assert_eq!(plan.surfaces.len(), 2);
    assert_eq!(plan.surfaces[1].source, "interface[0] exact_standard");
    assert_eq!(plan.surfaces[1].walk, "full");
    assert_eq!(plan.surfaces[1].acquisition, "ok");
    assert_eq!(plan.surfaces[1].functions, 1);
}

/// A manifest that locates only its table getters: no surface is
/// walked, and the getters name where the code lives.
pub(crate) fn getter_only_manifest(getters: &[(&str, u64)]) -> Manifest {
    let mut m = manifest_with(vec![]);
    m.surfaces.clear();
    m.getters = getters
        .iter()
        .map(|(name, file_offset)| GetterRecord {
            name: (*name).into(),
            resolution: Resolution::Resolved {
                object: 0,
                file_offset: *file_offset,
            },
        })
        .collect();
    m
}

/// The attach window is named whenever a manifest names getters, the
/// mixed shape too; a manifest without getters opens none.
#[test]
fn every_manifest_naming_getters_activates_the_attach_window() {
    use crate::discovery::engine::manifests_name_getters;
    let plain = manifest_with(vec![FunctionRecord {
        name: "C_Initialize".into(),
        resolution: Resolution::Resolved {
            object: 0,
            file_offset: 0x1000,
        },
    }]);
    let mut mixed = plain.clone();
    mixed.getters = getter_only_manifest(&[("C_GetInterface", 0x1b00)]).getters;
    let getter_only = getter_only_manifest(&[("C_GetFunctionList", 0x1a70)]);
    assert!(!manifests_name_getters(&[]));
    assert!(!manifests_name_getters(std::slice::from_ref(&plain)));
    assert!(manifests_name_getters(std::slice::from_ref(&mixed)));
    assert!(manifests_name_getters(&[plain, getter_only]));
}

/// Corroboration targets: a getter-only manifest compares its getters;
/// a mixed manifest compares only its walked functions, so its getter
/// (not a table entry) cannot manufacture a scan Conflict.
#[test]
fn getter_targets_join_corroboration_only_for_getter_only_manifests() {
    use crate::discovery::engine::manifest_target_resolutions;
    let offsets = |m: &Manifest| -> Vec<u64> {
        manifest_target_resolutions(m)
            .into_iter()
            .filter_map(|resolution| match resolution {
                Resolution::Resolved { file_offset, .. } => Some(*file_offset),
                _ => None,
            })
            .collect()
    };
    let getter_only = getter_only_manifest(&[("C_GetFunctionList", 0x1a70)]);
    assert_eq!(offsets(&getter_only), vec![0x1a70]);
    let mut mixed = manifest_with(vec![FunctionRecord {
        name: "C_Initialize".into(),
        resolution: Resolution::Resolved {
            object: 0,
            file_offset: 0x1000,
        },
    }]);
    mixed.getters = getter_only.getters.clone();
    assert!(!crate::manifest_input::is_getter_only(&mixed));
    assert_eq!(offsets(&mixed), vec![0x1000]);
}

#[test]
fn two_getters_at_one_location_are_refused() {
    let m = getter_only_manifest(&[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1a70)]);
    let problems = crate::manifest_input::validate_structure(&m);
    assert!(
        problems.iter().any(|p| p.contains("shares its location")),
        "{problems:?}"
    );
}

/// A getter beside a walked selection table must agree with that
/// table's record of the same function, as with a surface's (twin:
/// the agreeing location raises no such problem).
#[test]
fn a_getter_disagreeing_with_a_selection_table_record_is_refused() {
    let mut m = getter_only_manifest(&[("C_GetInterface", 0x54)]);
    m.selection_evidence
        .tables
        .push(p11scope_manifest::manifest::SelectionTable {
            id: 0,
            version: p11scope_manifest::manifest::Version { major: 3, minor: 0 },
            walk: WalkOutcome::Full,
            functions: vec![resolved("C_GetInterface", 0x50)],
            semantic_authorized: false,
        });
    let disagrees = |m: &Manifest| {
        crate::manifest_input::validate_structure(m)
            .iter()
            .any(|p| p.contains("selection-table record"))
    };
    assert!(disagrees(&m));
    m.getters[0].resolution = Resolution::Resolved {
        object: 0,
        file_offset: 0x50,
    };
    assert!(!disagrees(&m));
}

/// A getter locates code in the manifest's own module: a getter in a
/// listed dependency would hook code the module record does not own
/// (twin: the same getter in the module is accepted).
#[test]
fn a_getter_outside_the_module_object_is_refused() {
    let mut m = getter_only_manifest(&[("C_GetInterface", 0x1b00)]);
    let mut dependency = m.objects[0].clone();
    dependency.id = 1;
    dependency.path = "/opt/libdependency.so".into();
    m.objects.push(dependency);
    let mut provenance = m.provenance_objects[0].clone();
    provenance.path = "/opt/libdependency.so".into();
    provenance.inode += 1;
    m.provenance_objects.push(provenance);
    let outside = |problems: &[String]| problems.iter().any(|p| p.contains("outside the module"));
    assert!(!outside(&crate::manifest_input::validate_structure(&m)));
    m.getters[0].resolution = Resolution::Resolved {
        object: 1,
        file_offset: 0x1b00,
    };
    let problems = crate::manifest_input::validate_structure(&m);
    assert!(outside(&problems), "{problems:?}");
}

#[test]
fn getter_only_manifest_is_a_valid_trusted_input() {
    // All three owner shapes: only the legacy getter, only the
    // interface getter, and both.
    for shape in [
        &[("C_GetFunctionList", 0x1a70)][..],
        &[("C_GetInterface", 0x1b00)][..],
        &[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)][..],
    ] {
        let m = getter_only_manifest(shape);
        assert_eq!(
            crate::manifest_input::validate_structure(&m),
            Vec::<String>::new(),
            "{shape:?}"
        );
        assert!(crate::manifest_input::is_getter_only(&m), "{shape:?}");
        let p = build(&m);
        assert_eq!(p.slots.len(), shape.len(), "{shape:?}: {:?}", p.slots);
        assert!(p.surfaces.is_empty(), "{shape:?}: no walked surface");
        // An honest unwalked legacy surface beside the getters is a
        // getter-only manifest too.
        let mut placeholder = m.clone();
        placeholder.surfaces = manifest_with(vec![]).surfaces;
        placeholder.surfaces[0].acquisition = Acquisition::Absent;
        placeholder.surfaces[0].walk = WalkOutcome::NotWalked;
        assert_eq!(
            crate::manifest_input::validate_structure(&placeholder),
            Vec::<String>::new(),
            "{shape:?}"
        );
        assert!(crate::manifest_input::is_getter_only(&placeholder));
    }
    // Without getters, a manifest still records its legacy surface.
    let mut bare = getter_only_manifest(&[]);
    bare.getters.clear();
    assert!(!crate::manifest_input::is_getter_only(&bare));
    assert!(
        crate::manifest_input::validate_structure(&bare)
            .iter()
            .any(|problem| problem.contains("exactly one legacy acquisition surface"))
    );
    let m = getter_only_manifest(&[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)]);
    // The schema stays additive: a manifest without getters serializes
    // without the field, and a getter manifest round-trips.
    let text = serde_json::to_string(&manifest_with(vec![])).unwrap();
    assert!(!text.contains("getters"), "{text}");
    let text = serde_json::to_string(&m).unwrap();
    assert_eq!(serde_json::from_str::<Manifest>(&text).unwrap(), m);
}

#[test]
fn getter_records_are_validated_like_function_records() {
    let refused = |m: &Manifest, needle: &str| {
        let problems = crate::manifest_input::validate_structure(m);
        assert!(
            problems.iter().any(|problem| problem.contains(needle)),
            "{needle:?} not in {problems:?}"
        );
    };
    refused(
        &getter_only_manifest(&[("C_Initialize", 0x10)]),
        "is not one of C_GetFunctionList, C_GetInterfaceList, C_GetInterface",
    );
    refused(
        &getter_only_manifest(&[("C_GetFunctionList", 0x10), ("C_GetFunctionList", 0x20)]),
        "duplicate getter",
    );
    let mut missing = getter_only_manifest(&[("C_GetFunctionList", 0x10)]);
    missing.getters[0].resolution = Resolution::Resolved {
        object: 7,
        file_offset: 0x10,
    };
    refused(&missing, "refers to missing object id 7");
    let mut unresolved = getter_only_manifest(&[("C_GetFunctionList", 0x10)]);
    unresolved.getters[0].resolution = Resolution::NullPointer;
    refused(&unresolved, "must be resolved");
    // Beside a walked surface the getter must agree with the surface's
    // own record of that function.
    let mut walked = manifest_with(vec![
        resolved("C_Initialize", 0x10),
        resolved("C_Finalize", 0x20),
        resolved("C_GetInfo", 0x30),
        resolved("C_GetFunctionList", 0x40),
    ]);
    walked.getters = vec![GetterRecord {
        name: "C_GetFunctionList".into(),
        resolution: Resolution::Resolved {
            object: 0,
            file_offset: 0x44,
        },
    }];
    refused(
        &walked,
        "disagrees with the surface or selection-table record",
    );
    walked.getters[0].resolution = Resolution::Resolved {
        object: 0,
        file_offset: 0x40,
    };
    assert_eq!(
        crate::manifest_input::validate_structure(&walked),
        Vec::<String>::new()
    );
    // ...and lowers once.
    let p = build(&walked);
    assert_eq!(
        p.slots
            .iter()
            .filter(|slot| slot.names == vec!["C_GetFunctionList"])
            .count(),
        1
    );
}

#[test]
fn getter_only_manifest_lowers_each_getter_to_a_named_slot() {
    let m = getter_only_manifest(&[("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)]);
    let p = build(&m);
    assert_eq!(p.modules.len(), 1, "the getters' provider is a module");
    assert_eq!(p.slots.len(), 2, "{:?}", p.slots);
    for (name, file_offset) in [("C_GetFunctionList", 0x1a70), ("C_GetInterface", 0x1b00)] {
        let slot = p
            .slots
            .iter()
            .find(|slot| slot.names == vec![name])
            .unwrap_or_else(|| panic!("no {name} slot: {:?}", p.slots));
        assert_eq!(slot.file_offset, file_offset);
        assert!(!slot.aliased);
        // Count-only: a live table holding the same getter never
        // changes this slot's descriptor.
        assert!(!slot.semantic_authorized, "{name}");
        assert_eq!(slot.descriptor_index, 0, "{name}");
    }
    assert_eq!(p.entries_seen, 2);
}

#[test]
fn one_slot_per_unique_target_and_aliases_flagged() {
    let m = manifest_with(vec![
        resolved("C_Sign", 0x10),
        resolved("C_Verify", 0x20),
        resolved("C_OpenSession", 0x40),
        resolved("C_CancelFunction", 0x30),
        resolved("C_WaitForSlotEvent", 0x30),
    ]);
    let p = build(&m);
    assert_eq!(p.slots.len(), 4, "aliased pair collapses to one slot");
    assert_eq!(p.entries_seen, 5);
    let aliased: Vec<&Slot> = p.slots.iter().filter(|s| s.aliased).collect();
    assert_eq!(aliased.len(), 1);
    assert_eq!(
        aliased[0].names,
        vec!["C_CancelFunction", "C_WaitForSlotEvent"]
    );
    assert!(aliased[0].semantic_ambiguous);
    assert_eq!(aliased[0].semantics, SlotSemantics::COUNT_ONLY);
    // Slot indices are dense and start at zero.
    let idx: Vec<u32> = p.slots.iter().map(|s| s.index).collect();
    assert_eq!(idx, vec![0, 1, 2, 3]);
    // Assert C_OpenSession slot gets the exact descriptor.
    let open_session_slot = p
        .slots
        .iter()
        .find(|s| s.names == vec!["C_OpenSession"])
        .unwrap();
    assert_eq!(
        open_session_slot.semantics,
        crate::kinds::descriptor("C_OpenSession").unwrap()
    );
    // The manifest is one module, and aliasing inside it is not module ambiguity.
    assert_eq!(p.modules.len(), 1);
    assert_eq!(p.modules[0].source, "manifest");
    assert_eq!(p.module_ambiguous, 0);
    for slot in &p.slots {
        assert_eq!(slot.module_ids, vec![ModuleId(0)]);
        assert_eq!(slot.object_path, "/opt/p11.so");
        assert_eq!(slot.object, PinnedObjectId(0));
    }
}

#[test]
fn scan_only_target_is_unverified_and_count_only() {
    let scanned = scanned_with(TEST_OBJECT, "/opt/p11.so", [0x10]);

    let plan = build_from_reconciled_modules(std::slice::from_ref(&scanned));

    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.entries_seen, 1);
    // Task 1.3 mislabel guard: the unlinked table's ordinal label is a
    // positional guess, never presented as a PKCS#11 name.
    assert_eq!(plan.slots[0].names, ["unknown"]);
    assert_eq!(plan.slots[0].semantics, SlotSemantics::COUNT_ONLY);
    assert!(!plan.slots[0].semantic_authorized);
    assert!(
        plan.slots[0].semantic_ambiguous,
        "an unnamed slot cannot resolve one descriptor"
    );
}
