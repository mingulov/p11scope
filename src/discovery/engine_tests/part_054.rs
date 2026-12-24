
fn conflicting_loader_planning_fixture(mutated_original: bool) {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    let provider = engine.publish.modules[0].object;
    let mut loader = fixture.raw[0].clone();
    loader.tables.clear();
    let sha = if mutated_original {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&loader.path)
            .unwrap()
            .write_all(b"changed")
            .unwrap();
        assert!(!engine.publish.pinned.check_unchanged().unwrap());
        assert!(engine.publish.pinned.provider_changed());
        // This control starts after the existing metadata check detects the
        // original held file's mutation; it does not model an undetected write.
        "changed-provider-digest"
    } else {
        let _file = overlay_backing_file(&fixture.dir, "conflicting-loader.so");
        loader.path = fixture
            .dir
            .path()
            .join("conflicting-loader.so")
            .display()
            .to_string();
        assert_eq!(
            std::fs::read(&fixture.raw[0].path).unwrap(),
            std::fs::read(&loader.path).unwrap()
        );
        OVERLAY_SHA
    };
    let mut pins = real_scan_pin(Path::new(&loader.path), Some(loader.key), 221, sha);
    own_all_raws(&mut pins);
    let local = pins
        .id_for_scanned(&loader, loader.key, &loader.path)
        .unwrap();
    assert!(!engine.publish.pinned.exactly_matches(provider, &pins, local));
    let before = loader_planning_operation_counts(&engine);
    let (candidate, canonical_loader) = engine
        .loader_candidate(loader.view, &loader, &pins, local, Vec::new())
        .unwrap();
    assert!(canonical_loader.is_none());
    assert_eq!(candidate.delta.retire.len(), 3);
    assert!(candidate.pinned.summary(provider).is_none());
    assert!(candidate_identity_is_complete(
        &candidate.plan,
        &candidate.modules,
        &candidate.pinned
    ));
    assert_eq!(
        loader_planning_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
}

#[test]
fn loader_pin_reuse_rejects_equal_hash_conflicting_opened_file() {
    conflicting_loader_planning_fixture(false);
}

#[test]
fn loader_pin_reuse_rejects_changed_original_held_file() {
    conflicting_loader_planning_fixture(true);
}

#[test]
fn loader_pin_reuse_keeps_generation_checks_at_apply() {
    let fixture = LoaderPlanningFixture::new();
    for during_attach in [false, true] {
        let children = e06_spawn_sleeps(1);
        let pid = children[0].pid();
        let mut engine = fixture.engine();
        engine.view_table.views.retain(|view| view.id() != fixture.loader.view);
        engine
            .view_table.views
            .push(ProcessView::open(fixture.loader.view, pid).unwrap());
        let (candidate, loader) = fixture.candidate(&mut engine, false);
        let old_plan = engine.publish.plan.clone();
        let mut session = ScriptedSession::default();
        if during_attach {
            session.lose_generation_at_attach(pid);
        } else {
            session.lose_generations_at_preflight([Some(pid)]);
        }
        let mut additions_allowed = true;
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
            .unwrap();
        assert_eq!(
            outcome.disposition,
            if during_attach {
                ApplyDisposition::ConservativeRetirement
            } else {
                ApplyDisposition::Refused
            }
        );
        assert!(outcome.stale_views.contains(&fixture.loader.view));
        assert!(!additions_allowed);
        assert!(engine.publish.loader_plan_cache.is_none());
        assert!(engine.publish.pinned.summary(loader).is_none());
        assert_eq!(engine.publish.plan.slots, old_plan.slots);
        assert_eq!(engine.publish.plan.active_slot_count(), 6);
        assert_eq!(
            engine.intake.discovery_truncated, 1,
            "only the fixture's historical refusal"
        );
    }
}

#[test]
fn exact_loader_pin_is_view_owned_but_not_a_provider_module() {
    let child = SettledChild::spawn();
    let view = ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap();
    let (raw_modules, mut provider_pins) = pinned_owned_fixture();
    let provider_modules = reconcile_for_test(&raw_modules, &mut provider_pins);
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&provider_modules);
    engine.publish.pinned = provider_pins;
    engine.publish.modules = provider_modules;

    let maps = child.maps();
    let map_index = MapIndex::new(&maps).expect("settled child maps snapshot is valid");
    let executable = child.exe_path();
    let (loader_mapping, loader_path) = maps
        .iter()
        .filter(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        .find_map(|mapping| match map_index.resolve(mapping.start) {
            Resolved::File {
                path: MappedPath::Usable(path),
                ..
            } if path != executable => Some((mapping, path)),
            _ => None,
        })
        .expect("settled child has a mapped executable dependency");
    let loader_module = mapped_object(&view, loader_mapping, &loader_path);
    let loader_pins = pin_test_module(&view, &loader_module);
    let local_loader = loader_pins
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .unwrap();
    let (candidate, loader) = engine
        .loader_candidate(
            view.id(),
            &loader_module,
            &loader_pins,
            local_loader,
            Vec::new(),
        )
        .unwrap();
    let loader = loader.expect("the exact loader pin survives reconciliation");

    assert!(candidate.pinned.summary(loader).is_some());
    assert!(
        candidate
            .plan
            .modules
            .iter()
            .all(|module| module.object != loader),
        "a loader-only pin is not a provider module"
    );
    let (evidence, _) = discovery_evidence(
        &candidate.plan,
        &candidate.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert!(
        evidence
            .modules
            .iter()
            .all(|module| module.path != loader_module.path),
        "public discovery has no linker-only module"
    );
}

#[test]
fn exact_loader_pin_survives_cross_overlay_canonicalization() {
    let (mut engine, _, provider, _) = engine_with_overlay(104);
    let loader_module = overlay_module(overlay_key(102));
    let mut loader_pins = overlay_view_pin(&loader_module, 999, OVERLAY_SHA, 1, true);
    own_all_raws(&mut loader_pins);
    let (_, bind_skips) =
        bind_scanned_modules(std::slice::from_ref(&loader_module), &mut loader_pins);
    assert!(bind_skips.is_empty(), "{bind_skips:?}");
    let local_loader = loader_pins
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .unwrap();

    let (candidate, loader) = engine
        .loader_candidate(
            loader_module.view,
            &loader_module,
            &loader_pins,
            local_loader,
            Vec::new(),
        )
        .unwrap();
    let loader = loader.expect("the exact local loader pin survives reconciliation");

    assert_ne!(loader, provider);
    assert!(loader_pins.exactly_matches(local_loader, &candidate.pinned, loader));
    assert_eq!(
        candidate
            .pinned
            .id_for_scanned(&loader_module, loader_module.key, &loader_module.path),
        Some(loader)
    );
    assert!(
        candidate
            .pinned
            .view_claims(loader_module.view)
            .is_some_and(|claims| claims.pins.contains(&loader))
    );
    assert!(candidate.pinned.has_overlay_uncertainty());
    assert!(candidate_identity_is_complete(
        &candidate.plan,
        &candidate.modules,
        &candidate.pinned
    ));
    assert_eq!(candidate.plan.modules.len(), 1);
    assert_eq!(candidate.plan.modules[0].object, provider);
    assert!(
        candidate
            .plan
            .slots
            .iter()
            .all(|slot| slot.object != loader)
    );
    let (evidence, _) = discovery_evidence(
        &candidate.plan,
        &candidate.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(evidence.modules.len(), 1);

    let mut retired = candidate.pinned;
    let claims = retired
        .retire_view_only_if_proven_gone(loader_module.view, RetirementProof::Exited)
        .unwrap();
    assert!(claims.pins.contains(&loader));
    assert!(retired.summary(loader).is_none());
    assert_eq!(
        retired.id_for_scanned(&loader_module, loader_module.key, &loader_module.path),
        None,
        "retiring the loader view removes its raw ownership"
    );
}

#[test]
fn loader_collision_candidate_keeps_provider_retirement_without_loader_id() {
    const TEST: &str = "discovery::engine::tests::loader_collision_candidate_keeps_provider_retirement_without_loader_id";
    if !crate::test_support::isolation::enter(TEST, "loader-collision-candidate") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider-and-loader.so");
    // A small owned fixture, not the test binary: instrumented builds
    // exceed the object limit and refuse every pin.
    std::fs::copy(
        crate::discovery::identity::test_fixture::small_owned_object(),
        &path,
    )
    .unwrap();
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let len = file.metadata().unwrap().len() as usize;
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(address, libc::MAP_FAILED);
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    let mapping = maps
        .iter()
        .find(|mapping| (mapping.start..mapping.end).contains(&(address as u64)))
        .unwrap();
    let mut provider = mapped_object(&view, mapping, &path);
    provider.tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Sign",
            object: provider.key,
            object_path: provider.path.clone(),
            file_offset: 0x10,
        }],
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });
    let mut provider_pins = pin_test_module(&view, &provider);
    let provider_modules = reconcile_for_test(std::slice::from_ref(&provider), &mut provider_pins);
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&provider_modules);
    engine.publish.pinned = provider_pins;
    engine.publish.modules = provider_modules;
    let rejected_loader = engine.publish.plan.modules[0].object;

    let context_spec = |view| LoaderContextSpec {
        view,
        loader: rejected_loader,
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: scopekit_elf::SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine
        .loader_registry
        .preflight(context_spec(ProcessViewId::for_test(80)))
        .unwrap();
    let prepared = engine.loader_registry.prepare(prepared).unwrap();
    let attached = engine
        .loader_registry
        .preflight(context_spec(ProcessViewId::for_test(81)))
        .unwrap();
    let attached = engine.loader_registry.prepare(attached).unwrap();
    engine.loader_registry.mark_attached(attached).unwrap();
    let tombstoned = engine
        .loader_registry
        .preflight(context_spec(ProcessViewId::for_test(82)))
        .unwrap();
    let tombstoned = engine.loader_registry.prepare(tombstoned).unwrap();
    engine.loader_registry.mark_attached(tombstoned).unwrap();
    engine.loader_registry.tombstone(tombstoned).unwrap();

    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&[0])
        .unwrap();
    let loader_module = mapped_object(&view, mapping, &path);
    let loader_pins = pin_test_module(&view, &loader_module);
    let local_loader = loader_pins
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .unwrap();
    let (candidate, loader) = engine
        .loader_candidate(
            view.id(),
            &loader_module,
            &loader_pins,
            local_loader,
            Vec::new(),
        )
        .unwrap();

    assert!(loader.is_none(), "the conflicting loader has no authority");
    assert_eq!(candidate.delta.retire.len(), 1);
    assert!(
        candidate
            .plan
            .slots
            .iter()
            .all(|slot| !candidate.plan.is_active(slot.index))
    );
    assert!(candidate_identity_is_complete(
        &candidate.plan,
        &candidate.modules,
        &candidate.pinned
    ));
    let admission = candidate_admission(
        &engine.view_table.views,
        &[],
        &candidate.views,
        &engine.loader_registry,
        &candidate.pinned,
        &engine.publish.pinned,
        true,
    );
    assert_eq!(
        admission.missing_contexts,
        vec![prepared, attached, tombstoned],
        "Prepared, Attached, and Tombstoned loader pins are all candidate evidence"
    );

    assert!(candidate.pinned.rejects(loader_module.key));
    let rejected_keys = candidate.pinned.newly_rejected_keys(&engine.publish.pinned);
    let outcome = ApplyOutcome {
        missing_contexts: admission.missing_contexts.clone(),
        newly_rejected_keys: rejected_keys.clone(),
        ..ApplyOutcome::default()
    };
    let mut pending_views = PendingViewRetirements::new();
    engine.queue_apply_outcome(&outcome, &mut pending_views);
    assert_eq!(engine.retire.pending_rejected_keys, rejected_keys);
    drop(candidate);
    engine.loader_registry.cancel_prepared(prepared).unwrap();
    engine.loader_registry.remove(prepared).unwrap();
    engine.loader_registry.tombstone(attached).unwrap();
    engine.loader_registry.remove(attached).unwrap();
    engine.loader_registry.remove(tombstoned).unwrap();
    let keys = engine.retire.pending_rejected_keys.clone();
    let replay = engine
        .conservative_candidate(&BTreeSet::new(), &keys)
        .unwrap();
    assert!(
        replay.pinned.rejects(loader_module.key),
        "serial context cleanup cannot discard the collision that selected it"
    );
    assert_eq!(
        replay.delta.retire.len(),
        1,
        "the fresh post-cleanup candidate must retain the affected provider retirement"
    );
    assert_eq!(unsafe { libc::munmap(address, len) }, 0);
}

#[test]
fn live_candidate_captures_rejected_keys_before_fallible_plan_extension() {
    let fixture = ScanManifestFixture::new();
    let (_, raw_modules, mut pins, _) = same_object_scan_and_manifest(&fixture, 0x10);
    let modules = reconcile_for_test(&raw_modules, &mut pins);
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    assert_eq!(engine.publish.plan.slots.len(), 1);
    engine.publish.plan.slots[0].descriptor_index += 1;
    engine.publish.plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
    engine.publish.plan.slots[0].semantic_ambiguous = true;
    engine.publish.pinned = pins;
    engine.publish.modules = modules;

    let rejected = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 254,
            minor: 1,
        },
        inode: u64::MAX - 1,
    };
    let mut candidate_pins = engine.publish.pinned.clone();
    assert!(
        candidate_pins
            .reapply_rejected_keys(&[rejected].into_iter().collect())
            .is_empty()
    );

    assert!(
        engine
            .live_candidate(candidate_pins, raw_modules, Vec::new())
            .is_err(),
        "the fixture reaches the fallible plan-extension boundary"
    );

    assert_eq!(
        engine.retire.pending_rejected_keys,
        [rejected].into_iter().collect(),
        "later plan construction cannot erase the already-proved rejection"
    );
}

#[test]
fn conservative_intent_survives_refusal_until_current_candidate_commits() {
    let fixture = ScanManifestFixture::new();
    let (_, raw_modules, mut pins, _) = same_object_scan_and_manifest(&fixture, 0x10);
    let modules = reconcile_for_test(&raw_modules, &mut pins);
    let retired = raw_modules[0].view;
    let rejected = pins.pinned().next().unwrap().key;
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine.retire.pending_retirements.insert(retired);
    engine.retire.pending_rejected_keys.insert(rejected);

    let retirements = engine.retire.pending_retirements.clone();
    let rejected_keys = engine.retire.pending_rejected_keys.clone();
    let candidate = engine
        .conservative_candidate(&retirements, &rejected_keys)
        .unwrap();
    assert!(candidate.delta.new.is_empty());
    assert!(candidate.delta.replace.is_empty());
    assert!(candidate.plan.modules.is_empty());
    assert!(candidate.pinned.rejects(rejected));

    let mut pending_views = PendingViewRetirements::new();
    let refused = ApplyOutcome {
        stale_views: [ProcessViewId::for_test(91)].into_iter().collect(),
        newly_rejected_keys: rejected_keys.clone(),
        ..ApplyOutcome::default()
    };
    assert!(!engine.queue_conservative_outcome(
        &refused,
        &retirements,
        &rejected_keys,
        &mut pending_views,
    ));
    assert_eq!(engine.retire.pending_retirements, retirements);
    assert_eq!(engine.retire.pending_rejected_keys, rejected_keys);

    let committed = ApplyOutcome {
        disposition: ApplyDisposition::Accepted,
        changed: true,
        newly_rejected_keys: rejected_keys.clone(),
        ..ApplyOutcome::default()
    };
    assert!(engine.queue_conservative_outcome(
        &committed,
        &retirements,
        &rejected_keys,
        &mut pending_views,
    ));
    assert!(engine.retire.pending_retirements.is_empty());
    assert!(engine.retire.pending_rejected_keys.is_empty());
}

#[test]
fn candidate_admission_keeps_exact_retained_and_local_stale_view_ids() {
    fn exited_view(id: ProcessViewId) -> ProcessView {
        let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

        wait_sleep_child_settled(child.pid());
        let view = ProcessView::open(id, child.pid()).unwrap();
        child.close();

        assert!(!view.still_the_same());
        view
    }

    let retained = exited_view(ProcessViewId::for_test(90));
    let local_new = exited_view(ProcessViewId::for_test(91));
    let candidate_views = [retained.id(), local_new.id()].into_iter().collect();
    let admission = candidate_admission(
        std::slice::from_ref(&retained),
        &[&local_new],
        &candidate_views,
        &LoaderRegistry::default(),
        &PinnedObjects::empty(),
        &PinnedObjects::empty(),
        false,
    );

    assert_eq!(admission.stale_views, candidate_views);
    assert!(!admission.targets_ok);
}

#[test]
fn post_retirement_target_failure_requires_conservative_apply() {
    let failed = CandidateAdmission {
        targets_ok: false,
        ..CandidateAdmission::default()
    };

    assert!(
        !failed.requires_conservative_apply(false),
        "a pure preflight failure leaves the transaction unchanged"
    );
    assert!(
        failed.requires_conservative_apply(true),
        "after dynamic retirement the same failure must commit conservative subtraction"
    );
}

#[test]
fn every_pre_mutation_refusal_latches_shared_active_slot_provenance() {
    fn plans() -> (plan::AttachPlan, plan::AttachPlan, u32) {
        let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
        let mut current = plan_with(1, 0);
        current.slots[0].descriptor_index = descriptor;
        current.slots[0].semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
        let mut rebuilt = current.clone();
        let mut second = rebuilt.modules[0].clone();
        second.id = plan::ModuleId(1);
        second.object = PinnedObjectId(43);
        second.key.inode = 43;
        second.path = "/opt/peer.so".into();
        rebuilt.modules.push(second);
        rebuilt.slots[0].descriptor_index = 0;
        rebuilt.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        rebuilt.slots[0].semantic_ambiguous = true;
        rebuilt.slots[0].module_ids.push(plan::ModuleId(1));
        let mut candidate = current.clone();
        let delta = candidate.extend_exact(rebuilt).unwrap();
        assert_eq!(delta.replace.len(), 1);
        (current, candidate, descriptor)
    }

    let refusals = [
        (
            "target preflight",
            CandidateAdmission {
                targets_ok: false,
                ..CandidateAdmission::default()
            },
        ),
        (
            "stale generation",
            CandidateAdmission {
                stale_views: [ProcessViewId::for_test(91)].into_iter().collect(),
                targets_ok: true,
                ..CandidateAdmission::default()
            },
        ),
        (
            "missing loader context",
            CandidateAdmission {
                missing_contexts: vec![LoaderContextId::from_case_id(7)],
                targets_ok: true,
                ..CandidateAdmission::default()
            },
        ),
    ];

    for (label, admission) in refusals {
        let (current, candidate, descriptor) = plans();
        let mut engine = Engine::empty();
        engine.publish.plan = current;

        assert!(admission.refuses_candidate(), "{label}");
        assert!(
            engine.latch_candidate_ambiguity(&candidate),
            "{label} must report a canonical semantic change"
        );
        assert_eq!(engine.publish.plan.slots[0].descriptor_index, descriptor, "{label}");
        assert_eq!(
            engine.publish.plan.slots[0].module_ids,
            [plan::ModuleId(0)],
            "{label}"
        );
        assert_eq!(engine.publish.plan.module_of_slot(0), None, "{label}");
        assert_eq!(engine.publish.plan.module_ambiguous, 1, "{label}");
        assert_eq!(engine.publish.discovery.module_ambiguous, 1, "{label}");
        assert!(
            !engine.latch_candidate_ambiguity(&candidate),
            "{label} must be idempotent"
        );
    }
}

#[test]
fn context_free_refresh_does_not_create_retirement_intent() {
    let removed = [ProcessViewId::for_test(1)].into_iter().collect();
    let context_views = [ProcessViewId::for_test(2)].into_iter().collect();
    let failed = [ProcessViewId::for_test(3)].into_iter().collect();

    assert_eq!(
        completed_retirement_intent(&removed, &context_views, &failed),
        [ProcessViewId::for_test(1), ProcessViewId::for_test(2)].into_iter().collect(),
        "removed views and successful context retirements persist; a context-free refresh does not"
    );
}

#[test]
fn post_retirement_local_new_stale_requires_conservative_apply() {
    let stale = CandidateAdmission {
        stale_views: [ProcessViewId::for_test(91)].into_iter().collect(),
        targets_ok: true,
        ..CandidateAdmission::default()
    };

    assert!(
        !stale.requires_conservative_apply(false),
        "a pre-mutation local generation loss leaves canonical topology unchanged"
    );
    assert!(
        stale.requires_conservative_apply(true),
        "after dynamic retirement local-only staleness still requires static subtraction"
    );
}

#[test]
fn post_attach_generation_loss_detaches_and_cannot_commit_stale_candidate() {
    let view = ProcessView::open(ProcessViewId::for_test(91), std::process::id()).unwrap();
    let checks = Cell::new(0usize);
    let outcome = generation_checked_mutation(
        || {
            let call = checks.get();
            checks.set(call + 1);
            view.still_the_same() && call == 0
        },
        || "attached",
    );
    let mut detached = 0;
    let mut retired_views = 0;
    let mut committed = false;
    match outcome {
        GenerationMutation::PostcheckFailed(value) => {
            assert_eq!(value, "attached");
            detached += 1;
            retired_views += 1;
        }
        GenerationMutation::Committed(_) => committed = true,
        GenerationMutation::PrecheckFailed => {}
    }

    assert_eq!(checks.get(), 2, "generation is checked on both sides");
    assert_eq!(detached, 1, "post-attach loss triggers one cleanup");
    assert_eq!(retired_views, 1, "the stale candidate view is retired now");
    assert!(!committed, "stale ownership is never committed");

    let (raw_modules, mut pins) = pinned_owned_fixture();
    let stale = raw_modules[0].view;
    let (modules, skipped) = bind_scanned_modules(&raw_modules, &mut pins);
    assert!(skipped.is_empty());
    let (remaining_pins, remaining_modules) =
        candidate_sources_without_view(&pins, &modules, stale);
    assert!(
        remaining_modules.is_empty(),
        "stale module ownership is removed"
    );
    assert_eq!(
        remaining_pins.pinned().count(),
        0,
        "stale pins are removed before the candidate can commit"
    );
    let remaining_reconciled: Vec<_> = modules
        .iter()
        .filter(|module| module.scanned.view != stale)
        .cloned()
        .collect();

    let mut candidate = LiveCandidate {
        pinned: pins,
        modules,
        plan: plan::build_from_reconciled_modules(&[]),
        delta: plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: Vec::new(),
        },
        views: [stale].into_iter().collect(),
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
        selection_claims: BTreeMap::new(),
        selection_tables: BTreeMap::new(),
        selection_admission: None,
        manifest_selection_admissions: Vec::new(),
        manifest_inventory_slots: BTreeMap::new(),
        loader_plan_proof: None,
        exec_preservations: Vec::new(),
        exec_completions: Vec::new(),
        asked_getters: BTreeSet::new(),
        built_by_full_rebuild: false,
        left_out: false,
        modules_unchanged: false,
    };
    commit_cleaned_candidate_identity(
        &mut candidate,
        remaining_pins,
        remaining_reconciled,
        &[stale].into_iter().collect(),
    );
    assert!(candidate.modules.is_empty());
    assert!(candidate.pinned.pinned().next().is_none());
    assert!(candidate.views.is_empty());
}
