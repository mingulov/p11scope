
#[test]
fn collected_graph_install_backing_refusal_swaps_nothing() {
    // The backing sink never became ready (no storage lease): the
    // step-0 precheck refuses before the first swap, so the pins stay
    // canonical.
    let mut case = graph_case_with_exit(true);
    drive_graph_case_to_install_step0(&mut case);
    let view = case.view;
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retiring view is claimed before install"
    );
    assert!(
        case.engine
            .graph.collected_graph
            .as_ref()
            .expect("boxed")
            .pins
            .loaned_output()
            .is_some(),
        "the pins loan is outstanding before install"
    );
    let revision = case.engine.publish.pinned.revision();
    let modules = case.engine.publish.modules.clone();
    let slots = case.engine.publish.plan.slots.clone();
    // Test-only seam: the backing sink is not ready at install.
    case.engine
        .graph.collected_graph
        .as_mut()
        .expect("boxed")
        .backing_storage = None;
    assert!(case.service(1).pending);
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedRetained));
    assert!(!graph.installed);
    // No half-swap: the pins loan is untouched and every canonical
    // (pins, modules, plan) is unchanged.
    assert!(
        graph.pins.loaned_output().is_some(),
        "the pins never swapped"
    );
    assert!(
        case.engine.publish.pinned.view_claims(view).is_some(),
        "the retired view stays claimed"
    );
    assert_eq!(case.engine.publish.pinned.revision(), revision);
    assert_eq!(case.engine.publish.modules, modules);
    assert_eq!(case.engine.publish.plan.slots, slots);
}

#[test]
fn collected_graph_reclaim_drains_removed_rows_and_selection() {
    // Small case: at Closed the input splits into removed rows plus
    // storage instead of riding whole to Done; Reclaim drains the rows
    // and the selection in bounded steps before Done.
    let mut case = graph_case_with_exit(true);
    drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Install)
    });
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::Closed));
    assert!(
        graph.removed.is_none(),
        "Closed splits the input into removed rows"
    );
    eprintln!(
        "reclaim-drain: removed rows at Install: {}",
        graph.removed_rows.len()
    );
    assert!(
        !graph.removed_rows.is_empty(),
        "the removed rows move into removed_rows"
    );
    assert!(
        graph.removed_storage.is_some(),
        "the removed storage moves with the rows"
    );
    assert!(
        graph.selection.is_some(),
        "the selection seals before Install"
    );
    // Reclaim drains both before Done, in bounded steps.
    drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Reclaim)
    });
    let mut rows_drained_in_reclaim = false;
    let mut selection_drained_in_reclaim = false;
    let reclaim_credits = drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
        if engine.graph.collected_graph.is_none() {
            return true;
        }
        let graph = engine.graph.collected_graph.as_ref().expect("boxed");
        assert_eq!(graph.phase, GraphPhase::Reclaim);
        if graph.removed_rows.is_empty() {
            rows_drained_in_reclaim = true;
        }
        if graph.selection.is_none() {
            selection_drained_in_reclaim = true;
        }
        false
    });
    assert!(
        case.engine.graph.collected_graph.is_none(),
        "the graph reaches Done"
    );
    assert!(rows_drained_in_reclaim, "Reclaim drains the removed rows");
    assert!(
        selection_drained_in_reclaim,
        "Reclaim drains the selection before Done"
    );
    assert!(
        reclaim_credits <= 64,
        "the drain takes bounded steps ({reclaim_credits})"
    );

    // Wide case: more removed rows than one stride, so the drain must
    // span credits — a bulk drop would empty them in one.
    const VIEWS: u32 = 48;
    let shared_file = tempfile::NamedTempFile::new().expect("a shared pin file");
    std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 8192]).expect("pin bytes");
    let shared_path = shared_file.path().to_path_buf();
    let shared_path_text = shared_path.to_str().expect("a utf-8 pin path").to_string();
    let keys: Vec<ObjectKey> = (0..VIEWS)
        .map(|index| ObjectKey {
            device: Device {
                major: 8,
                minor: u64::from(index),
            },
            inode: 1000 + u64::from(index),
        })
        .collect();
    let mut pins = PinnedObjects::empty();
    for (index, key) in keys.iter().enumerate() {
        let absorbed = pins.absorb(overlay_real_scan_pin(
            &shared_path,
            Some(*key),
            index as u64,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ));
        assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        record_scan_ownership(
            &mut pins,
            ProcessViewId::for_test(index as u32),
            *key,
            &shared_path_text,
        );
    }
    overlay_reback(
        &mut pins,
        &std::sync::Arc::new(std::fs::File::open(&shared_path).expect("the shared pin file")),
    );
    let scanned: Vec<ScannedModule> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut module = overlay_module(*key);
            module.view = ProcessViewId::for_test(index as u32);
            module.path.clone_from(&shared_path_text);
            module.exports = (0..16)
                .map(|slot| format!("export-{index}-{slot}"))
                .collect();
            module.tables[0].entries[0]
                .object_path
                .clone_from(&shared_path_text);
            module.tables[0].entries[0].file_offset = 0x1000;
            let mut second = module.tables[0].clone();
            second.address += 0x1000;
            second.entries[0].file_offset = 0x1800;
            module.tables.push(second);
            module
        })
        .collect();
    let (reconciled, _collapsed, lost) = reconcile_scanned_modules(&scanned, &mut pins);
    assert!(lost.is_empty(), "every wide row must reconcile");
    assert_eq!(reconciled.len(), VIEWS as usize);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned = pins;
    engine.publish.modules = reconciled;
    engine.publish.plan = plan::build_from_sources_for_policy(
        &engine.publish.modules,
        &[],
        &engine.publish.pinned,
        plan::AdmissionPolicy::Inventory(
            crate::capacity::inventory_endpoint_budget(Some(96)).unwrap(),
        ),
    );
    assert_eq!(engine.publish.plan.slots.len(), 96);
    engine.bind_plan_module_ids_for_test();
    insert_sizing_selection_rows(&mut engine, VIEWS);
    engine.view_table.ids.set_next(VIEWS);
    let mut session = ScriptedSession::default();
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    engine
        .graph.collected_test_pool
        .reference_set_limit(COLLECTED_GRAPH_POOL_BYTES);
    engine
        .retire.pending_retirements
        .extend((0..40u32).map(ProcessViewId::for_test));
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Install)
    });
    let staged = engine
        .graph.collected_graph
        .as_ref()
        .expect("boxed")
        .removed_rows
        .len();
    eprintln!("reclaim-drain: wide removed rows at Install: {staged}");
    assert!(
        staged > GRAPH_STRIDE,
        "the wide removal exceeds one stride ({staged})"
    );
    // The drain passes through a partial length: never whole at Done.
    let mut partial = false;
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        if engine.graph.collected_graph.is_none() {
            return true;
        }
        let len = engine
            .graph.collected_graph
            .as_ref()
            .expect("boxed")
            .removed_rows
            .len();
        if len > 0 && len < staged {
            partial = true;
        }
        false
    });
    assert!(
        engine.graph.collected_graph.is_none(),
        "the wide graph reaches Done"
    );
    assert!(
        partial,
        "the wide drain strides across credits (never whole at Done)"
    );
    assert!(engine.collected_graph_refused().is_none());
    assert_eq!(engine.graph.collected_graph_reclaim_forgotten, 0);
}

#[test]
fn collected_graph_singles_logical_retire_matches_multi_report() {
    let mut multi = graph_case_with_exit(true);
    assert!(!multi.session.logical_retirement.get());
    drive_graph_case_to_drained(&mut multi);
    assert_eq!(
        multi
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1
    );
    let mut single = graph_case_with_exit(true);
    single.session.logical_retirement.set(true);
    drive_graph_case_to_drained(&mut single);
    assert_eq!(
        single
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        0,
        "a logical leaf never begins native retirement"
    );
    assert_eq!(
        single
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released(),
        0
    );
    let logical: Vec<_> = single
        .engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "global native retirement")
        .collect();
    assert_eq!(logical.len(), 1, "one logical disclosure");
    assert_eq!(
        logical[0].reason,
        "retired links on this kernel are closed by the Session's terminal detach"
    );
    // Reports equal except that skip: views, modules, slots, claims,
    // tables, and the published tail. Both twins really retire (views
    // gone, slots inactive); the tail differs exactly by the logical
    // disclosure, which is the only facts-dirtying event, so only the
    // Singles twin executes the tail publication.
    assert!(
        multi
            .engine
            .view_table.views
            .iter()
            .all(|owner| owner.id() != multi.view)
    );
    assert!(
        single
            .engine
            .view_table.views
            .iter()
            .all(|owner| owner.id() != single.view)
    );
    assert!(
        !multi.engine.publish.plan.is_active(multi.original_slot.index)
            && !single.engine.publish.plan.is_active(single.original_slot.index)
    );
    assert_eq!(
        multi
            .engine
            .view_table.views
            .iter()
            .map(|owner| owner.id())
            .collect::<Vec<_>>(),
        single
            .engine
            .view_table.views
            .iter()
            .map(|owner| owner.id())
            .collect::<Vec<_>>(),
    );
    assert_eq!(multi.engine.publish.modules, single.engine.publish.modules);
    assert_eq!(multi.engine.publish.plan.slots, single.engine.publish.plan.slots);
    assert_eq!(
        multi.engine.selection.selection_claims.len(),
        single.engine.selection.selection_claims.len()
    );
    assert_eq!(
        multi.engine.selection.selection_tables.len(),
        single.engine.selection.selection_tables.len()
    );
    assert_eq!(multi.engine.tail_stats(), (0, 1));
    assert_eq!(single.engine.tail_stats(), (1, 0));
    // Both twins reclaim cleanly: installed reclaim drops the
    // session-shared exports clone as one leaf instead of taking the
    // forget path, so neither graph is forgotten. The Singles twin
    // keeps exactly its logical disclosure (no native call); the Multi
    // twin stays quiet.
    assert!(multi.engine.publish.counters.object_skips.is_empty());
    assert_eq!(multi.engine.graph.collected_graph_reclaim_forgotten, 0);
    assert_eq!(single.engine.graph.collected_graph_reclaim_forgotten, 0);
    assert_eq!(
        single
            .engine
            .publish.counters
            .object_skips
            .iter()
            .map(|skip| skip.subject.as_str())
            .collect::<Vec<_>>(),
        ["global native retirement"],
    );
}

#[test]
fn slot_copy_is_exact() {
    let (child, engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    let mut source = engine.publish.plan.slots[0].clone();
    source
        .names
        .extend(["extra-a".to_string(), "extra-b".to_string()]);
    source
        .module_ids
        .extend([plan::ModuleId(100), plan::ModuleId(101)]);
    let mut cursor = SlotCopy::new();
    let mut rows = Vec::with_capacity(2);
    for slot in [&source, &engine.publish.plan.slots[0]] {
        let mut done = false;
        for _ in 0..100_000 {
            if cursor.step(slot, &mut rows) {
                done = true;
                break;
            }
        }
        assert!(done, "the copy must complete");
    }
    assert_eq!(rows.len(), 2);
    for (copy, original) in rows.iter().zip([&source, &engine.publish.plan.slots[0]]) {
        assert_eq!(copy, &original.clone());
        assert_eq!(copy.object_path.capacity(), copy.object_path.len());
        assert_eq!(copy.names.capacity(), copy.names.len());
        for (copied, expected) in copy.names.iter().zip(original.names.iter()) {
            assert_eq!(copied, expected);
            assert_eq!(copied.capacity(), copied.len());
        }
        assert_eq!(copy.module_ids.capacity(), copy.module_ids.len());
        assert_eq!(copy.module_ids, original.module_ids);
    }
}

/// T4b helper: one binding, one claim and one table for every sizing view.
/// Synthetic literals (not pipeline output): they size the Install swap
/// and the Reclaim walk, which is the only load-bearing claim here.
fn insert_sizing_selection_rows(engine: &mut Engine, views: u32) {
    let generation = std::num::NonZeroU64::new(1).unwrap();
    for index in 0..views {
        let view = ProcessViewId::for_test(index);
        let object = engine.publish.modules[index as usize].object;
        let provider = engine
            .publish.pinned
            .owned_timing_key(object)
            .expect("every sizing object has a timing key");
        engine.selection.selection_bindings.insert(
            u64::from(index) + 1,
            SelectionBindingFact {
                id: u64::from(index) + 1,
                context: LoaderContextId::from_case_id((index % 255 + 1) as u8),
                view,
                object,
                file_offset: 0,
                hook_id: 0,
                abi: HookAbi::Interface,
                attached: false,
                retired: false,
                provider: plan::ModuleId(index),
                observed: false,
                coverage: SelectionCoverageState::OwnedOpen(generation),
            },
        );
        engine.selection.selection_claims.insert(
            SelectionClaimKey {
                binding_id: u64::from(index) + 1,
                view,
                context: 0,
                hook_owner: object,
                provider: provider.clone(),
                selected_object: object,
                table_file_offset: 0,
                version: SelectionVersionClass::V3_0,
                flags: 0,
                name: "C_Initialize",
                file_offset: 0,
            },
            SelectionClaim {
                target: plan::AttachKey {
                    object,
                    file_offset: 0,
                },
                object_path: format!("/sizing/provider-{index}.so"),
            },
        );
        engine.selection.selection_tables.insert(
            SelectionTableKey {
                view,
                provider,
                version: SelectionVersionClass::V3_0,
                flags: 0,
            },
            SelectionTableFact {
                object,
                file_offset: 0,
                targets: Vec::new(),
            },
        );
    }
}

#[test]
fn collected_finish_partial_multi_keeps_surviving_sibling() {
    // Two native groups: one retires whole, the other retires only its
    // first member. The surviving sibling stays active and attached; the
    // deferred member retires logically while its physical close waits
    // for the Session's terminal detach. Synthetic four-view population
    // in the sizing shape (one table per view): identical provider
    // binaries would dedup to a single plan slot.
    const VIEWS: u32 = 4;
    let shared_file = tempfile::NamedTempFile::new().expect("a shared pin file");
    std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 8192]).expect("pin bytes");
    let shared_path = shared_file.path().to_path_buf();
    let shared_path_text = shared_path.to_str().expect("a utf-8 pin path").to_string();
    let keys: Vec<ObjectKey> = (0..VIEWS)
        .map(|index| ObjectKey {
            device: Device {
                major: 8,
                minor: u64::from(index),
            },
            inode: 1000 + u64::from(index),
        })
        .collect();
    let mut pins = PinnedObjects::empty();
    for (index, key) in keys.iter().enumerate() {
        let absorbed = pins.absorb(overlay_real_scan_pin(
            &shared_path,
            Some(*key),
            index as u64,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ));
        assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        record_scan_ownership(
            &mut pins,
            ProcessViewId::for_test(index as u32),
            *key,
            &shared_path_text,
        );
    }
    overlay_reback(
        &mut pins,
        &std::sync::Arc::new(std::fs::File::open(&shared_path).expect("the shared pin file")),
    );
    let scanned: Vec<ScannedModule> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut module = overlay_module(*key);
            module.view = ProcessViewId::for_test(index as u32);
            module.path.clone_from(&shared_path_text);
            module.tables[0].entries[0]
                .object_path
                .clone_from(&shared_path_text);
            module.tables[0].entries[0].file_offset = 0x1000;
            module
        })
        .collect();
    let (reconciled, _collapsed, lost) = reconcile_scanned_modules(&scanned, &mut pins);
    assert!(lost.is_empty(), "every row must reconcile");
    assert_eq!(reconciled.len(), VIEWS as usize);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned = pins;
    engine.publish.modules = reconciled;
    engine.publish.plan = plan::build_from_sources_for_policy(
        &engine.publish.modules,
        &[],
        &engine.publish.pinned,
        plan::AdmissionPolicy::Inventory(
            crate::capacity::inventory_endpoint_budget(Some(8192)).unwrap(),
        ),
    );
    assert_eq!(engine.publish.plan.slots.len(), VIEWS as usize);
    engine.bind_plan_module_ids_for_test();
    insert_sizing_selection_rows(&mut engine, VIEWS);
    engine.view_table.ids.set_next(VIEWS);
    let mut session = ScriptedSession::default();
    // Hold the actual return close so even a worker which has not been
    // scheduled to finish cannot be mistaken for a stalled graph.
    let (entered_sender, entered) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let retirement = crate::attach::RetirementFixture::new_collected(
        &engine.publish.plan.slots,
        &engine.publish.pinned,
        Box::new(move |owned, producer| {
            if producer == crate::attach::ProducerProgram::UProbe("p11_return") {
                entered_sender.send(()).map_err(|error| error.to_string())?;
                resume
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .map_err(|error| error.to_string())?;
            }
            drop(owned);
            Ok(())
        }),
    );
    session.global_retirement = Some(std::cell::RefCell::new(retirement));
    let view_of: Vec<ProcessViewId> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| {
            let module = engine.publish.plan.module_of_slot(slot.index).unwrap();
            engine.publish.modules[module.0 as usize].scanned.view
        })
        .collect();
    assert_eq!(
        view_of
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        VIEWS as usize,
        "each slot belongs to its own view: {view_of:?}"
    );
    let retired: Vec<u32> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| view_of[slot.index as usize].get() < VIEWS - 1)
        .map(|slot| slot.index)
        .collect();
    let survivor = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| view_of[slot.index as usize].get() == VIEWS - 1)
        .map(|slot| slot.index)
        .unwrap();
    assert_eq!(retired.len(), 3);
    let whole = [retired[0], retired[1]];
    let partial = [retired[2], survivor];
    session
        .global_retirement
        .as_ref()
        .unwrap()
        .borrow_mut()
        .combine_slot_groups(&[&whole, &partial]);
    engine
        .retire.pending_retirements
        .extend((0..VIEWS - 1).map(ProcessViewId::for_test));
    let original_plan = engine.publish.plan.clone();
    let original_pins = engine.publish.pinned.revision();
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::NativePoll)
    });
    entered
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("the actual return closer reaches the owned gate");
    // Exhaust the former drain-loop allowance while completion is held.
    // Poll count does not witness worker progress or authorize Install.
    for _ in 0..4096 {
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        assert!(outcome.pending && !outcome.progressed && !outcome.changed);
    }
    assert_eq!(
        engine.graph.collected_graph.as_ref().map(|graph| graph.phase),
        Some(GraphPhase::NativePoll)
    );
    assert_eq!(
        engine.publish.plan, original_plan,
        "Install waits for native closure"
    );
    assert_eq!(engine.publish.pinned.revision(), original_pins);
    {
        let leaf = session.global_retirement.as_ref().unwrap().borrow();
        assert_eq!(leaf.released(), 1, "only the entry close completed");
        assert!(leaf.has_slot_link(survivor) && leaf.has_slot_link(retired[2]));
    }
    release.send(()).expect("release the owned return closer");
    drive_graph_until(&mut engine, &mut session, |_, _, outcome| !outcome.pending);
    let leaf = session.global_retirement.as_ref().unwrap().borrow();
    assert_eq!(
        leaf.released(),
        2,
        "both whole-group links closed exactly once"
    );
    assert_eq!(leaf.begins, 1, "begins counts whole groups only");
    assert_eq!(
        leaf.deferred_slots(),
        &std::collections::BTreeSet::from([retired[2]]),
        "the partial member is deferred"
    );
    assert!(engine.publish.plan.is_active(survivor), "the sibling stays active");
    assert!(leaf.has_slot_link(survivor), "the sibling stays attached");
    assert!(
        !engine.publish.plan.is_active(retired[2]),
        "the deferred member retires logically"
    );
    assert!(
        leaf.has_slot_link(retired[2]),
        "the deferred member stays attached for terminal close"
    );
    assert!(!engine.publish.plan.is_active(whole[0]) && !engine.publish.plan.is_active(whole[1]));
    assert!(!leaf.has_slot_link(whole[0]) && !leaf.has_slot_link(whole[1]));
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "global native retirement"
                && skip.reason == "physical close deferred to Session cleanup")
            .count(),
        1,
        "the deferral is disclosed once"
    );
}
