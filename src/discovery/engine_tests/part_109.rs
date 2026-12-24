
/// T5 helper: a collected native carrier over the engine's current plan
/// and pins (the `CollectedFinishGraphCase` closer shape, over any engine).
fn facts_attach_collected_carrier(engine: &Engine, fail_return: bool) -> FactsCollectedCarrier {
    let release = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let gate = std::sync::Arc::clone(&release);
    let (entered_sender, entered) = std::sync::mpsc::channel();
    let (returned_sender, returned) = std::sync::mpsc::channel();
    let retirement = crate::attach::RetirementFixture::new_collected(
        &engine.publish.plan.slots,
        &engine.publish.pinned,
        Box::new(move |owned, producer| {
            if producer == crate::attach::ProducerProgram::UProbe("p11_return") {
                entered_sender.send(()).map_err(|error| error.to_string())?;
                let (lock, changed) = &*gate;
                let released = changed
                    .wait_timeout_while(
                        lock.lock().unwrap(),
                        std::time::Duration::from_secs(30),
                        |ready| !*ready,
                    )
                    .map_err(|error| error.to_string())?;
                if !*released.0 {
                    return Err("owned graph retirement release deadline".into());
                }
                returned_sender
                    .send(())
                    .map_err(|error| error.to_string())?;
                if fail_return {
                    return Err("actual graph return closer refused".into());
                }
            }
            drop(owned);
            Ok(())
        }),
    );
    let mut session = ScriptedSession::default();
    session.global_retirement = Some(std::cell::RefCell::new(retirement));
    (session, release, entered, returned)
}

/// T5 helper: the G5 collision dance against `object`, leaving its key in
/// `pending_rejected_keys` with live pins, plan and modules untouched.
fn facts_queue_rejected_key(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    object: PinnedObjectId,
) {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let summary = engine.publish.pinned.summary(object).unwrap();
    let key = summary.key;
    let sha256 = summary.sha256.to_string();
    let dir = tempfile::tempdir().unwrap();
    let peer = dir.path().join("different-kernel-file.so");
    std::fs::copy(engine.publish.pinned.attach_path_for(object).unwrap(), &peer).unwrap();
    let conflicting = real_scan_pin(&peer, Some(key), 991, &sha256);
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(conflicting);
    assert!(pins.rejects(key) && !skipped.is_empty());
    let raw = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine.live_candidate(pins, raw, skipped).unwrap();
    assert!(!candidate.delta.retire.is_empty());
    session.refuse_preflights([true]);
    let outcome = engine
        .apply_candidate(session, candidate, &mut false, false, &[])
        .unwrap();
    assert!(!outcome.accepted() && outcome.retains_intent());
    assert!(outcome.newly_rejected_keys.contains(&key));
    engine.queue_apply_outcome(&outcome, &mut PendingViewRetirements::new());
    assert!(engine.retire.pending_rejected_keys.contains(&key));
    session.refuse_preflights([]);
}

/// T5 helper: selection, corroboration, fallback and skip rows for the
/// pair-1 twin. `survivor` keeps its claims, tables, corroboration and
/// fallback; `rejected` loses all of them through the rejected key.
fn facts_inject_pair1_rows(
    engine: &mut Engine,
    survivor: PinnedObjectId,
    rejected: PinnedObjectId,
) {
    let view = engine.view_table.views[0].id();
    let generation = std::num::NonZeroU64::new(1).unwrap();
    let spec = LoaderContextSpec {
        view,
        loader: survivor,
        mapping: None,
        hook: scopekit_elf::SymbolFact {
            virtual_address: 0,
            file_offset: 0,
        },
        state_address: None,
    };
    let context = engine.loader_registry.preflight(spec).unwrap();
    let context = engine.loader_registry.prepare(context).unwrap();
    engine.loader_registry.mark_attached(context).unwrap();
    let survivor_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == survivor)
        .unwrap()
        .clone();
    let survivor_provider = engine.publish.pinned.owned_timing_key(survivor).unwrap();
    let survivor_module = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == survivor)
        .unwrap()
        .id;
    engine.selection.selection_bindings.insert(
        7,
        SelectionBindingFact {
            id: 7,
            context,
            view,
            object: survivor,
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: survivor_module,
            observed: false,
            coverage: SelectionCoverageState::OwnedOpen(generation),
        },
    );
    let survivor_key = SelectionClaimKey {
        binding_id: 7,
        view,
        context: context.get(),
        hook_owner: survivor,
        provider: survivor_provider.clone(),
        selected_object: survivor,
        table_file_offset: 0x20,
        version: SelectionVersionClass::V3_0,
        flags: 0,
        name: "C_Initialize",
        file_offset: survivor_slot.file_offset,
    };
    let survivor_claim = SelectionClaim {
        target: plan::AttachKey {
            object: survivor,
            file_offset: survivor_slot.file_offset,
        },
        object_path: survivor_slot.object_path.clone(),
    };
    engine
        .selection.selection_claims
        .insert(survivor_key.clone(), survivor_claim.clone());
    // The latched table is computed, never hand-shaped, so the actives
    // loop meets its own latch exactly.
    let mut single = BTreeMap::new();
    single.insert(survivor_key.clone(), survivor_claim);
    let tables = selection_tables_from_claims(&single);
    assert_eq!(tables.len(), 1);
    let (table_key, table_fact) = tables.into_iter().next().unwrap();
    assert_eq!(table_key, selection_table_key(&survivor_key));
    engine.selection.selection_tables.insert(table_key, table_fact);
    // Drops: a rejected-target claim with and without a binding, a
    // retired binding's claim, an inactive target and a stale view.
    let rejected_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == rejected)
        .unwrap()
        .clone();
    let rejected_provider = engine.publish.pinned.owned_timing_key(rejected).unwrap();
    let rejected_module = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == rejected)
        .unwrap()
        .id;
    engine.selection.selection_bindings.insert(
        8,
        SelectionBindingFact {
            id: 8,
            context,
            view,
            object: rejected,
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: rejected_module,
            observed: false,
            coverage: SelectionCoverageState::OwnedOpen(generation),
        },
    );
    for (binding_id, target) in [
        (8u64, (rejected, rejected_slot.file_offset)),
        (999u64, (rejected, rejected_slot.file_offset)),
    ] {
        engine.selection.selection_claims.insert(
            SelectionClaimKey {
                binding_id,
                view,
                context: context.get(),
                hook_owner: rejected,
                provider: rejected_provider.clone(),
                selected_object: target.0,
                table_file_offset: 0x20,
                version: SelectionVersionClass::V3_0,
                flags: 0,
                name: "C_Initialize",
                file_offset: target.1,
            },
            SelectionClaim {
                target: plan::AttachKey {
                    object: target.0,
                    file_offset: target.1,
                },
                object_path: rejected_slot.object_path.clone(),
            },
        );
    }
    engine.selection.selection_bindings.insert(
        996,
        SelectionBindingFact {
            id: 996,
            context: LoaderContextId::from_case_id(9),
            view,
            object: survivor,
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: true,
            provider: survivor_module,
            observed: false,
            coverage: SelectionCoverageState::OwnedOpen(generation),
        },
    );
    engine.selection.selection_claims.insert(
        SelectionClaimKey {
            binding_id: 996,
            view,
            context: context.get(),
            hook_owner: survivor,
            provider: survivor_provider.clone(),
            selected_object: survivor,
            table_file_offset: 0x20,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            name: "C_Initialize",
            file_offset: survivor_slot.file_offset,
        },
        SelectionClaim {
            target: plan::AttachKey {
                object: survivor,
                file_offset: survivor_slot.file_offset,
            },
            object_path: survivor_slot.object_path.clone(),
        },
    );
    engine.selection.selection_claims.insert(
        SelectionClaimKey {
            binding_id: 7,
            view,
            context: context.get(),
            hook_owner: survivor,
            provider: survivor_provider.clone(),
            selected_object: survivor,
            table_file_offset: 0x20,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            name: "C_GetFunctionList",
            file_offset: 0xdead,
        },
        SelectionClaim {
            target: plan::AttachKey {
                object: survivor,
                file_offset: 0xdead,
            },
            object_path: survivor_slot.object_path.clone(),
        },
    );
    engine.selection.selection_claims.insert(
        SelectionClaimKey {
            binding_id: 7,
            view: ProcessViewId::for_test(999),
            context: context.get(),
            hook_owner: survivor,
            provider: survivor_provider.clone(),
            selected_object: survivor,
            table_file_offset: 0x20,
            version: SelectionVersionClass::V3_0,
            flags: 0,
            name: "C_Initialize",
            file_offset: survivor_slot.file_offset,
        },
        SelectionClaim {
            target: plan::AttachKey {
                object: survivor,
                file_offset: survivor_slot.file_offset,
            },
            object_path: survivor_slot.object_path.clone(),
        },
    );
    engine.selection.selection_tables.insert(
        SelectionTableKey {
            view,
            provider: rejected_provider,
            version: SelectionVersionClass::V3_0,
            flags: 0,
        },
        SelectionTableFact {
            object: rejected,
            file_offset: 0x20,
            targets: Vec::new(),
        },
    );
    engine
        .publish.counters
        .corroboration
        .push(([survivor].into_iter().collect(), "agreed"));
    engine
        .publish.counters
        .corroboration
        .push(([rejected].into_iter().collect(), "agreed"));
    engine.publish.counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 0,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement: survivor,
        proof: BoundFallbackProof {
            module: survivor,
            tables: Vec::new(),
            required_targets: BTreeMap::new(),
        },
    });
    engine.publish.counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 1,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement: rejected,
        proof: BoundFallbackProof {
            module: rejected,
            tables: Vec::new(),
            required_targets: BTreeMap::new(),
        },
    });
    engine.publish.counters.object_skips.push(Skipped {
        subject: "scan gap probe".into(),
        reason: "not mapped in the target".into(),
    });
    engine.publish.counters.object_skips.push(Skipped {
        subject: "old loss".into(),
        reason: "stale but kept".into(),
    });
}

/// T5 helper: selection, corroboration, fallback and skip rows for the
/// pair-2 twin. The only view retires, so every row drops.
fn facts_inject_pair2_rows(engine: &mut Engine) {
    let view = engine.view_table.views[0].id();
    let generation = std::num::NonZeroU64::new(1).unwrap();
    let object = engine.publish.plan.slots[0].object;
    let slot = engine.publish.plan.slots[0].clone();
    let provider = engine.publish.pinned.owned_timing_key(object).unwrap();
    let module = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == object)
        .unwrap()
        .id;
    // No registry context: the exited view drops every claim before the
    // binding half is read, and an attached context would make the twin
    // select conservative retirement instead of committing.
    engine.selection.selection_bindings.insert(
        7,
        SelectionBindingFact {
            id: 7,
            context: LoaderContextId::from_case_id(7),
            view,
            object,
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: module,
            observed: false,
            coverage: SelectionCoverageState::OwnedOpen(generation),
        },
    );
    for binding_id in [7u64, 999u64] {
        engine.selection.selection_claims.insert(
            SelectionClaimKey {
                binding_id,
                view,
                context: LoaderContextId::from_case_id(7).get(),
                hook_owner: object,
                provider: provider.clone(),
                selected_object: object,
                table_file_offset: 0x20,
                version: SelectionVersionClass::V3_0,
                flags: 0,
                name: "C_Initialize",
                file_offset: slot.file_offset,
            },
            SelectionClaim {
                target: plan::AttachKey {
                    object,
                    file_offset: slot.file_offset,
                },
                object_path: slot.object_path.clone(),
            },
        );
    }
    engine
        .publish.counters
        .corroboration
        .push(([object].into_iter().collect(), "agreed"));
    engine.publish.counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 0,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement: object,
        proof: BoundFallbackProof {
            module: object,
            tables: Vec::new(),
            required_targets: BTreeMap::new(),
        },
    });
    engine.publish.counters.object_skips.push(Skipped {
        subject: "old loss".into(),
        reason: "stale but kept".into(),
    });
}

/// T5 helper: the candidate-level outputs a Facts graph must reproduce
/// exactly against its `replay_pending_conservative` twin. Views and
/// bindings are outside the boundary: Consume retires them while the
/// replay never does. `ownership.pins` is outside too: the replay
/// re-pushes pins per bind while the conservative copy prunes rejected
/// ids, and every consumer is contains/emptiness/set-based.
fn facts_assert_twins_match(graph: &Engine, twin: &Engine, label: &str) {
    assert_eq!(
        graph.selection.selection_claims, twin.selection.selection_claims,
        "{label}: claims"
    );
    assert_eq!(
        graph.selection.selection_tables, twin.selection.selection_tables,
        "{label}: tables"
    );
    assert_eq!(
        graph.publish.counters.corroboration, twin.publish.counters.corroboration,
        "{label}: corroboration"
    );
    assert_eq!(
        graph.publish.counters.manifest_fallbacks, twin.publish.counters.manifest_fallbacks,
        "{label}: fallbacks"
    );
    assert_eq!(
        graph.publish.counters.object_skips, twin.publish.counters.object_skips,
        "{label}: object skips, in order"
    );
    assert_eq!(graph.publish.plan, twin.publish.plan, "{label}: plan");
    assert_eq!(graph.publish.modules, twin.publish.modules, "{label}: modules");
    assert_eq!(
        graph.publish.pinned.revision(),
        twin.publish.pinned.revision(),
        "{label}: pins revision"
    );
    assert_eq!(
        graph.publish.pinned.has_overlay_uncertainty(),
        twin.publish.pinned.has_overlay_uncertainty(),
        "{label}: overlay uncertainty"
    );
    for view in graph.view_table.views.iter().map(|owner| owner.id()) {
        let left = graph.publish.pinned.view_claims(view);
        let right = twin.publish.pinned.view_claims(view);
        match (left, right) {
            (Some(left), Some(right)) => {
                assert_eq!(left.tables, right.tables, "{label}: claim tables");
                assert_eq!(left.targets, right.targets, "{label}: claim targets");
            }
            (None, None) => {}
            _ => panic!("{label}: claim presence differs for {view:?}"),
        }
    }
    let left_history = graph.publish.capture_facts.visible_history();
    let right_history = twin.publish.capture_facts.visible_history();
    assert_eq!(
        format!("{left_history:?}"),
        format!("{right_history:?}"),
        "{label}: capture history"
    );
    assert_eq!(
        graph.publish.discovery.modules, twin.publish.discovery.modules,
        "{label}: published modules"
    );
    assert_eq!(
        graph.publish.discovery.manifest_object_fallbacks, twin.publish.discovery.manifest_object_fallbacks,
        "{label}: published fallbacks"
    );
    assert_eq!(
        graph.publish.discovery.modules_skipped, twin.publish.discovery.modules_skipped,
        "{label}: published skips"
    );
    assert_eq!(
        graph.publish.discovery.conflicts, twin.publish.discovery.conflicts,
        "{label}: published conflicts"
    );
    assert_eq!(
        graph.publish.discovery.uncorroborated, twin.publish.discovery.uncorroborated,
        "{label}: published uncorroborated"
    );
    assert!(
        graph.retire.pending_retirements.is_empty() && twin.retire.pending_retirements.is_empty(),
        "{label}: retirements drained"
    );
    assert!(
        graph.retire.pending_rejected_keys.is_empty() && twin.retire.pending_rejected_keys.is_empty(),
        "{label}: rejections drained"
    );
}

#[test]
fn collected_graph_matches_conservative_reference() {
    // Pair 1: rejection-only. The peer provider's key is rejected while
    // the first provider survives with its claims, tables, corroboration
    // and fallback; the ambiguity skip and the invalidation disclosure
    // land in both counters in row order.
    let (_guard, mut engine, _) = facts_two_provider_engine();
    let survivor = engine.publish.plan.slots[0].object;
    let rejected = engine.publish.plan.slots[1].object;
    facts_inject_pair1_rows(&mut engine, survivor, rejected);
    facts_admit_selection_rows(&mut engine);
    let mut setup_session = ScriptedSession::default();
    facts_queue_rejected_key(&mut engine, &mut setup_session, rejected);
    assert!(engine.inputs.manifests.is_empty());
    assert!(!engine.publish.pinned.has_overlay_uncertainty());
    let (mut session, release, entered, _returned) = facts_attach_collected_carrier(&engine, false);
    drive_graph_until(&mut engine, &mut session, |_, session, outcome| {
        assert!(outcome.pending);
        session.global_retirement.as_ref().unwrap().borrow().begins != 0
    });
    entered
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    drive_graph_until(&mut engine, &mut session, |_, _, outcome| !outcome.pending);
    assert!(
        !engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap()
            .pending,
        "pair 1 drains"
    );
    assert_eq!(
        session.global_retirement.as_ref().unwrap().borrow().begins,
        1
    );

    let (_twin_guard, mut twin, _) = facts_two_provider_engine();
    let twin_survivor = twin.publish.plan.slots[0].object;
    let twin_rejected = twin.publish.plan.slots[1].object;
    facts_inject_pair1_rows(&mut twin, twin_survivor, twin_rejected);
    facts_admit_selection_rows(&mut twin);
    let mut twin_setup = ScriptedSession::default();
    facts_queue_rejected_key(&mut twin, &mut twin_setup, twin_rejected);
    let twin_truncated_before = twin.publish.capture_facts.visible_history().selection_truncated;
    let twin_selection_losses_before: Vec<_> = twin
        .publish.capture_facts
        .visible_history()
        .losses
        .keys()
        .filter(|(subject, _)| subject == "live interface selection")
        .cloned()
        .collect();
    let twin_bindings_before = twin.selection.selection_bindings.clone();
    let mut replay_session = ScriptedSession::default();
    let mut additions = true;
    let outcome = twin.replay_pending_conservative(
        &mut replay_session,
        &mut additions,
        &mut PendingViewRetirements::new(),
    );
    assert!(outcome.accepted(), "pair 1 replay commits");
    // No prune conflict, latch conflict, admission failure or provider
    // loss fires: the only history effects are the invalidation tombs.
    assert_eq!(
        twin.publish.capture_facts.visible_history().selection_truncated,
        twin_truncated_before,
        "pair 1 replay raises no selection conflict"
    );
    let twin_selection_losses_after: Vec<_> = twin
        .publish.capture_facts
        .visible_history()
        .losses
        .keys()
        .filter(|(subject, _)| subject == "live interface selection")
        .cloned()
        .collect();
    assert_eq!(
        twin_selection_losses_after, twin_selection_losses_before,
        "pair 1 replay records no selection loss"
    );
    for (id, before) in &twin_bindings_before {
        assert_eq!(
            twin.selection.selection_bindings
                .get(id)
                .map(|binding| binding.provider),
            Some(before.provider),
            "pair 1 replay leaves binding providers alone"
        );
    }
    facts_assert_twins_match(&engine, &twin, "pair 1");

    // Pair 2: retirement. The only view exits; every claim, table,
    // corroboration and fallback drops through the exited view.
    let mut case = CollectedFinishGraphCase::new(false);
    facts_inject_pair2_rows(&mut case.engine);
    case.child.reap().unwrap();
    assert_eq!(case.engine.view_table.views[0].original_exited(), Ok(true));
    case.engine.update_counter_snapshot(&case.session).unwrap();
    case.engine.dispatch_lifecycle_record(
        &mut case.session,
        &collected_finish_leader_exit(case.child.pid()),
        &mut PendingViewRetirements::new(),
    );
    case.release();
    drive_graph_case_to_drained(&mut case);

    let mut twin_case = CollectedFinishGraphCase::new(false);
    facts_inject_pair2_rows(&mut twin_case.engine);
    twin_case.child.reap().unwrap();
    let retired = twin_case.view;
    twin_case.engine.retire.pending_retirements.insert(retired);
    let mut replay_session = ScriptedSession::default();
    let mut additions = true;
    let outcome = twin_case.engine.replay_pending_conservative(
        &mut replay_session,
        &mut additions,
        &mut PendingViewRetirements::new(),
    );
    assert!(outcome.accepted(), "pair 2 replay commits");
    facts_assert_twins_match(&case.engine, &twin_case.engine, "pair 2");
}

/// T8 helper: the `engine_lowers_export_table_owner_and_prefix`
/// lowered module for the test process itself.
fn facts_lowered_self_export() -> (ProcessView, ScannedModule) {
    let (view, maps, record) = self_export_fixture(ProcessViewId::for_test(41));
    let hooks = crate::discovery::hooks::HookRegistry::builtin();
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let index = MapIndex::new(&maps).expect("a kernel-ordered self snapshot");
    let (lowered, _) = lower_export_record(&view, &index, &hooks, &record, &mut budget)
        .expect("the structurally valid record lowers")
        .expect("one usable pointer gives one table");
    (view, lowered)
}

#[test]
fn collected_finish_lowered_original_is_consumed_without_pin_io() {
    let (view, lowered) = facts_lowered_self_export();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let revision = engine.publish.pinned.revision();
    let modules = engine.publish.modules.len();
    engine.graph.collected_finish_actions = Some(1);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let outcome = engine
        .apply_lowered_module(
            lowered,
            0,
            1_000,
            &mut session,
            &mut additions,
            &mut pending,
        )
        .unwrap();
    assert_eq!(
        engine.publish.pinned.revision(),
        revision,
        "no pin I/O runs under the terminal stop"
    );
    assert!(
        matches!(
            outcome,
            DiscoveryRecordOutcome::Applied {
                changed: false,
                required_complete: false,
            }
        ),
        "the record is consumed, not complete"
    );
    assert_eq!(engine.publish.modules.len(), modules, "no module is bound");
    assert!(engine.publish.plan.slots.is_empty(), "no slot is added");
    let skips: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live export discovery")
        .collect();
    assert_eq!(skips.len(), 1, "the refusal discloses once");
    assert_eq!(
        skips[0].reason,
        "a publication lowered after the terminal stop was not admitted; its objects were not pinned"
    );
}

#[test]
fn collected_finish_pressure_head_disposes_without_refresh() {
    let (mut fixture, mut engine, _armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.turnover.max_scan_pids = 2;
    let selected = fixture.spawn_peer();
    wait_peer_mapped(selected, "seed-provider.so");
    engine.inputs.scope = Scope::Pid(selected);
    let headpeer = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(headpeer.pid());
    let head_pid = headpeer.pid();
    assert!(head_pid != selected);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), head_pid).unwrap());
    engine.view_table.ids.set_next(2);
    assert!(engine.request_refresh_consumed(selected, Some(1_200)));
    // Departed pressure: every filled request is ownerless and departed,
    // so during live operation relief could evict one for the live heads
    // below (pinned by late_holder_refresh_queues_past_departed_pending).
    // Under the collected finish no refresh service runs, so relief must
    // not admit: each head is refused with its loss record instead.
    for offset in 0..255u32 {
        assert!(
            engine
                .request_refresh_consumed(FAKE_PID_FLOOR + offset, Some(2_000 + u64::from(offset)))
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    engine.graph.collected_finish_actions = Some(64);
    session.refuse_preflights([false, false]);
    // Two refused heads: the suffix advances in ring order behind the
    // first, and the second refusal dedups against the first disclosure.
    let second_pid = 7_000_000u32;
    let mut records = vec![refresh_exec(head_pid), refresh_exec(second_pid)];
    let mut collect = Engine::collect_discovery_records;
    let deep_scans = engine.turnover.deep_scans;
    let truncated = engine.intake.discovery_truncated;
    let mut credits = 0usize;
    for _ in 0..64 {
        // Each drive is one service call with a fresh action budget.
        engine.graph.collected_finish_actions = Some(64);
        engine
            .process_discovery_records(
                &mut session,
                &mut records,
                &mut PendingViewRetirements::new(),
                &mut true,
                &mut collect,
                &mut PauseClosure::new(true),
            )
            .expect("the collected pass keeps the batch alive");
        credits += 1;
        if records.is_empty()
            && engine.intake.pending_discovery_records.is_empty()
            && !engine.pressure.pressure_rotation_pending
        {
            break;
        }
    }
    assert!(
        records.is_empty() && engine.intake.pending_discovery_records.is_empty(),
        "the head disposes within two credits, not {credits}"
    );
    assert!(credits <= 2, "the head disposes within two credits");
    assert!(
        !engine.pressure.pressure_rotation_pending,
        "no rotation is re-parked"
    );
    assert_eq!(engine.turnover.deep_scans, deep_scans, "no scan runs");
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == head_pid),
        "the protected view survives"
    );
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "no refresh slot is consumed"
    );
    assert!(
        !engine.refresh_queue.contains_key(&head_pid),
        "the refused head takes no slot"
    );
    assert!(
        !engine.refresh_queue.contains_key(&second_pid),
        "the refused suffix takes no slot"
    );

    // No service pass runs under the collected finish, so neither refused
    // consumed head can ever be retried: each is dropped work (run-path R2).
    assert_eq!(
        engine.intake.discovery_truncated,
        truncated + 2,
        "the full map refuses each head with its loss record"
    );
    let losses: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live discovery refresh")
        .collect();
    // The dropped row files exactly once, first. The retry partial
    // behind it is ordinary EXEC dispatch behavior: the head's live
    // view queues ExecRefresh retirement, whose retry meets the same
    // full map. The viewless suffix dedups against both.
    assert_eq!(
        losses.len(),
        2,
        "the head dropped row plus the ordinary EXEC retry, in order"
    );
    assert_eq!(
        losses[0].reason,
        super::REFRESH_QUEUE_DROPPED_REASON,
        "dropped row once, first"
    );
    assert_eq!(
        losses[1].reason,
        "refresh retry exceeded the bounded pending queue; work remains unfinished"
    );
    assert!(
        engine.pressure.pressure_service_passes == 0,
        "no service pass runs under the terminal stop"
    );
    headpeer.close();
}
