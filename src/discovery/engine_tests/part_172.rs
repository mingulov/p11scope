/// A process called C_GetInterface and only its call named a function; then it
/// ended and no tick has seen that yet. Another process reports its own table.
/// Its hooks are attached at once: the plan keeps the hook of the ended process,
/// so no removal puts the report off. When a removal is under way for another
/// reason, the report is put off and a row says so. When the hook of the ended
/// process is due for replacement, it stays as it is until a tick removes it.
#[test]
fn a_report_is_not_put_off_by_the_hook_of_a_process_that_just_ended() {
    for (removal_under_way, replacement_due) in [(false, false), (true, false), (false, true)] {
        let what = format!("removal under way: {removal_under_way}, replacement: {replacement_due}");
        let (mut ender, mut engine, mut session, binding) = attached_selection_route();
        let dir = tempfile::tempdir().expect("a fixture directory");
        let driver = system_scope_build_driver(dir.path());
        let provider = system_scope_build_fixture(dir.path(), "reported");
        let holder = system_scope_spawn_loaded(&driver, &provider);
        let ender_view = engine.view_table.views[0].id();
        let (scoped, _scope) =
            engine_over_cgroup_naming(&[engine.view_table.views[0].pid(), holder.pid()]);
        engine.inputs.scope = scoped.inputs.scope;
        engine.inputs.module_hints = vec![provider.clone()];
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);

        // The first process reports a function that no scan found.
        mo_entry_script_table_read(&engine, &mut session, binding);
        let record = mo_entry_selection_record(&engine, binding);
        session.stamp_attached_slots = Some(1);
        engine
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
        let owned = engine
            .publish
            .plan
            .slots
            .iter()
            .find(|slot| slot.file_offset == 0x100)
            .expect("the hook that only the call named")
            .index;

        // The second process is found, and most of its hooks have to wait.
        let first_new = owned + 3;
        session.fail_target_slots(first_new..4096);
        session.exhaust_target_slots(first_new..4096);
        u07_tick(&mut engine, &mut session, &mut true);
        session.fail_target_slots(std::iter::empty());
        session.exhaust_target_slots(std::iter::empty());
        assert!(
            engine.selection.selection_claims.keys().any(|claim| claim.view == ender_view),
            "{what}: the first process still owns its hook"
        );
        let retirement = crate::attach::RetirementFixture::new(
            &engine.publish.plan.slots,
            &engine.publish.pinned,
            Box::new(|owned, _| {
                drop(owned);
                Ok(())
            }),
        );
        session.global_retirement = Some(std::cell::RefCell::new(retirement));
        let hooked = |engine: &Engine| u07_provider_slots(engine, "reported.so").0.len();
        let before = hooked(&engine);

        ender.child.kill().expect("end it");
        ender.child.wait().expect("reap it");
        if removal_under_way {
            let unrelated: Vec<_> = engine
                .publish
                .plan
                .slots
                .iter()
                .filter(|slot| slot.index == owned)
                .cloned()
                .collect();
            let ticket = session.begin_global_static_retirement(&unrelated).unwrap().unwrap();
            engine.retire.pending_global_retirement = Some(ticket);
        }
        if replacement_due {
            // The next plan proves less for this hook than the present one.
            let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
            let hook = &mut engine.publish.plan.slots[owned as usize];
            hook.descriptor_index = descriptor;
            hook.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
            hook.semantic_authorized = true;
            hook.semantic_ambiguous = false;
        }
        let hook_before = engine.publish.plan.slots[owned as usize].clone();
        let mut table = engine
            .publish
            .modules()
            .iter()
            .find(|module| {
                module.scanned.path.ends_with("reported.so") && !module.scanned.tables.is_empty()
            })
            .expect("the provider's row")
            .scanned
            .clone();
        table.tables.truncate(1);
        let position = engine
            .view_table
            .views()
            .iter()
            .position(|view| view.id() == table.view)
            .expect("the second process");
        engine
            .apply_lowered_module(
                table,
                position,
                crate::attach::monotonic_ns().unwrap(),
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new(),
            )
            .expect("the report is handled");

        let named = engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.starts_with("functions that a call reported were not hooked"));
        let now = hooked(&engine);
        assert_eq!(named, removal_under_way, "{what}: the row");
        assert_eq!(now > before, !removal_under_way, "{what}: {before} hooks, then {now}");
        let read_again = engine.refresh_queue.contains_key(&holder.pid());
        assert_eq!(read_again, removal_under_way, "{what}: the process is read again");
        if !removal_under_way {
            assert!(engine.publish.plan.is_active(owned), "a tick removes this hook, not a report");
            assert_eq!(engine.publish.plan.slots[owned as usize], hook_before, "{what}");
            assert!(!session.replaced_slot_indices.concat().contains(&owned), "{what}");
            let missing = [
                "a declined view's fresh attach targets were withheld",
                "an exact retained or newly opened process generation changed during inventory",
            ];
            let rows = &engine.publish.counters.object_skips;
            assert!(!rows.iter().any(|row| missing.iter().any(|text| row.reason.starts_with(text))), "{what}: none is missing");
            session.global_retirement = None;
            u07_tick(&mut engine, &mut session, &mut true);
            u07_tick(&mut engine, &mut session, &mut true);
            assert!(!engine.publish.plan.is_active(owned), "{what}: the tick removes it");
        }
    }
}

/// Two processes share a file. A scan of the first one contains a function;
/// the second one's own report, or the counting hook of its getter, names the
/// same place. The first one ends before the hook is in place: the hook is for
/// the second one and stays in the plan.
#[test]
fn a_hook_that_only_a_report_of_a_living_process_names_is_not_withheld() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Named {
        Nowhere,
        InReport,
        AsGetter,
    }
    for case in [Named::Nowhere, Named::InReport, Named::AsGetter] {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let driver = system_scope_build_driver(dir.path());
        let provider = system_scope_build_fixture(dir.path(), "shared");
        let first = system_scope_spawn_loaded(&driver, &provider);
        let (mut engine, _scope) = u07_engine(&[first.pid()], std::slice::from_ref(&provider));
        let mut session = ScriptedSession::default();
        session.stamp_attached_slots = Some(1);
        session.fail_target_slots(3..4096);
        session.exhaust_target_slots(3..4096);
        u07_tick(&mut engine, &mut session, &mut true);
        let ended = engine.view_table.views[0].id();
        let living = ProcessViewId::for_test(ended.get() + 1000);
        let rows: Vec<_> =
            engine.publish.modules().iter().map(|module| module.scanned.clone()).collect();
        let mut candidate =
            engine.live_candidate(engine.publish.pinned.clone(), rows, Vec::new()).unwrap();
        let slot = candidate.delta.new.first().expect("a hook that waits").clone();
        let key = plan::AttachKey::of(&slot);
        match case {
            Named::Nowhere => {}
            Named::InReport => {
                candidate.selection_claims.insert(
                    SelectionClaimKey {
                        binding_id: 1,
                        view: living,
                        context: 1,
                        hook_owner: slot.object,
                        provider: engine.publish.pinned.owned_timing_key(slot.object).unwrap(),
                        selected_object: slot.object,
                        table_file_offset: 0x20,
                        version: SelectionVersionClass::V3_0,
                        flags: 0,
                        name: "C_Initialize",
                        file_offset: slot.file_offset,
                    },
                    SelectionClaim {
                        target: key,
                        object_path: slot.object_path.clone(),
                    },
                );
            }
            Named::AsGetter => {
                place_count_only_seed(
                    &mut candidate,
                    &CountOnlySeedWork {
                        name: "C_GetFunctionList",
                        object: slot.object,
                        object_path: slot.object_path.clone(),
                        file_offset: slot.file_offset,
                    },
                );
            }
        }
        engine.withhold_declined_retry_targets(&mut candidate, &BTreeSet::from([ended]));
        let kept = candidate.delta.new.iter().any(|new| plan::AttachKey::of(new) == key);
        assert_eq!(kept, case != Named::Nowhere, "{case:?}");
    }
}
