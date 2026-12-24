/// Maps one more provider into the fixture child, in a place no scan of it
/// has seen yet. The pipes come back: closing them ends the child.
fn map_an_unseen_provider(
    fixture: &mut TabledSeedProvider,
    engine: &mut Engine,
) -> (
    PathBuf,
    impl FnOnce() -> (std::process::ChildStdin, std::process::ChildStdout) + 'static,
) {
    use std::io::{Read as _, Write as _};
    let pid = engine.view_table.views[0].pid();
    let library = compile_tabled_provider(fixture.dir.path(), "tabled-replacement");
    engine.inputs.module_hints.push(library.clone());
    let mut input = fixture.child.stdin.take().unwrap();
    let mut output = fixture.child.stdout.take().unwrap();
    let mapped = library.clone();
    let map = move || {
        input.write_all(b"a").unwrap();
        let mut ack = [0];
        output.read_exact(&mut ack).unwrap();
        assert_eq!(ack, *b"A");
        wait_tabled_mapping(pid, &mapped);
        (input, output)
    };
    (library, map)
}

fn shows_provider(engine: &Engine, view: ProcessViewId, library: &std::path::Path) -> bool {
    engine
        .publish
        .modules
        .iter()
        .any(|module| module.scanned.view == view && *library == *module.scanned.path)
}

fn unfinished_look_rows(engine: &Engine) -> usize {
    engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == "the one-shot loader-arm catch-up scan did not complete")
        .count()
}

/// A look that ends after its frame is applied all the same. No frame would
/// ever be long enough for it otherwise.
#[test]
fn a_look_that_outlasts_its_frame_is_applied() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    engine.loader.loader_arm_scan_after_scan =
        Some(|engine| engine.frame.frame_deadline_ns = Some(0));
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(unfinished_look_rows(&engine), 0);
}

/// A look cut short by the used-up allowance stays owed, and the next pass
/// takes it up again.
#[test]
fn a_look_that_was_cut_stays_owed_until_it_is_applied() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    engine.loader.loader_arm_scan_after_scan = Some(|engine| {
        engine.budget.charge(u64::MAX);
    });
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(!outcome.required_complete());
    assert!(!shows_provider(&engine, key.view, &library));
    assert_eq!(engine.loader.pending_loader_arm_scans.iter().collect::<Vec<_>>(), [&key]);

    engine.budget = CaptureWorkBudget::default();
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(unfinished_look_rows(&engine), 0);
}

/// Memory that was made executable without a file, as JIT runtimes do, keeps
/// every look at that process incomplete. What the look found is shown, and
/// the row says that it is not all.
#[test]
fn an_incomplete_look_shows_the_provider_it_found() {
    use std::io::{Read as _, Write as _};
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let mut ack = [0];
    fixture.child.stdin.as_mut().unwrap().write_all(b"m").unwrap();
    fixture.child.stdout.as_mut().unwrap().read_exact(&mut ack).unwrap();
    assert_eq!(ack, *b"M");
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    // A named file would keep the scan from looking at other memory.
    engine.inputs.module_hints.clear();
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert_eq!(unfinished_look_rows(&engine), 1);
}

/// Wherever the allowance of a pass ends, in the proofs around the scan, in
/// the scan or in what follows, the look is applied or still owed.
#[test]
fn a_look_is_applied_or_still_owed_wherever_the_allowance_ends() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    let mut cut = 0;
    for units in (1..).step_by(5) {
        engine.budget = CaptureWorkBudget::with_work_ceiling(units);
        service_arm_catchup_only(&mut engine, &mut session, true, false);
        if !engine.budget.waits_for_next_pass() {
            break;
        }
        cut += 1;
        // The tick that was asked for would take the look over.
        engine.refresh_queue.clear_for_test();
        engine.tick.forget_cut_scans_except(&BTreeSet::new());
        assert!(
            engine.loader.pending_loader_arm_scans.contains(&key),
            "{units} units: {:?}",
            engine.publish.counters.object_skips
        );
        assert!(units < 1 << 20, "no allowance was enough");
    }
    assert!(cut > 1);
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert!(shows_provider(&engine, key.view, &library));
}

/// No attach is applied while hooks are being retired. A look before or during
/// that time stays owed, and shows the provider when it is over.
#[test]
fn a_look_during_a_hook_retirement_stays_owed() {
    fn retire(engine: &mut Engine) {
        engine.retire.begin_barrier(RetirementTicket::detached_for_test());
    }
    for during_the_look in [false, true] {
        let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
        let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
        let _pipes = map();
        if during_the_look {
            engine.loader.loader_arm_scan_after_scan = Some(retire);
        } else {
            retire(&mut engine);
        }
        let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
        assert!(!outcome.required_complete());
        assert!(!shows_provider(&engine, key.view, &library));
        assert!(engine.loader.pending_loader_arm_scans.contains(&key));

        engine.retire.pending_global_retirement = None;
        service_arm_catchup_only(&mut engine, &mut session, true, false);
        assert!(shows_provider(&engine, key.view, &library));
        assert!(engine.loader.pending_loader_arm_scans.is_empty());
    }
}

/// A look that takes hooks off starts a retirement itself. It is still owed
/// then, but it reports the change: the run loop follows the plan by that.
#[test]
fn a_look_that_starts_a_hook_retirement_reports_the_change() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let replacement = fixture.replace_mapped_provider();
    engine.inputs.module_hints.push(replacement);
    session.global_retirement = Some(std::cell::RefCell::new(
        crate::attach::RetirementFixture::new(
            &engine.publish.plan.slots,
            &engine.publish.pinned,
            Box::new(|owned, _| {
                drop(owned);
                Ok(())
            }),
        ),
    ));
    let hooked = engine.publish.plan.active_slot_count();
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(engine.retire.barrier_pending());
    assert!(engine.publish.plan.active_slot_count() < hooked);
    assert!(outcome.changed());
    assert!(engine.loader.pending_loader_arm_scans.contains(&key));
}

/// A loader record that takes hooks off puts its own attach off and is used
/// up. Its process is scanned again for that, and no other one.
#[test]
fn a_record_that_starts_a_hook_retirement_asks_for_its_own_process_only() {
    let (mut fixture, mut engine, mut session, _scope) = exec_rearm_global_twin_route(true, false);
    let (view, pid) = (engine.view_table.views[0].id(), engine.view_table.views[0].pid());
    let context = engine.loader_registry.ids_for_view(view)[0];
    let replacement = fixture.replace_mapped_provider();
    engine.inputs.module_hints.push(replacement);
    session.global_retirement = Some(std::cell::RefCell::new(
        crate::attach::RetirementFixture::new(
            &engine.publish.plan.slots,
            &engine.publish.pinned,
            Box::new(|owned, _| {
                drop(owned);
                Ok(())
            }),
        ),
    ));
    engine.publish.counter_snapshot.loader_hits = 1;
    assert!(engine.refresh_queue.is_empty());
    let spec = engine.loader_registry.context(context).unwrap().spec.clone();
    let mapping = spec.mapping.as_ref().unwrap();
    let mut record = loader_record_for(context, pid);
    record.table_ptr = mapping.start + (spec.hook.file_offset - mapping.file_offset);
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap();
    let queued = QueuedDiscoveryRecord {
        record,
        terminal_owner: None,
        terminal_exports: Vec::new(),
    };
    let outcome = engine
        .with_live_frame(|engine| {
            engine
                .process_loader_record(
                    queued,
                    &mut session,
                    &mut true,
                    &mut PendingViewRetirements::new(),
                    &mut Vec::new(),
                )
                .map_err(|error| anyhow!("{error:?}"))
        })
        .unwrap();
    assert!(
        engine.retire.barrier_pending(),
        "{outcome:?} {:?}",
        engine.publish.counters.object_skips
    );
    assert!(engine.refresh_queue.keys().eq([&pid]));
}

/// A loader hook that meets a hook retirement is asked for again, at the start
/// and later.
#[test]
fn an_arm_during_a_hook_retirement_is_made_afterwards() {
    for at_the_start in [false, true] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        let (view, pid) = (engine.view_table.views[0].id(), child.pid());
        let arm = |engine: &mut Engine| {
            let mut session = ScriptedSession::default();
            let mut pending = PendingViewRetirements::new();
            if at_the_start {
                let (fatal, _) =
                    engine.arm_initial_views(&mut session, &mut true, &mut pending, &|| false);
                assert!(fatal.is_none());
            } else {
                engine
                    .arm_loader_or_partial(0, &mut session, &mut true, &mut pending)
                    .unwrap();
            }
        };
        engine.retire.begin_barrier(RetirementTicket::detached_for_test());
        arm(&mut engine);
        assert!(engine.loader_registry.ids_for_view(view).is_empty());
        let request = engine.refresh_queue.get(&pid);
        assert!(request.is_some_and(|request| request.deferred_rearm == Some(view)));

        engine.retire.pending_global_retirement = None;
        arm(&mut engine);
        assert!(!engine.loader_registry.ids_for_view(view).is_empty());
        child.close();
    }
}

/// An attach that is refused, as when another process ended just then, leaves
/// the look owed too. When it is refused every time, the look ends with a row.
#[test]
fn a_look_whose_attach_was_refused_stays_owed() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    session.refuse_preflights([true]);
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(!shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.contains(&key));
    assert_eq!(unfinished_look_rows(&engine), 0);
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.is_empty());

    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (_library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    let _pipes = map();
    session.refuse_preflights([true; 50]);
    let mut refused = 0;
    while engine.loader.pending_loader_arm_scans.contains(&key) {
        assert_eq!(unfinished_look_rows(&engine), 0);
        assert!(refused < 50, "the look never ends");
        service_arm_catchup_only(&mut engine, &mut session, true, false);
        refused += 1;
    }
    assert!(refused > 1);
    assert_eq!(unfinished_look_rows(&engine), 1);
}

/// A look that no allowance is large enough for ends with a row. It is not
/// owed for ever.
#[test]
fn a_look_that_was_cut_too_often_is_named_and_dropped() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let pid = engine.view_table.views[0].pid();
    while engine.tick.retry_cut_scan(pid) {}
    let before = engine.budget.work_units_count();
    let _ = engine.loader_arm_scan_authority(0, key);
    let proof = engine.budget.work_units_count() - before;
    engine.budget = CaptureWorkBudget::with_work_ceiling(proof + 1);
    service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(engine.budget.waits_for_next_pass(), "the scan was cut");
    assert!(!engine.loader.pending_loader_arm_scans.contains(&key));
    assert!(unfinished_look_rows(&engine) >= 1);
}

/// Whenever its look comes first, the proof before it takes the whole
/// allowance. The process behind it has its look in the next pass, and a look
/// that is always cut like this is named and dropped in the end.
#[test]
fn a_process_with_a_costly_proof_does_not_keep_the_others_waiting() {
    let (mut fixture, mut engine, mut session, costly) = loader_arm_catchup_route();
    let (peer_pid, _) = fixture.spawn_peer("tabled-sibling");
    engine
        .view_table
        .views
        .push(ProcessView::open(ProcessViewId::for_test(1), peer_pid).unwrap());
    let position = engine.view_table.views.len() - 1;
    engine
        .arm_loader_for_view(position, &mut session, &mut true, &mut PendingViewRetirements::new())
        .unwrap();
    let peer = PendingLoaderScanKey {
        view: ProcessViewId::for_test(1),
        context: engine.loader_registry.ids_for_view(ProcessViewId::for_test(1))[0],
    };
    engine.loader.pending_loader_arm_scans.insert(peer);
    let owed = |engine: &Engine, key| engine.loader.pending_loader_arm_scans.contains(key);
    let mut pass = |engine: &mut Engine| {
        engine.budget = CaptureWorkBudget::default();
        let due = engine.loader.pending_loader_arm_scans.clone();
        if engine.loader.looks_in_turn(due)[0] == costly {
            engine.loader.authority_entered_for_test = Some(Box::new(|engine| {
                engine.budget.charge(u64::MAX);
            }));
        }
        service_arm_catchup_only(engine, &mut session, true, false)
    };

    assert!(!pass(&mut engine).required_complete());
    assert!(owed(&engine, &costly) && owed(&engine, &peer));
    pass(&mut engine);
    assert!(!owed(&engine, &peer), "the next pass begins with the other process");
    // With nobody before it, it comes first in every pass.
    engine.loader.pending_loader_arm_scans.insert(costly);
    let mut passes = 0;
    while owed(&engine, &costly) {
        pass(&mut engine);
        passes += 1;
        assert!(passes < 20, "a proof that is always cut ends");
    }
    assert_eq!(unfinished_look_rows(&engine), 1);
}

/// While no library handle is free, looks try again after longer and longer
/// pauses, each time beginning with the next process.
#[test]
fn looks_without_library_handles_wait_longer_and_take_turns() {
    let mut loader = Engine::empty().loader;
    let looks: Vec<_> = (0..3)
        .map(|view| PendingLoaderScanKey {
            view: ProcessViewId::for_test(view),
            context: LoaderContextId::from_case_id(view as u8),
        })
        .collect();
    let due: BTreeSet<_> = looks.iter().copied().collect();
    let mut pauses = Vec::new();
    let mut first = Vec::new();
    for _ in 0..7 {
        let mut waited = 0;
        while loader.look_shortage_waits() {
            waited += 1;
        }
        pauses.push(waited);
        let key = loader.looks_in_turn(due.clone())[0];
        first.push(looks.iter().position(|look| *look == key).unwrap());
        loader.note_look_shortage(key);
    }
    assert_eq!(pauses, [0, 0, 1, 3, 7, 15, 15]);
    assert_eq!(first, [0, 1, 2, 0, 1, 2, 0]);
}

/// Processes that the start had no allowance for wait for the first tick, so
/// a quiet frame before it is not skipped.
#[test]
fn processes_the_start_put_off_keep_a_quiet_frame_from_being_skipped() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.turnover.max_scan_pids = 0;
    assert!(engine.discovery_shallow_idle());
    engine.defer_startup_scans(&[std::process::id()]);
    assert!(!engine.discovery_shallow_idle());
    engine.tick.advance_serial();
    assert!(engine.discovery_shallow_idle());
}

/// The start scans every process first and hooks them one by one after that,
/// which takes long on a busy host. A provider mapped in between is found by
/// the look that follows, not only by the process's next load.
#[test]
fn a_provider_mapped_before_its_first_loader_hook_is_found_under_system_scope() {
    let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
    engine.inputs.scope = Scope::System;
    // Closed universe: no other process of this host is admitted.
    engine.turnover.max_scan_pids = 0;
    engine
        .retire_loader_contexts(
            key.view,
            &mut TerminalSelectionHandoffs::new(),
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut |_: &mut dyn EngineSession| Ok((Vec::new(), 0)),
            &mut PauseClosure::new(true),
        )
        .unwrap();
    assert!(engine.loader_registry.ids_for_view(key.view).is_empty());

    let pipes = std::rc::Rc::new(std::cell::RefCell::new(None));
    let kept = std::rc::Rc::clone(&pipes);
    session.before_dynamic_loader_attach =
        Some(Box::new(move || *kept.borrow_mut() = Some(map())));
    engine.loader.initial_arming_pending = true;
    engine
        .complete_initial_arming(&mut session, &|| false)
        .unwrap();
    assert!(session.before_dynamic_loader_attach.is_none());
    assert_eq!(engine.loader_registry.ids_for_view(key.view).len(), 1);
    assert!(!shows_provider(&engine, key.view, &library), "no scan yet");

    // Far more frames than the look needs, and no loader record in any.
    for _ in 0..16 {
        engine
            .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
            .unwrap();
    }
    assert_eq!(engine.capture_facts().loader_discovery.hits, 0);
    assert!(shows_provider(&engine, key.view, &library));
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
}

/// A hook that comes back outside a live frame owes its look as well: a run
/// with an armed pause applies all its batches that way.
#[test]
fn a_hook_returned_outside_a_live_frame_owes_a_look() {
    for held in [false, true] {
        let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
        let pid = engine.view_table.views[0].pid();
        engine
            .retire_loader_contexts(
                key.view,
                &mut TerminalSelectionHandoffs::new(),
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new(),
                &mut |_: &mut dyn EngineSession| Ok((Vec::new(), 0)),
                &mut PauseClosure::new(true),
            )
            .unwrap();
        // The run's own child, inside and outside a cycle that holds it.
        engine.owned_run.begin(pid);
        engine.owned_run.set_paused_batch(held);
        engine.loader.unpaused_loader_views.clear();
        engine
            .arm_loader_for_view(0, &mut session, &mut true, &mut PendingViewRetirements::new())
            .unwrap();
        engine.owned_run.set_paused_batch(false);
        assert_eq!(engine.owes_a_look(), !held, "held: {held}");
    }
}

/// A quiet system still makes the looks it owes: such a frame is not idle.
#[test]
fn an_owed_look_keeps_a_quiet_frame_from_being_skipped() {
    let (_fixture, mut engine, mut session, _key) = loader_arm_catchup_route();
    engine.inputs.scope = Scope::System;
    engine.turnover.max_scan_pids = 0;
    assert!(engine.owes_a_look());
    assert!(!engine.discovery_shallow_idle());
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    assert!(!engine.owes_a_look());
    assert!(engine.discovery_shallow_idle(), "nothing else was waiting");
}

/// Looks that took more than their share of a frame rest until an inventory
/// tick had a whole frame. A frame whose tick is blocked does not count.
#[test]
fn long_looks_leave_the_next_tick_a_whole_frame() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let looks = |engine: &Engine| engine.loader.loader_memory_scan_attempts;
    let before = looks(&engine);
    engine.frame.frame_work_budget_ns = 2_000_000_000;
    engine.loader.loader_arm_scan_after_scan = Some(|engine| {
        let quarter = engine.frame.work_budget_ns() / 4;
        std::thread::sleep(std::time::Duration::from_nanos(quarter));
    });
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    assert_eq!(looks(&engine), before + 1, "the first look always runs");

    // Owed again. Frames without a tick pass by, then one has its tick.
    engine.loader.pending_loader_arm_scans.insert(key);
    for _ in 0..3 {
        service_arm_catchup_only(&mut engine, &mut session, true, false);
    }
    assert_eq!(looks(&engine), before + 1, "no tick had its turn yet");
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    assert_eq!(looks(&engine), before + 1, "this frame belongs to its tick");
    engine
        .with_live_frame(|engine| apply_ordinary_batch(engine, &mut session, Vec::new()))
        .unwrap();
    assert_eq!(looks(&engine), before + 2);
    assert!(!engine.owes_a_look());
}

/// A look that is still owed when the capture ends is made before the attach
/// gate closes, also while records wait: a provider mapped before the hook is
/// found and nothing is named. After an operator stop the row stays.
#[test]
fn a_look_owed_at_the_end_of_a_capture_is_made() {
    for stopped in [false, true] {
        let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
        let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
        let _pipes = map();
        engine.loader.look_turn = LookTurn::Spent;
        engine.intake.pending_discovery_records.push(QueuedDiscoveryRecord {
            record: exec_record_for(FAKE_PID_FLOOR),
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
        engine.set_cancel_flag(crate::run::mint_test_stop_token(stopped));
        engine.look_before_the_end(&mut session).unwrap();
        assert_eq!(shows_provider(&engine, key.view, &library), !stopped);
        engine.name_owed_arm_scans();
        let named = engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason == "the capture ended before the one-shot loader-arm catch-up scan"
        });
        assert_eq!(named, stopped, "stopped: {stopped}");
    }
}

/// The last frame may have used the allowance up, a look may be cut, and hooks
/// may still be on their way out: the look is made within its time anyway.
#[test]
fn a_look_owed_at_the_end_is_made_after_a_busy_last_frame() {
    #[derive(Debug, PartialEq)]
    enum Busy {
        UsedUp,
        CutOnce,
        RefusedOnce,
        Removal,
    }
    for busy in [Busy::UsedUp, Busy::CutOnce, Busy::RefusedOnce, Busy::Removal] {
        let (mut fixture, mut engine, mut session, key) = loader_arm_catchup_route();
        let (library, map) = map_an_unseen_provider(&mut fixture, &mut engine);
        let _pipes = map();
        match busy {
            Busy::UsedUp => {
                engine.budget.charge(u64::MAX);
                assert!(engine.budget.stopped_now().is_some());
            }
            Busy::CutOnce => {
                engine.loader.authority_entered_for_test = Some(Box::new(|engine| {
                    engine.budget.charge(u64::MAX);
                }));
            }
            Busy::RefusedOnce => session.refuse_preflights([true]),
            Busy::Removal => {
                let slots = engine.publish.plan.slots.clone();
                let retirement = crate::attach::RetirementFixture::new(
                    &slots,
                    &engine.publish.pinned,
                    Box::new(|owned, _| {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        drop(owned);
                        Ok(())
                    }),
                );
                session.global_retirement = Some(std::cell::RefCell::new(retirement));
                let ticket = session.begin_global_static_retirement(&slots).unwrap().unwrap();
                engine.retire.begin_barrier(ticket);
            }
        }
        engine.look_before_the_end(&mut session).unwrap();
        assert!(shows_provider(&engine, key.view, &library), "{busy:?}");
        assert!(!engine.owes_a_look(), "{busy:?}");
    }
}
