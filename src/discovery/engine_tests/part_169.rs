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
