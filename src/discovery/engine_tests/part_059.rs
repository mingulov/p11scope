
/// Twin: a stopped tick that scans a provider-free newcomer drops it with
/// no mark — a fully scanned newcomer with no modules needs no attach, so
/// nothing is undone. Guards the mark above against over-firing.
#[test]
fn stopped_tick_with_provider_free_newcomer_marks_no_unobserved_calls() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "stop-clean");
    let anchor = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("an anchor member"),
    );
    wait_sleep_child_parked(anchor.pid());
    let (mut engine, scope) = u07_engine(&[anchor.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == anchor.pid()),
        "tick 1 admits the anchor"
    );

    let mut stopped = stopped_session_for(&engine);
    let newcomer = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("a provider-free newcomer"),
    );
    wait_sleep_child_parked(newcomer.pid());
    u07_name_members(scope.path(), &[anchor.pid(), newcomer.pid()]);
    let mut additions = true;
    u07_tick(&mut engine, &mut stopped, &mut additions);
    assert!(!additions, "the stopped tick closes additions");
    assert!(
        engine.view_table.views.iter().all(|view| view.pid() != newcomer.pid()),
        "the stopped tick publishes no newcomer"
    );
    assert!(
        !has_stop_time_newcomer_mark(&engine),
        "a checked-clean newcomer dropped at stop must not mark unobserved calls: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: a stopped tick with no newcomer at all leaves no mark.
#[test]
fn stopped_tick_without_newcomer_marks_no_unobserved_calls() {
    let anchor = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .expect("an anchor member"),
    );
    wait_sleep_child_parked(anchor.pid());
    let (mut engine, _scope) = u07_engine(&[anchor.pid()], &[]);
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == anchor.pid()),
        "tick 1 admits the anchor"
    );

    let mut stopped = stopped_session_for(&engine);
    let mut additions = true;
    u07_tick(&mut engine, &mut stopped, &mut additions);
    assert!(
        !has_stop_time_newcomer_mark(&engine),
        "a stopped tick with no newcomer must not mark unobserved calls: {:?}",
        engine.publish.counters.object_skips
    );
}

/// U-07. A process that ends while the hooks of a tick's newcomers are being
/// attached takes only its own sources with it. A newcomer whose hooks all
/// went in is published with them: its view is held, its cells keep their
/// provider, and only its loader is armed by the next open tick. A newcomer
/// with one hook missing is not published: the hooks it got are detached, its
/// view is not held, and the next tick admits it whole.
#[test]
fn a_generation_lost_during_a_newcomers_attach_keeps_the_newcomers_that_are_whole() {
    for whole in [true, false] {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let provider = system_scope_build_fixture(dir.path(), "u07-survivor");
        let driver = system_scope_build_driver(dir.path());
        let survivor = system_scope_spawn_loaded(&driver, &provider);
        // Killed and reaped inside `attach_targets`, between the link
        // mutation's generation precheck and its postcheck.
        let lost_guard = spawn_execed_sleep();
        let lost = lost_guard.pid();
        let (mut engine, scope) =
            u07_engine(&[survivor.pid(), lost], std::slice::from_ref(&provider));
        let mut session = ScriptedSession::losing_generation_at_attach(lost);
        if !whole {
            session.fail_target_slots([0]);
        }

        u07_tick(&mut engine, &mut session, &mut true);
        let attached = session.attached_slots.iter().sum::<usize>();
        assert!(attached > 0, "tick 1 attached the survivor's slots");
        let held = |engine: &Engine| {
            engine
                .view_table
                .views
                .iter()
                .find(|view| view.pid() == survivor.pid())
                .map(ProcessView::id)
        };
        assert_eq!(held(&engine).is_some(), whole, "the survivor's view");
        assert!(
            engine
                .publish
                .modules
                .iter()
                .all(|module| Some(module.scanned.view) == held(&engine)),
            "no committed module may name a view the engine does not hold"
        );
        assert_eq!(engine.publish.modules.is_empty(), !whole);
        let (first, _) = u07_provider_slots(&engine, "u07-survivor.so");
        assert_eq!(first.len(), if whole { attached } else { 0 });
        for slot in &first {
            assert!(
                engine.publish.plan.module_of_slot(*slot).is_some(),
                "cell {slot} keeps its provider"
            );
        }
        let detached: usize = session.detached_slot_indices.iter().map(Vec::len).sum();
        assert_eq!(detached == 0, whole, "links rolled back: {detached}");
        let request = engine
            .refresh_queue
            .get(&survivor.pid())
            .expect("the survivor is requested again");
        assert_eq!(
            request.deferred_rearm,
            held(&engine),
            "the loader that this tick did not arm is owed"
        );
        if whole {
            assert!(engine.loader_registry.ids_for_view(held(&engine).unwrap()).is_empty());
            assert!(
                engine.attach_debt.closed_skip_debt.is_empty(),
                "no hook of the survivor is reported as blocked"
            );
        }

        session.fail_target_slots([]);
        u07_name_members(scope.path(), &[survivor.pid()]);
        u07_tick(&mut engine, &mut session, &mut true);
        let view = held(&engine).expect("the next tick holds the survivor");
        let (active, _) = u07_provider_slots(&engine, "u07-survivor.so");
        assert_eq!(active.len(), attached, "every function is hooked once");
        if whole {
            assert_eq!(active, first, "the first cells stay in use");
            assert_eq!(session.attached_slots.iter().sum::<usize>(), attached);
        }
        assert!(
            engine
                .publish
                .modules
                .iter()
                .all(|module| module.scanned.view == view),
            "every committed module names the held survivor"
        );
        assert!(
            !engine.loader_registry.ids_for_view(view).is_empty(),
            "the next tick arms the survivor's loader"
        );
        assert!(
            engine
                .refresh_queue
                .get(&survivor.pid())
                .is_none_or(|request| request.deferred_rearm.is_none()),
            "the owed arm is settled"
        );
    }
}

fn u07_partial(subject: &str, reason: &str) -> Skipped {
    Skipped {
        subject: subject.into(),
        reason: reason.into(),
    }
}

/// U-07 fix round 1 (Important 1). A retained member's refresh finds a
/// provider it dlopened after admission, so the tick's candidate allocates
/// new slots for a view that stays current. A newcomer in the same
/// candidate ends during the serialized detach, before the attach
/// precheck, so the precheck fails and `attach_targets` never runs. Those
/// new slots used to be committed active with no link. They stayed keyed,
/// so no later candidate re-added them, and every rescan saw them as
/// attached. They must be left inactive with an explicit failure, and the
/// member's surviving refresh request must re-add and attach them on the
/// next tick.
#[test]
fn a_generation_lost_before_attach_leaves_a_refreshed_views_new_targets_retryable() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "u07-refreshed");
    let mut member = LazyLoader::spawn(dir.path(), &provider);
    let (mut engine, scope) = u07_engine(&[member.pid()], std::slice::from_ref(&provider));
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == member.pid())
        .map(ProcessView::id)
        .expect("tick 1 admits the module-free member");
    assert!(engine.publish.modules.is_empty(), "tick 1 finds no provider");

    // The member dlopens its provider; the request models the refresh event.
    member.send(b'L');
    member.wait_for(b"P11SCOPE_LAZY loaded\n");
    engine.request_refresh(member.pid(), None);
    // Killed and reaped inside the candidate's detach, before its attach
    // precheck; the test never waits on it.
    let _lost_guard = spawn_execed_sleep();
    let lost = _lost_guard.pid();
    u07_name_members(scope.path(), &[member.pid(), lost]);
    session.lose_generations_at_detach([Some(lost)]);
    let attach_calls = session.attached_slots.len();
    let allocated = engine.publish.plan.slots.len();
    u07_tick(&mut engine, &mut session, &mut true);

    assert!(
        engine.view_table.views.iter().any(|retained| retained.id() == view),
        "the refreshed member stays retained"
    );
    let (active, inactive) = u07_provider_slots(&engine, "u07-refreshed.so");
    assert!(
        active.is_empty() && inactive.is_empty(),
        "new targets that were never attached must not stay active: active {active:?}, inactive {inactive:?}, attach calls {:?}",
        &session.attached_slots[attach_calls..]
    );
    assert_eq!(
        engine.publish.plan.slots.len(),
        allocated,
        "PC-1: cells no link ever used are given back, not burned"
    );
    assert_eq!(
        session.attached_slots.len(),
        attach_calls,
        "the failed precheck attached nothing"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&u07_partial(
            "live discovery attach",
            "a process generation changed before new exact targets were attached; they were deactivated for a later attempt",
        )),
        "the unattached targets are an explicit failure: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&member.pid()),
        "the member's refresh request survives for the retry"
    );

    u07_name_members(scope.path(), &[member.pid()]);
    let attach_calls = session.attached_slots.len();
    u07_tick(&mut engine, &mut session, &mut true);
    let (active, _) = u07_provider_slots(&engine, "u07-refreshed.so");
    assert!(
        !active.is_empty(),
        "the next tick re-adds the member's targets"
    );
    assert_eq!(
        session.attached_slots[attach_calls..].iter().sum::<usize>(),
        active.len(),
        "the next tick attaches exactly the re-added targets"
    );
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the next tick arms the member's loader"
    );
    assert!(
        !engine.refresh_queue.contains_key(&member.pid()),
        "the retry consumes the refresh request"
    );
}

/// U-07 fix round 1 (Minor 1). A closure raised in the record pass that
/// follows a successful apply lands after the tick has already retained its
/// newcomer. The arm phase is then skipped, and the retain there keeps only
/// requests that already exist; a first-time newcomer has none. Its static
/// links are attached, but its loader was never armed, so its dynamic
/// coverage was silently lost for its lifetime. Here a module-free member
/// whose leader exit is already recorded finishes exiting during the attach,
/// and the post-apply pass retires it. That replay's preflight is refused,
/// an unclean replay, so it closes the tick. The newcomer must be requested,
/// and the next tick must arm it.
#[test]
fn a_closure_after_admission_requests_the_newcomer_it_left_unarmed() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "u07-unarmed");
    let driver = system_scope_build_driver(dir.path());
    let exiting = spawn_execed_sleep();
    let exiting_pid = exiting.pid();
    let (mut engine, scope) = u07_engine(&[exiting_pid], std::slice::from_ref(&provider));
    u07_tick(&mut engine, &mut ScriptedSession::default(), &mut true);
    let exiting_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == exiting_pid)
        .map(ProcessView::id)
        .expect("tick 1 admits the module-free member");
    // Its leader exit is recorded, but its pin does not prove the exit yet,
    // so each record pass leaves the retirement queued until it does.
    engine.queue_retirement(
        exiting_view,
        RetirementCause::ExpectedRemoval,
        &mut PendingViewRetirements::new(),
    );

    let newcomer = system_scope_spawn_loaded(&driver, &provider);
    u07_name_members(scope.path(), &[exiting_pid, newcomer.pid()]);
    // The member finishes exiting inside the newcomer's attach; it is not a
    // candidate view, so the newcomer's apply is accepted. Preflights 1 and 2
    // are the tick's own; 3 is the post-apply replay that retires the member.
    let mut session = ScriptedSession::losing_generation_at_attach(exiting_pid);
    session.refuse_preflights([false, false, true]);
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    drop(exiting);

    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == newcomer.pid())
        .map(ProcessView::id)
        .expect("the newcomer is admitted");
    let (active, _) = u07_provider_slots(&engine, "u07-unarmed.so");
    assert!(!active.is_empty(), "the newcomer's slots are active");
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        active.len(),
        "the newcomer's static links are attached"
    );
    assert!(
        !additions,
        "the unclean replay after the apply closes the tick"
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "the closed tick skips arming"
    );
    assert!(
        engine.refresh_queue.contains_key(&newcomer.pid()),
        "the newcomer the closed tick left unarmed is requested again"
    );

    u07_name_members(scope.path(), &[newcomer.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the next tick arms the newcomer"
    );
    assert!(
        !engine.refresh_queue.contains_key(&newcomer.pid()),
        "arming consumes the refresh request"
    );
}

/// Another newcomer ends while the first one's loader is armed. The first is
/// armed all the same, in that tick. When nothing proves what became of the
/// other, the arm is refused, the tick closes, and the newcomer it left
/// unarmed is requested again.
#[test]
fn a_foreign_exit_during_arming_does_not_stop_a_newcomers_arm() {
    for proven in [true, false] {
        let what = format!("proven: {proven}");
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "u07-arm-first");
    let second = system_scope_build_fixture(dir.path(), "u07-arm-second");
    let driver = system_scope_build_driver(dir.path());
    let mut survivor = system_scope_spawn_loaded(&driver, &first);
    let mut lost = system_scope_spawn_loaded(&driver, &second);
    // Newcomers are admitted and armed in pid order: the lower pid survives
    // and is armed first, and the higher pid is the foreign generation that
    // ends inside that arm.
    if lost.pid() < survivor.pid() {
        std::mem::swap(&mut survivor, &mut lost);
    }
    let (mut engine, scope) = u07_engine(
        &[survivor.pid(), lost.pid()],
        &[first.clone(), second.clone()],
    );
    let mut session = ScriptedSession::default();
    // Preflights 1 and 2 are the tick's own; 3 is the survivor's loader
    // candidate. So is the second apply.
    if proven {
        session.lose_generations_at_preflight([None, None, Some(lost.pid())]);
    } else {
        engine.apply_knobs.lose_proof_at_apply_for_test = Some((lost.pid(), 1));
    }
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    // The seam killed and reaped it: its guard must not signal the pid again.
    // SAFETY: signal 0 only probes whether the pid still exists.
    lost.live = unsafe { libc::kill(lost.pid() as libc::pid_t, 0) } == 0;

    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == survivor.pid())
        .map(ProcessView::id)
        .expect("the surviving newcomer is admitted");
    let armed = !engine.loader_registry.ids_for_view(view).is_empty();
    assert_eq!(additions, proven, "{what}: the tick stays open");
    assert_eq!(armed, proven, "{what}: armed in this tick");
    assert_eq!(
        engine.refresh_queue.contains_key(&survivor.pid()),
        !proven,
        "{what}: what is left unarmed is requested again"
    );
    if !proven {
        continue;
    }

    u07_name_members(scope.path(), &[survivor.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the arm stands"
    );
    assert!(
        !engine.refresh_queue.contains_key(&survivor.pid()),
        "arming consumes the refresh request"
    );
    }
}

/// A process that ends between its scan and either preflight of the tick is a
/// gap while a provider it holds still waits for a hook, and when its scan did
/// not run to its end. The same end after the provider file was hooked, from
/// another process, loses no call that the scan could have shown. An unfinished
/// scan that found no provider leaves the end to the count of unseen processes.
#[test]
fn a_newcomer_that_ends_is_a_gap_only_with_an_unhooked_provider() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "ended-newcomer");
    let driver = system_scope_build_driver(dir.path());
    for (hooked, whole, second, holds) in [
        (false, true, false, true),
        (true, true, false, true),
        (true, false, false, true),
        (true, false, false, false),
        (false, true, true, true),
        (true, true, true, true),
        (true, false, true, true),
        (true, false, true, false),
    ] {
        let what = format!("hooked={hooked} whole={whole} second={second} holds={holds}");
        let holder = system_scope_spawn_loaded(&driver, &provider);
        let held = if holds { std::slice::from_ref(&provider) } else { &[] };
        let mut brief = system_scope_spawn_loaded_multi(&driver, held);
        let (mut engine, scope) = u07_engine(&[holder.pid()], std::slice::from_ref(&provider));
        let mut session = ScriptedSession::default();
        if hooked {
            u07_tick(&mut engine, &mut session, &mut true);
            let (active, _) = u07_provider_slots(&engine, "ended-newcomer.so");
            assert!(!active.is_empty(), "the holder's provider is hooked");
        }
        // The holder stays, so its hooks do too.
        u07_name_members(scope.path(), &[holder.pid(), brief.pid()]);
        let ends = Some(brief.pid());
        session.lose_generations_at_preflight(if second { [None, ends] } else { [ends, None] });
        let unseen = engine.pid_descendant_gaps();
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        if !whole {
            inject_mapping_changed_scan();
        }
        u07_tick(&mut engine, &mut session, &mut true);
        INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
        // SAFETY: signal 0 only probes whether the pid still exists.
        brief.live = unsafe { libc::kill(brief.pid() as libc::pid_t, 0) } == 0;
        assert!(!brief.live, "the scripted preflight ended the process");
        let gaps: Vec<_> = engine
            .publish
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live inventory generation")
            .map(|skip| skip.reason.contains("post-retirement preflight"))
            .collect();
        let expected = if hooked && (whole || !holds) { vec![] } else { vec![second] };
        assert_eq!(
            gaps, expected,
            "{what}: {:?}",
            engine.publish.counters.object_skips
        );
        if !whole && !holds {
            assert_eq!(engine.pid_descendant_gaps(), unseen + 1, "{what}: counted at once");
        }
        u07_name_members(scope.path(), &[holder.pid()]);
        u07_tick(&mut engine, &mut session, &mut true);
        // The holder, too, arrives only now when no tick hooked it before.
        assert_eq!(engine.pid_descendant_gaps(), unseen + 1 + u64::from(!hooked), "{what}: its end is counted once");
    }
}

/// The same for a process that loads its provider later, so that it is armed
/// as a refreshed view. An armed view that holds a provider of its own ends
/// inside that arm. Once a view owns modules polling never rescans it, so an
/// arm that is refused must be requested again.
#[test]
fn a_foreign_exit_during_arming_does_not_stop_a_refreshed_views_arm() {
    for proven in [true, false] {
        let what = format!("proven: {proven}");
    let dir = tempfile::tempdir().expect("a fixture directory");
    let provider = system_scope_build_fixture(dir.path(), "u07-rearm");
    let foreign_provider = system_scope_build_fixture(dir.path(), "u07-rearm-foreign");
    let driver = system_scope_build_driver(dir.path());
    let mut member = LazyLoader::spawn(dir.path(), &provider);
    let mut foreign = system_scope_spawn_loaded(&driver, &foreign_provider);
    let (mut engine, scope) = u07_engine(
        &[member.pid(), foreign.pid()],
        &[provider.clone(), foreign_provider.clone()],
    );
    let mut session = ScriptedSession::default();
    u07_tick(&mut engine, &mut session, &mut true);
    let view_of = |engine: &Engine, pid: u32| {
        engine
            .view_table.views
            .iter()
            .find(|view| view.pid() == pid)
            .map(ProcessView::id)
    };
    let view = view_of(&engine, member.pid()).expect("tick 1 admits the member");
    let foreign_view = view_of(&engine, foreign.pid()).expect("tick 1 admits the foreign view");
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "the module-free member stays exploratory"
    );
    assert!(
        !engine.loader_registry.ids_for_view(foreign_view).is_empty(),
        "tick 1 arms the module-owning foreign view"
    );

    // The member dlopens its provider; the request models the refresh event.
    member.send(b'L');
    member.wait_for(b"P11SCOPE_LAZY loaded\n");
    engine.request_refresh(member.pid(), None);
    // Preflights 1 and 2 are the tick's own; 3 is the member's loader
    // candidate. So is the second apply.
    if proven {
        session.lose_generations_at_preflight([None, None, Some(foreign.pid())]);
    } else {
        engine.apply_knobs.lose_proof_at_apply_for_test = Some((foreign.pid(), 1));
    }
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    // The seam killed and reaped it: its guard must not signal the pid again.
    // SAFETY: signal 0 only probes whether the pid still exists.
    foreign.live = unsafe { libc::kill(foreign.pid() as libc::pid_t, 0) } == 0;

    let (active, _) = u07_provider_slots(&engine, "u07-rearm.so");
    assert!(
        !active.is_empty(),
        "the refresh attaches the member's new provider"
    );
    let armed = !engine.loader_registry.ids_for_view(view).is_empty();
    assert_eq!(additions, proven, "{what}: the tick stays open");
    assert_eq!(armed, proven, "{what}: armed in this tick");
    assert_eq!(
        engine.refresh_queue.contains_key(&member.pid()),
        !proven,
        "{what}: what is left unarmed is requested again"
    );
    if !proven {
        continue;
    }

    u07_name_members(scope.path(), &[member.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the arm stands"
    );
    assert!(
        !engine.refresh_queue.contains_key(&member.pid()),
        "arming consumes the refresh request"
    );
    }
}

/// Whole-branch review finding 3 (Important). Two module-owning views are
/// refreshed together. The earlier view ends inside its own export
/// attachment, which closes the tick's additions. The later view is already
/// armed, so the unarmed-only retry filter excludes it: its refresh request
/// was consumed and its export work was skipped, so without a retry its
/// dynamic export hooks stay absent for the capture. It must be requested
/// again, and the next tick must attach its exports without re-arming its
/// loader (C2: no double-arm, no lost generation).
#[test]
fn a_closed_tick_retries_the_armed_view_whose_exports_it_skipped() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "u07-exp-first");
    let second = system_scope_build_fixture(dir.path(), "u07-exp-second");
    let driver = system_scope_build_driver(dir.path());
    let mut earlier = system_scope_spawn_loaded(&driver, &first);
    let (mut engine, scope) = u07_engine(&[earlier.pid()], &[first.clone(), second.clone()]);
    let mut session = ScriptedSession::default();
    // Ticks 1 and 2 admit one view each, which fixes the export-loop order:
    // the earlier view's ID sorts first.
    u07_tick(&mut engine, &mut session, &mut true);
    let earlier_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == earlier.pid())
        .map(ProcessView::id)
        .expect("tick 1 admits the earlier view");
    let later = system_scope_spawn_loaded(&driver, &second);
    u07_name_members(scope.path(), &[earlier.pid(), later.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    let later_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == later.pid())
        .map(ProcessView::id)
        .expect("tick 2 admits the later view");
    assert!(
        earlier_view < later_view,
        "the earlier view's exports attach first: {earlier_view:?} vs {later_view:?}"
    );
    let objects_of = |engine: &Engine, provider: &str| -> BTreeSet<PinnedObjectId> {
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.object_path.ends_with(provider))
            .map(|slot| slot.object)
            .collect()
    };
    let earlier_objects = objects_of(&engine, "u07-exp-first.so");
    let later_objects = objects_of(&engine, "u07-exp-second.so");
    assert!(
        !earlier_objects.is_empty() && !later_objects.is_empty(),
        "both providers own slots"
    );
    assert!(
        session
            .dynamic_attach_calls
            .iter()
            .any(|call| earlier_objects.contains(&call.object)),
        "tick 1 attaches the earlier view's exports"
    );
    assert!(
        session
            .dynamic_attach_calls
            .iter()
            .any(|call| later_objects.contains(&call.object)),
        "tick 2 attaches the later view's exports"
    );

    // Tick 3 refreshes both. The earlier view ends inside its own export
    // attachment, closing additions before the later view's work runs.
    engine.request_refresh(earlier.pid(), None);
    engine.request_refresh(later.pid(), None);
    session.lose_generation_at_dynamic_attach(earlier.pid());
    let calls_before = session.dynamic_attach_calls.len();
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    // The seam killed and reaped it: its guard must not signal the pid again.
    // SAFETY: signal 0 only probes whether the pid still exists.
    earlier.live = unsafe { libc::kill(earlier.pid() as libc::pid_t, 0) } == 0;
    // The refresh re-pins the providers, so tick 3's single new call is
    // attributed by the committed post-tick ID.
    let earlier_objects = objects_of(&engine, "u07-exp-first.so");

    assert!(
        !additions,
        "the generation lost inside export work closes the tick"
    );
    assert_eq!(
        session.dynamic_attach_calls.len(),
        calls_before + 1,
        "only the earlier view's first export attached before the kill"
    );
    assert!(
        session.dynamic_attach_calls[calls_before..]
            .iter()
            .all(|call| earlier_objects.contains(&call.object)),
        "none of the later view's exports attached: {:?}",
        &session.dynamic_attach_calls[calls_before..]
    );
    assert!(
        !engine.loader_registry.ids_for_view(later_view).is_empty(),
        "the later view was armed before its exports were skipped"
    );
    assert!(
        engine.refresh_queue.contains_key(&later.pid()),
        "the armed view whose exports were skipped is requested again"
    );

    // The retry tick attaches the later view's exports without re-arming it.
    u07_name_members(scope.path(), &[later.pid()]);
    let calls_before = session.dynamic_attach_calls.len();
    u07_tick(&mut engine, &mut session, &mut true);
    let later_objects = objects_of(&engine, "u07-exp-second.so");
    assert!(
        session.dynamic_attach_calls[calls_before..]
            .iter()
            .any(|call| later_objects.contains(&call.object)),
        "the retry tick attaches the later view's exports"
    );
    let live_contexts = engine
        .loader_registry
        .ids_for_view(later_view)
        .into_iter()
        .filter(|context| !engine.loader_registry.is_tombstoned(*context))
        .count();
    assert_eq!(live_contexts, 1, "the retry does not double-arm the loader");
    assert!(
        !engine.refresh_queue.contains_key(&later.pid()),
        "the retry consumes the refresh request"
    );
    let (active, _) = u07_provider_slots(&engine, "u07-exp-second.so");
    assert!(!active.is_empty(), "the later view stays published");
}

/// F3 residual (Important). An ordinary export-attach failure on an OPEN
/// tick must not enter the skipped-view retry set: only work the closed
/// tick skipped is re-requested. Here the earlier view's exports fail
/// ordinarily while additions are still open, and the later view then ends
/// inside its own export attachment, closing the tick. The earlier view
/// must NOT be requested again, and the next tick must not retire/re-arm
/// its loader (no context-ID burn).
#[test]
fn an_open_tick_export_failure_is_not_retried_by_a_later_closure() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "u07-exp-first");
    let second = system_scope_build_fixture(dir.path(), "u07-exp-second");
    let driver = system_scope_build_driver(dir.path());
    let earlier = system_scope_spawn_loaded(&driver, &first);
    let (mut engine, scope) = u07_engine(&[earlier.pid()], &[first.clone(), second.clone()]);
    let mut session = ScriptedSession::default();
    // Ticks 1 and 2 admit one view each, which fixes the export-loop order:
    // the earlier view's ID sorts first.
    u07_tick(&mut engine, &mut session, &mut true);
    let earlier_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == earlier.pid())
        .map(ProcessView::id)
        .expect("tick 1 admits the earlier view");
    let mut later = system_scope_spawn_loaded(&driver, &second);
    u07_name_members(scope.path(), &[earlier.pid(), later.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    let later_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == later.pid())
        .map(ProcessView::id)
        .expect("tick 2 admits the later view");
    assert!(
        earlier_view < later_view,
        "the earlier view's exports attach first: {earlier_view:?} vs {later_view:?}"
    );
    let objects_of = |engine: &Engine, provider: &str| -> BTreeSet<PinnedObjectId> {
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.object_path.ends_with(provider))
            .map(|slot| slot.object)
            .collect()
    };
    assert_eq!(
        engine.loader_registry.ids_for_view(earlier_view).len(),
        1,
        "tick 2 arms the earlier view exactly once"
    );

    // Tick 3 refreshes both. The earlier view's exports fail ordinarily
    // while the tick is still open; the later view then ends inside its
    // own export attachment, closing additions.
    engine.request_refresh(earlier.pid(), None);
    engine.request_refresh(later.pid(), None);
    session.fail_dynamic_attach_for(earlier.pid());
    session.lose_generation_at_dynamic_attach(later.pid());
    let calls_before = session.dynamic_attach_calls.len();
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    // The seam killed and reaped it: its guard must not signal the pid again.
    // SAFETY: signal 0 only probes whether the pid still exists.
    later.live = unsafe { libc::kill(later.pid() as libc::pid_t, 0) } == 0;
    // The refresh re-pins both providers, so tick 3's calls are attributed by
    // the committed post-tick IDs.
    let earlier_objects = objects_of(&engine, "u07-exp-first.so");
    let later_objects = objects_of(&engine, "u07-exp-second.so");

    assert!(
        !additions,
        "the generation lost inside export work closes the tick"
    );
    assert_eq!(
        session.dynamic_attach_calls.len(),
        calls_before + 1,
        "only the later view's first export attached before the kill"
    );
    assert!(
        session.dynamic_attach_calls[calls_before..]
            .iter()
            .all(|call| later_objects.contains(&call.object)),
        "none of the earlier view's exports attached: {:?}",
        &session.dynamic_attach_calls[calls_before..]
    );
    assert!(
        !engine.loader_registry.ids_for_view(earlier_view).is_empty(),
        "the earlier view stays armed through its ordinary failure"
    );
    assert!(
        !engine.refresh_queue.contains_key(&earlier.pid()),
        "an open-tick ordinary failure is not re-requested by a later closure"
    );
    assert!(
        !earlier_objects.is_empty(),
        "the earlier view stays published"
    );

    // The next tick must not retire/re-arm the earlier view's loader: its
    // context count is unchanged and none of its exports re-attach.
    u07_name_members(scope.path(), &[earlier.pid()]);
    let calls_before = session.dynamic_attach_calls.len();
    u07_tick(&mut engine, &mut session, &mut true);
    let earlier_objects = objects_of(&engine, "u07-exp-first.so");
    assert!(
        session.dynamic_attach_calls[calls_before..]
            .iter()
            .all(|call| !earlier_objects.contains(&call.object)),
        "no retry re-attaches the earlier view's exports: {:?}",
        &session.dynamic_attach_calls[calls_before..]
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(earlier_view).len(),
        1,
        "no retry retires/re-arms the earlier view's loader"
    );
}

/// A1 (Astra Important). A replacement skipped by a lost generation must not
/// strand the surviving owner: newcomer B exits between the new-target
/// attach and the replacement precheck, so the precheck finds B's
/// generation gone and the retained owner A's downgraded slots are
/// deactivated with their old links detached. A is retained, admitted,
/// neither stale nor newcomer, so without a queued refresh no later tick
/// ever rescans it and its calls stay unobserved. A must be requested
/// again, and a later tick must rebuild and re-attach it — active WITH
/// links (no U-07 active-without-link window), exactly once (no spin).
#[test]
fn a_generation_skipped_replacement_recovers_the_surviving_owner() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "u07-a1-owner");
    let second = system_scope_build_fixture(dir.path(), "u07-a1-newcomer");
    let driver = system_scope_build_driver(dir.path());
    let owner_a = system_scope_spawn_loaded(&driver, &first);
    let (mut engine, scope) = u07_engine(&[owner_a.pid()], &[first.clone(), second.clone()]);
    let mut session = ScriptedSession::default();
    // Tick 1 admits A; its provider slots attach with links.
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == owner_a.pid()),
        "tick 1 admits A"
    );
    let (active, _) = u07_provider_slots(&engine, "u07-a1-owner.so");
    assert!(!active.is_empty(), "tick 1 attaches A's provider slots");
    assert!(!session.attached_slots.is_empty(), "tick 1 links A's slots");
    // Stand in for the authorized identity corroboration would supply (C1
    // precedent): exact-authorized slots the next rebuild downgrades.
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    for index in &active {
        let slot = &mut engine.publish.plan.slots[*index as usize];
        slot.descriptor_index = descriptor;
        slot.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
        slot.semantic_authorized = true;
        slot.semantic_ambiguous = false;
    }
    engine.publish.plan.validate_slot_index().unwrap();

    // Tick 2 admits newcomer B, whose candidate downgrades A's exact slots.
    // B exits inside the apply's second detach — after the new-target
    // attach, before the replacement precheck — so the precheck finds B's
    // generation gone and skips the replacement.
    let mut newcomer_b = system_scope_spawn_loaded(&driver, &second);
    u07_name_members(scope.path(), &[owner_a.pid(), newcomer_b.pid()]);
    session.lose_generations_at_detach([None, Some(newcomer_b.pid())]);
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    // The seam killed and reaped it: its guard must not signal the pid again.
    // SAFETY: signal 0 only probes whether the pid still exists.
    newcomer_b.live = unsafe { libc::kill(newcomer_b.pid() as libc::pid_t, 0) } == 0;

    assert!(
        !additions,
        "the generation lost mid-replacement closes the tick"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&u07_partial(
            "live discovery replacement",
            "a process generation changed before downgraded exact targets were replaced; they were deactivated",
        )),
        "tick 2 skips the replacement in the precheck None arm: {:?}",
        engine.publish.counters.object_skips
    );
    let (active, _) = u07_provider_slots(&engine, "u07-a1-owner.so");
    assert!(
        active.is_empty(),
        "the skipped replacement deactivates A's slots"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .all(|view| view.pid() != newcomer_b.pid()),
        "B never joins the retained views"
    );

    // Tick 3 recovers A: its slots are active WITH links again, and the
    // recovery consumes the re-request.
    u07_name_members(scope.path(), &[owner_a.pid()]);
    let attached_before: usize = session.attached_slots.iter().sum();
    u07_tick(&mut engine, &mut session, &mut true);
    let (active, _) = u07_provider_slots(&engine, "u07-a1-owner.so");
    assert!(
        !active.is_empty(),
        "the recovery tick re-attaches A's slots"
    );
    assert!(
        session.attached_slots.iter().sum::<usize>() > attached_before,
        "A's slots are active with links, not merely reactivated"
    );
    assert!(
        !engine.refresh_queue.contains_key(&owner_a.pid()),
        "the recovery consumes the re-request"
    );

    // No spin: tick 4 attaches nothing further for A.
    let attached_before: usize = session.attached_slots.iter().sum();
    u07_tick(&mut engine, &mut session, &mut true);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        attached_before,
        "one consumed re-request per event: no re-request loop"
    );
    let (active, _) = u07_provider_slots(&engine, "u07-a1-owner.so");
    assert!(!active.is_empty(), "A stays attached");
}
