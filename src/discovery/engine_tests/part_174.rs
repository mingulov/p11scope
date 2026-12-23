/// Two providers in files of their own, each with a view that read it.
fn two_provider_files() -> (LoaderPlanningFixture, Vec<ProcessView>) {
    let fixture = LoaderPlanningFixture::new();
    let views = fixture.raw[..2]
        .iter()
        .map(|file| ProcessView::open(file.view, std::process::id()).unwrap())
        .collect();
    (fixture, views)
}

fn change_file(module: &ScannedModule) {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&module.path)
        .unwrap()
        .write_all(b"changed")
        .unwrap();
}

/// The files that have hooks in the published plan.
fn hooked_files(plan: &plan::AttachPlan, pins: &PinnedObjects) -> BTreeSet<String> {
    plan.slots
        .iter()
        .filter(|slot| plan.is_active(slot.index))
        .map(|slot| pins.summary(slot.object).unwrap().path.to_string())
        .collect()
}

fn assert_left_out_with_a_row(engine: &Engine, module: &ScannedModule) {
    let row = changed_file_row(&module.path);
    assert!(
        engine.publish.counters.object_skips.contains(&row),
        "{:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.refresh_queue.contains_key(&std::process::id()),
        "the process is scanned again"
    );
}

/// A start over both files. `change` names the start in which the first one
/// changes; 0 is before the first.
fn start_with_a_changed_file(
    hints: &[usize],
    change: usize,
) -> (Result<BTreeSet<String>>, usize, Engine, Vec<ScannedModule>) {
    let (fixture, views) = two_provider_files();
    let files = fixture.raw[..2].to_vec();
    // A scan with named modules lists no others.
    let listed: Vec<_> = (0..2)
        .filter(|file| hints.is_empty() || hints.contains(file))
        .map(|file| files[file].clone())
        .collect();
    let mut engine = discovered_from_inputs(
        views,
        listed.clone(),
        fixture.provider_pins.clone(),
        Vec::new(),
    );
    // The user may name a file by a link to it.
    engine.inputs.module_hints = hints
        .iter()
        .map(|file| {
            let link = fixture.dir.path().join(format!("link-{file}.so"));
            std::os::unix::fs::symlink(&files[*file].path, &link).unwrap();
            link
        })
        .collect();
    assert_eq!(
        hooked_files(&engine.publish.plan, &engine.publish.pinned).len(),
        listed.len(),
        "the listed files have hooks to attach"
    );
    if change == 0 {
        change_file(&files[0]);
    }
    let mut starts = 0;
    let started = start_retained_with(&mut engine, false, |_| Vec::new(), |plan, pins| {
        starts += 1;
        if !pins.check_unchanged().unwrap() {
            return Err(crate::attach::PinnedProviderChanged.into());
        }
        if starts == change {
            change_file(&files[0]);
            return Err(crate::attach::PinnedProviderChangedWhileAttaching.into());
        }
        Ok(hooked_files(plan, pins))
    });
    (started, starts, engine, files)
}

/// One file that changes between its scan and the attach costs that file, not
/// the capture.
#[test]
fn a_start_goes_on_without_the_file_that_changed() {
    for (change, starts) in [(0, 1), (1, 2)] {
        for hints in [&[][..], &[0, 1]] {
            let (started, made, engine, files) = start_with_a_changed_file(hints, change);
            assert_eq!(
                started.unwrap(),
                BTreeSet::from([files[1].path.clone()]),
                "change {change}, hints {hints:?}"
            );
            assert_eq!(made, starts, "change {change}, hints {hints:?}");
            assert_left_out_with_a_row(&engine, &files[0]);
        }
    }
}

/// Nothing the user asked for is left when the one named file changed.
#[test]
fn a_start_is_refused_when_the_only_named_file_changed() {
    for change in [0, 1] {
        let (started, made, ..) = start_with_a_changed_file(&[0], change);
        let error = started.expect_err("the named file changed");
        assert!(crate::attach::is_pinned_provider_changed(&error), "{error:#}");
        assert_eq!(made, change);
    }
}

/// During a capture a changed file gets no new hooks, and another file gets
/// them, whether the changed one has hooks already or not.
#[test]
fn a_changed_file_does_not_block_new_hooks_in_another_one() {
    for hooked_before in [false, true] {
        let (fixture, views) = two_provider_files();
        let files = &fixture.raw[..2];
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.view_table.views = views;
        let mut session = ScriptedSession::default();
        session.preflight_checks_pins = true;
        let mut additions = true;
        if hooked_before {
            let candidate = engine
                .live_candidate(fixture.provider_pins.clone(), files[..1].to_vec(), Vec::new())
                .unwrap();
            let outcome = engine
                .apply_candidate(&mut session, candidate, &mut additions, false, &[])
                .unwrap();
            assert!(outcome.accepted());
        }
        let candidate = engine
            .live_candidate(fixture.provider_pins.clone(), files.to_vec(), Vec::new())
            .unwrap();
        change_file(&files[0]);
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut additions, false, &[])
            .unwrap();
        assert!(
            outcome.accepted(),
            "hooked before: {hooked_before}: {:?} {:?}",
            outcome.disposition,
            engine.publish.counters.object_skips
        );
        let hooked = hooked_files(&engine.publish.plan, &engine.publish.pinned);
        assert!(hooked.contains(&files[1].path), "the other file is hooked");
        assert_eq!(hooked.contains(&files[0].path), hooked_before);
        // A paused process is not released as if all its hooks were there.
        assert_eq!(outcome.required_complete(), hooked_before);
        if !hooked_before {
            assert_left_out_with_a_row(&engine, &files[0]);
        }
    }
}

/// A hook that is due for replacement when its file changes is taken off. Its
/// old link must not go on counting for a slot that nobody owns any more, and
/// the slot is not given to another function while a link lives.
#[test]
fn a_replacement_in_a_changed_file_leaves_no_link_behind() {
    let (fixture, views) = two_provider_files();
    let files = &fixture.raw[..2];
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.view_table.views = views;
    let mut session = ScriptedSession::default();
    session.preflight_checks_pins = true;
    session.stamp_attached_slots = Some(1);
    let mut additions = true;
    let mut apply = |engine: &mut Engine, session: &mut ScriptedSession| {
        let candidate = engine
            .live_candidate(fixture.provider_pins.clone(), files.to_vec(), Vec::new())
            .unwrap();
        let replaced: Vec<_> = candidate.delta.replace.iter().map(|slot| slot.index).collect();
        let outcome = engine
            .apply_candidate(session, candidate, &mut additions, false, &[])
            .unwrap();
        assert!(outcome.accepted(), "{:?}", engine.publish.counters.object_skips);
        replaced
    };
    apply(&mut engine, &mut session);

    // The next scan proves less for this hook than the one before.
    let slot = engine
        .publish
        .plan
        .slots
        .iter()
        .position(|slot| engine.publish.pinned.summary(slot.object).unwrap().path == files[0].path)
        .unwrap();
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let hooked = &mut engine.publish.plan.slots[slot];
    hooked.descriptor_index = descriptor;
    hooked.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    hooked.semantic_authorized = true;
    hooked.semantic_ambiguous = false;
    let target = plan::AttachKey::of(hooked);
    change_file(&files[0]);

    assert_eq!(apply(&mut engine, &mut session), [slot as u32]);
    for _ in 0..2 {
        assert!(session.replaced_slot_indices.concat().is_empty());
        assert!(
            session.detached_slot_indices.concat().contains(&(slot as u32)),
            "the old link is gone"
        );
        assert!(!engine.publish.plan.is_active(slot as u32));
        assert_eq!(plan::AttachKey::of(&engine.publish.plan.slots[slot]), target);
        let off = session.detached_slot_indices.concat();
        for linked in session.scripted_links.iter().filter(|link| !off.contains(link)) {
            assert!(engine.publish.plan.is_active(*linked), "slot {linked}");
        }
        assert!(apply(&mut engine, &mut session).is_empty());
    }
}

/// Two processes may have the same named file, one of them before and one
/// after it was replaced. The file is lost only when both have the old one.
#[test]
fn a_named_file_is_lost_only_when_every_copy_of_it_changed() {
    use super::changed_files::every_named_file_changed;
    assert!(!every_named_file_changed([]));
    assert!(every_named_file_changed([("/a", true), ("/a", true)]));
    assert!(!every_named_file_changed([("/a", true), ("/a", false)]));
    assert!(!every_named_file_changed([("/a", true), ("/b", false)]));
}

/// A new process that has the changed file is scanned again too, although the
/// tick has not taken it on yet.
#[test]
fn a_new_process_with_a_changed_file_is_scanned_again() {
    let (fixture, views) = two_provider_files();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let mut candidate = engine
        .live_candidate(
            fixture.provider_pins.clone(),
            fixture.raw[..2].to_vec(),
            Vec::new(),
        )
        .unwrap();
    change_file(&fixture.raw[0]);
    let mut session = ScriptedSession::default();
    session.preflight_checks_pins = true;
    let again = engine.leave_changed_files_out(
        &session,
        &mut candidate,
        &views.iter().collect::<Vec<_>>(),
    );
    assert_eq!(again, BTreeSet::from([std::process::id()]));
    assert!(engine.refresh_queue.contains_key(&std::process::id()));
}
