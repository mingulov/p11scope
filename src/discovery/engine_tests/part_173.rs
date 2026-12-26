// ---- a provider file rewritten during the capture is counted again ----

/// Two processes with one provider file, all of it hooked, with a session that
/// knows its links. Returns the file and the slots that are hooked in it.
fn two_processes_with_one_hooked_file() -> (
    TabledSeedProvider,
    Engine,
    ScriptedSession,
    tempfile::TempDir,
    BTreeSet<u32>,
) {
    let (fixture, engine, mut session, scope) = exec_rearm_global_twin_route(true, true);
    session.preflight_checks_pins = true;
    let slots = active_slots(&engine);
    assert!(!slots.is_empty());
    (fixture, engine, session, scope, slots)
}

fn active_slots(engine: &Engine) -> BTreeSet<u32> {
    let plan = &engine.publish.plan;
    plan.slots
        .iter()
        .map(|slot| slot.index)
        .filter(|slot| plan.is_active(*slot))
        .collect()
}

fn append_to(library: &std::path::Path) {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new().append(true).open(library).unwrap();
    file.write_all(b"changed").unwrap();
}

/// Lets the ticks run until `done`, a few at most.
fn ticks_until(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    done: impl Fn(&Engine) -> bool,
) -> bool {
    (0..12).any(|_| {
        apply_ordinary_batch(engine, session, Vec::new()).unwrap();
        done(engine)
    })
}

fn has_row(engine: &Engine, reason: &str) -> bool {
    let mut rows = engine.publish.counters.object_skips.iter();
    rows.any(|row| row.reason == reason)
}

/// The file is read again when the kernel has let go of the old hooks, not
/// earlier. Its functions get slots of their own, in both processes, and the
/// old ones keep what they counted.
#[test]
fn a_rewritten_file_is_counted_again_under_its_new_bytes() {
    let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    let before: BTreeMap<_, _> = old
        .iter()
        .map(|slot| &engine.publish.plan.slots[*slot as usize])
        .map(|slot| (slot.index, slot.clone()))
        .collect();
    let old_objects: BTreeSet<_> = before.values().map(|slot| slot.object).collect();
    let pid = engine.view_table.views[0].pid();

    session.detached_hooks_linger = true;
    append_to(&library);
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    assert!(ticks_until(&mut engine, &mut session, |engine| active_slots(engine).is_empty()));
    assert!(
        !ticks_until(&mut engine, &mut session, |engine| !active_slots(engine).is_empty()),
        "the old hooks are not off yet"
    );
    assert!(has_row(&engine, crate::render::REWRITTEN_FILE_REASON));
    assert!(!has_row(&engine, crate::discovery::identity::AMBIGUOUS_REASON));

    session.detached_hooks_linger = false;
    assert!(
        ticks_until(&mut engine, &mut session, |engine| {
            !active_slots(engine).is_empty()
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
    let targets = |slots: Vec<&plan::Slot>| -> BTreeSet<(u64, Vec<String>)> {
        let target = |slot: &plan::Slot| (slot.file_offset, slot.names.clone());
        slots.into_iter().map(target).collect()
    };
    let new = active_slots(&engine);
    let plan = &engine.publish.plan;
    assert!(new.is_disjoint(&old), "old counts stay apart");
    assert_eq!(
        targets(new.iter().map(|slot| &plan.slots[*slot as usize]).collect()),
        targets(before.values().collect()),
    );
    for (index, slot) in &before {
        assert_eq!(plan::AttachKey::of(&plan.slots[*index as usize]), plan::AttachKey::of(slot));
    }
    let views = |engine: &Engine| -> BTreeSet<_> {
        engine.publish.modules.iter().map(|module| module.scanned.view).collect()
    };
    assert!(ticks_until(&mut engine, &mut session, |engine| views(engine).len() == 2));
    assert!(
        session.dynamic_export_links.iter().all(|link| !old_objects.contains(&link.1)),
        "no hook that follows a loader is left in the old bytes"
    );
    assert!(!has_row(&engine, crate::render::REWRITTEN_FILE_PAUSE_REASON));
}

/// No process starts or loads anything after the change: the regular check of
/// the files is enough to take the old hooks off.
#[test]
fn a_rewrite_that_only_the_regular_check_sees_is_counted_again_too() {
    let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
    let hooked_again = |engine: &Engine| {
        let now = active_slots(engine);
        !now.is_empty() && now.is_disjoint(&old)
    };
    assert_eq!(engine.publish.pinned().check_unchanged(), Ok(true));
    assert!(!ticks_until(&mut engine, &mut session, hooked_again), "nothing changed");
    engine.loader.pending_loader_arm_scans.clear();
    assert!(!engine.owes_a_look());
    append_to(&engine.inputs.module_hints[0].clone());
    assert_eq!(engine.publish.pinned().check_unchanged(), Ok(false));
    assert!(engine.owes_a_look(), "an armed pause makes a pass for the file");
    assert!(ticks_until(&mut engine, &mut session, hooked_again));
}

/// The file changes again and again after its new bytes were read and before
/// they are hooked: no hook goes to an offset from an older reading, and the
/// file is counted once it stays as it is.
#[test]
fn a_file_rewritten_between_its_scan_and_the_hooks_is_read_once_more() {
    let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    let pid = engine.view_table.views[0].pid();
    append_to(&library);
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    let left = std::rc::Rc::new(Cell::new(4));
    let changes = left.clone();
    session.before_file_check = RefCell::new(Some(Box::new(move || {
        if changes.get() > 0 {
            append_to(&library);
            changes.set(changes.get() - 1);
        }
    })));
    let start = std::time::Instant::now();
    let hooked_anew = |engine: &Engine| -> BTreeSet<_> {
        let new = active_slots(engine).difference(&old).copied().collect::<Vec<_>>();
        new.iter().map(|slot| engine.publish.plan.slots[*slot as usize].object).collect()
    };
    while left.get() > 0 || hooked_anew(&engine).is_empty() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(60),
            "{:?}",
            engine.publish.counters.object_skips
        );
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        // The file changes only in the check, so a hook that went in after it
        // must be in the bytes as they are now.
        assert_eq!(
            engine.publish.pinned.changed_among(hooked_anew(&engine)),
            Ok(BTreeSet::new())
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(has_row(&engine, crate::render::REWRITTEN_FILE_PAUSE_REASON));
}

/// File learning reads a file that is closed after a write before any scan
/// does, and refuses the old pin on its own. The functions it learned from
/// bytes that are gone get no hooks.
#[test]
fn a_rewrite_that_file_learning_sees_first_is_counted_again_too() {
    let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    for _ in 0..3 {
        append_to(&library);
        let file = std::fs::File::open(&library).unwrap();
        let facts = file.metadata().unwrap();
        engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
            file,
            stamp: scopekit_identity::Stamp::of(&facts),
            display_path: library.to_string_lossy().into_owned(),
            loader_exe: None,
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        });
    }
    assert_eq!(engine.publish.pinned.rewritten().len(), 1, "learned and refused");
    assert!(
        ticks_until(&mut engine, &mut session, |engine| {
            let now = active_slots(engine);
            !now.is_empty() && now.is_disjoint(&old)
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
    let staged = engine.inputs.prearm_input.as_ref().unwrap();
    assert!(staged.inputs.iter().all(|input| input.proved.is_empty()));
}

/// A refused file that only waits for its next reading, without a proof that
/// it is one file with new bytes, may be two files. It stays refused.
#[test]
fn a_refused_file_that_waits_without_proof_is_not_let_in_again() {
    let (_fixture, mut engine, mut session, _scope, _old) = two_processes_with_one_hooked_file();
    let key = engine.publish.modules[0].scanned.key;
    let views = engine.view_table.views.iter().map(ProcessView::id).collect();
    engine.read_later(key, views);
    engine.retire.note_rejected([key]);
    assert!(ticks_until(&mut engine, &mut session, |engine| engine.publish.pinned.rejects(key)));
    for _ in 0..2 {
        let pid = engine.view_table.views[0].pid();
        engine.request_refresh(pid, crate::attach::monotonic_ns());
        assert!(!ticks_until(&mut engine, &mut session, |engine| {
            !active_slots(engine).is_empty()
        }));
    }
    assert!(engine.publish.pinned.rejects(key));
    assert!(has_row(&engine, crate::discovery::identity::AMBIGUOUS_REASON));
    assert!(!has_row(&engine, crate::render::REWRITTEN_FILE_REASON));
    assert_eq!(engine.rewritten_files.next_reading(key), None);
}

/// Lets the ticks run for as long as it takes, a minute at most.
fn wait_until(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    done: impl Fn(&Engine) -> bool,
) {
    let start = std::time::Instant::now();
    while !done(engine) {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(60),
            "{:?}",
            engine.publish.counters.object_skips
        );
        apply_ordinary_batch(engine, session, Vec::new()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// The file is no ELF file at the moment it is read again, as when it is only
/// half written. It is read once more until it has hooks.
#[test]
fn a_file_that_was_read_half_written_is_read_until_it_has_hooks() {
    use std::os::unix::fs::FileExt as _;
    let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    let key = engine.publish.modules[0].scanned.key;
    let pid = engine.view_table.views[0].pid();
    let write_magic = |magic: &[u8]| {
        let file = std::fs::OpenOptions::new().write(true).open(&library).unwrap();
        file.write_all_at(magic, 0).unwrap();
    };
    session.detached_hooks_linger = true;
    append_to(&library);
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    wait_until(&mut engine, &mut session, |engine| active_slots(engine).is_empty());
    write_magic(b"half");
    session.detached_hooks_linger = false;
    let readings = |engine: &Engine| engine.rewritten_files.readings(key);
    let before = readings(&engine);
    wait_until(&mut engine, &mut session, |engine| readings(engine) >= before + 2);
    assert!(active_slots(&engine).is_empty());
    assert!(engine.rewritten_files.next_reading(key).is_some());

    write_magic(b"\x7fELF");
    wait_until(&mut engine, &mut session, |engine| {
        let now = active_slots(engine);
        !now.is_empty() && now.is_disjoint(&old)
    });
    wait_until(&mut engine, &mut session, |engine| {
        engine.rewritten_files.next_reading(key).is_none()
    });
}

/// Many processes share the time in which their maps are read. Those that are
/// not reached in it count as if they still had the file.
#[test]
fn processes_whose_maps_are_not_reached_in_time_keep_a_rewritten_file() {
    let (_fixture, mut engine, _session, _scope, _old) = two_processes_with_one_hooked_file();
    let key = engine.publish.modules[0].scanned.key;
    let map_it: BTreeSet<_> = engine.view_table.views.iter().map(ProcessView::id).collect();
    // `spawn` returns once the child has exec'd, which is all a view needs.
    let others: Vec<_> = (0..60)
        .map(|_| {
            let mut sleep = std::process::Command::new("sleep");
            sleep.arg("600").die_with_parent();
            SystemScopeChildGuard::new(sleep.spawn().unwrap())
        })
        .collect();
    for (number, other) in others.iter().enumerate() {
        let id = ProcessViewId::for_test(100 + number as u32);
        engine.view_table.views.push(ProcessView::open(id, other.pid()).unwrap());
    }
    let all: BTreeSet<_> = engine.view_table.views.iter().map(ProcessView::id).collect();
    let now = std::time::Instant::now();
    assert_eq!(engine.users_left(&all, key, now), all);
    let later = now + std::time::Duration::from_secs(60);
    assert_eq!(engine.users_left(&all, key, later), map_it);
}

/// Nobody waits for a file that no process has any more.
#[test]
fn a_rewritten_file_that_no_process_maps_is_not_read_again() {
    let (mut fixture, mut engine, mut session, _scope, _old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    let key = engine.publish.modules[0].scanned.key;
    std::fs::write(&library, b"no library").unwrap();
    engine.read_later(key, engine.view_table.views.iter().map(ProcessView::id).collect());
    wait_until(&mut engine, &mut session, |engine| engine.rewritten_files.readings(key) >= 2);
    assert!(engine.rewritten_files.next_reading(key).is_some());
    for child in std::iter::once(&mut fixture.child).chain(&mut fixture.peers) {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    wait_until(&mut engine, &mut session, |engine| {
        engine.rewritten_files.next_reading(key).is_none()
    });
}
