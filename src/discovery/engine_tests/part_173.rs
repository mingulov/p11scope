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
    assert!(has_row(&engine, crate::report_reasons::REWRITTEN_FILE_REASON));
    assert!(!has_row(&engine, crate::discovery::identity::AMBIGUOUS_REASON));

    session.detached_hooks_linger = false;
    wait_until(&mut engine, &mut session, |engine| !active_slots(engine).is_empty());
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
    assert!(!has_row(&engine, crate::report_reasons::REWRITTEN_FILE_PAUSE_REASON));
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
    assert!(has_row(&engine, crate::report_reasons::REWRITTEN_FILE_PAUSE_REASON));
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
        let facts = scopekit_identity::file::reading::read_open_file(&file).unwrap();
        engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
            file,
            stamp: facts.stamp(),
            display_path: library.to_string_lossy().into_owned(),
            kernel: None,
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
    assert!(!has_row(&engine, crate::report_reasons::REWRITTEN_FILE_REASON));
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

/// As the run loop does it: the regular check, then a pass.
fn check_and_pass(engine: &mut Engine, session: &mut ScriptedSession) -> Result<bool, String> {
    let checked = engine.publish.pinned().check_unchanged();
    apply_ordinary_batch(engine, session, Vec::new()).unwrap();
    checked
}

fn put_on_an_overlay(engine: &mut Engine) {
    crate::discovery::identity::let_files_be_on_an_overlay_for_test(&mut engine.publish.pinned);
}

fn overwrite_a_byte(library: &std::path::Path) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::OpenOptions::new().write(true).open(library).unwrap();
    file.write_all_at(b"x", 8).unwrap();
}

/// A new mode in a container copies the library to the upper layer. Its bytes
/// are the same, so the hooks count what they counted before.
#[test]
fn a_new_mode_on_an_overlay_leaves_the_hooks_where_they_are() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    let key = engine.publish.modules[0].scanned.key;
    put_on_an_overlay(&mut engine);
    engine.loader.pending_loader_arm_scans.clear();
    for mode in [0o700, 0o750] {
        std::fs::set_permissions(&library, std::fs::Permissions::from_mode(mode)).unwrap();
        for _ in 0..20 {
            assert_eq!(check_and_pass(&mut engine, &mut session), Ok(false));
            assert_eq!(active_slots(&engine), old);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!engine.owes_a_look(), "no pass is made for it");
    }
    assert_eq!(engine.rewritten_files.next_reading(key), None);
    let deadline = crate::clock::now() + std::time::Duration::from_secs(5);
    assert_eq!(engine.check_files_at_end(deadline), Ok(false));
    for row in [crate::report_reasons::REWRITTEN_FILE_REASON, crate::report_reasons::UNREAD_FILE_REASON] {
        assert!(!has_row(&engine, row), "{row}");
    }
}

/// Other bytes are other bytes there, too, also when a scan sees them first.
#[test]
fn a_rewrite_on_an_overlay_is_counted_again() {
    for scan_first in [false, true] {
        let (_fixture, mut engine, mut session, _scope, old) =
            two_processes_with_one_hooked_file();
        put_on_an_overlay(&mut engine);
        append_to(&engine.inputs.module_hints[0].clone());
        if scan_first {
            let pid = engine.view_table.views[0].pid();
            assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
        } else {
            assert_eq!(engine.publish.pinned().check_unchanged(), Ok(false));
        }
        wait_until(&mut engine, &mut session, |engine| {
            let now = active_slots(engine);
            !now.is_empty() && now.is_disjoint(&old)
        });
        assert!(has_row(&engine, crate::report_reasons::REWRITTEN_FILE_REASON));
    }
}

/// Metadata and size say nothing there: other bytes of the same size are seen
/// when the file was read again.
#[test]
fn other_bytes_of_the_same_size_on_an_overlay_take_the_hooks_off() {
    let (_fixture, mut engine, mut session, _scope, _old) = two_processes_with_one_hooked_file();
    put_on_an_overlay(&mut engine);
    overwrite_a_byte(&engine.inputs.module_hints[0].clone());
    let start = std::time::Instant::now();
    while !active_slots(&engine).is_empty() {
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        let _ = check_and_pass(&mut engine, &mut session);
    }
}

/// The offsets of the old bytes say nothing about the new ones, so the old
/// hooks go in the pass that sees the change. Only the new ones wait.
#[test]
fn the_old_hooks_go_at_once_also_when_the_file_has_to_wait() {
    let (_fixture, mut engine, mut session, _scope, _old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    let key = engine.publish.modules[0].scanned.key;
    for _ in 0..4 {
        wait_until(&mut engine, &mut session, |engine| {
            !active_slots(engine).is_empty()
                && engine.rewritten_files.next_reading(key).is_none()
        });
        append_to(&library);
        assert_eq!(check_and_pass(&mut engine, &mut session), Ok(false));
        assert!(active_slots(&engine).is_empty());
    }
    let next = engine.rewritten_files.next_reading(key).unwrap();
    assert!(next > crate::attach::monotonic_ns().unwrap(), "it waits");
    engine.loader.pending_loader_arm_scans.clear();
    assert!(!engine.owes_a_look(), "nothing is done for it meanwhile");
}

/// The processes that only call functions of the file through the table of
/// another library are read again, too.
#[test]
fn a_file_that_only_has_functions_of_a_table_is_followed_too() {
    let (_fixture, mut engine, mut session, _scope, _old) = two_processes_with_one_hooked_file();
    let key = engine.publish.modules[0].scanned.key;
    // The second process knows the file only by the functions in its table.
    let other = &mut engine.publish.modules[1].scanned;
    assert!(other.tables.iter().flat_map(|table| &table.entries).any(|it| it.object == key));
    other.key.inode += 1;
    let (first, second) = (engine.publish.modules[0].scanned.view, engine.publish.modules[1].scanned.view);
    append_to(&engine.inputs.module_hints[0].clone());
    assert_eq!(check_and_pass(&mut engine, &mut session), Ok(false));
    assert!(active_slots(&engine).is_empty());
    assert_eq!(engine.rewritten_files.users(key), BTreeSet::from([first, second]));
}

/// The kernel keeps a hook, or it cannot be taken off. The file is looked at
/// ever more rarely, and no frame makes a full pass for it.
#[test]
fn hooks_that_never_go_make_no_pass_in_every_frame() {
    let (_fixture, mut engine, mut session, _scope, _old) = two_processes_with_one_hooked_file();
    let key = engine.publish.modules[0].scanned.key;
    session.detached_hooks_linger = true;
    append_to(&engine.inputs.module_hints[0].clone());
    assert_eq!(check_and_pass(&mut engine, &mut session), Ok(false));
    let mut waits = BTreeSet::new();
    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(2) {
        apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        waits.extend(engine.rewritten_files.next_reading(key));
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!((4..=9).contains(&waits.len()), "{}", waits.len());
    engine.loader.pending_loader_arm_scans.clear();
    assert!(!engine.owes_a_look());
}

/// With `--module-only` nothing is scanned: the old hooks go at once, the
/// report says so, and the file is left to the passes that ask again for
/// listed files without hooks (none is listed by path here).
#[test]
fn with_module_only_a_rewritten_file_loses_its_old_hooks() {
    let (_fixture, mut engine, mut session, _scope, _old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    engine.inputs.module_only = vec![library.clone()];
    engine.loader.pending_loader_arm_scans.clear();
    let key = engine.publish.modules[0].scanned.key;
    append_to(&library);
    assert_eq!(check_and_pass(&mut engine, &mut session), Ok(false));
    assert!(active_slots(&engine).is_empty());
    assert!(engine.refresh_queue.is_empty());
    assert!(has_row(&engine, crate::report_reasons::REWRITTEN_FILE_REASON));
    assert!(has_row(&engine, crate::report_reasons::REWRITTEN_FILE_LEFT_REASON));
    wait_until(&mut engine, &mut session, |engine| {
        engine.rewritten_files.next_reading(key).is_none()
    });
    // Nothing more is done in the passes after it.
    assert!(!engine.owes_a_look());
    let plan = engine.publish.pinned.revision();
    for _ in 0..3 {
        let outcome = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert!(!outcome.changed);
        assert!(engine.publish.pinned.rewritten().is_empty());
        assert_eq!(engine.publish.pinned.revision(), plan);
    }
}

/// Nobody knows its bytes any more: the hooks stay, and the report says what
/// they may have counted.
#[test]
fn a_file_that_nobody_can_read_again_keeps_its_hooks_and_gets_a_row() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
    let library = engine.inputs.module_hints[0].clone();
    crate::discovery::identity::let_files_be_unreadable_for_test(&mut engine.publish.pinned);
    std::fs::set_permissions(&library, std::fs::Permissions::from_mode(0o700)).unwrap();
    let start = std::time::Instant::now();
    while !has_row(&engine, crate::report_reasons::UNREAD_FILE_REASON) {
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        let _ = check_and_pass(&mut engine, &mut session);
    }
    assert_eq!(active_slots(&engine), old);
    assert!(!has_row(&engine, crate::report_reasons::REWRITTEN_FILE_REASON));
}

/// The library was first read half-written, without a function table. When its
/// later bytes have one, nothing is missing any more, but a second file at the
/// same path, in another container, still has none.
#[test]
fn a_file_that_was_first_read_half_written_leaves_no_gap_when_it_is_complete() {
    for second_file in [false, true] {
        let (_fixture, mut engine, mut session, _scope, old) = two_processes_with_one_hooked_file();
        let library = engine.inputs.module_hints[0].clone();
        let known = &mut engine.publish.capture_facts.history.modules;
        assert_eq!(known.len(), 1);
        let half = known.values_mut().next().unwrap();
        half.tables.clear();
        let gap = Skipped {
            reason: crate::discovery::scan::no_table_found_reason(&half.path, false),
            subject: half.path.clone(),
        };
        if second_file {
            let mut other = half.clone();
            other.id = plan::ModuleId(77);
            other.ino += 1;
            known.insert(other.id, other);
        }
        engine.publish.counters.object_skips.push(gap.clone());
        engine.publish.fold_skips();
        assert!(engine.publish.plan.skipped.contains(&gap));

        append_to(&library);
        let pid = engine.view_table.views[0].pid();
        assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
        wait_until(&mut engine, &mut session, |engine| {
            let now = active_slots(engine);
            !now.is_empty() && now.is_disjoint(&old)
        });
        engine.publish.fold_skips();
        assert_eq!(engine.publish.plan.skipped.contains(&gap), second_file);
    }
}

/// A named library was not mapped at the start, then it was, with a table. That
/// answer stays when the file is rewritten and its program ends before a scan.
#[test]
fn a_named_library_that_was_hooked_is_not_called_unmapped_after_a_rewrite() {
    let (_fixture, mut engine, _session, _scope, _old) = two_processes_with_one_hooked_file();
    let known = &engine.publish.capture_facts.history.modules;
    let gap = Skipped {
        reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.into(),
        subject: known.values().next().unwrap().path.clone(),
    };
    let ids: BTreeSet<_> = known.keys().copied().collect();
    engine.publish.counters.object_skips.push(gap.clone());
    engine.publish.plan.modules.clear();
    engine.publish.note_replaced(ids);
    engine.publish.fold_skips();
    assert!(!engine.publish.plan.skipped.contains(&gap));
}
