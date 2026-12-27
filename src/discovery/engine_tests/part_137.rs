
/// A pending (uncommitted, non-trial) rejection refuses the hold: the
/// stalled-pipeline shape, where rejections never commit but stay
/// queued in the engine's pending rejected-key set.
#[test]
fn member_stop_pending_rejection_refuses_the_hold() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the staging lands"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    assert!(!engine.publish.pinned.rejects(staged_key), "nothing committed");
    engine.retire.pending_rejected_keys.insert(staged_key);
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        !engine.member_stops_held(),
        "a pending rejection refuses the hold"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        files_the_first_use_row(&engine),
        "the refused hold files the first-use row"
    );
}

/// Two staged identities sharing one maps key both refuse when the
/// key rejects: the alias shape (btrfs subvolume clones share the
/// maps key while `st_dev` differs). Two real held mappers with real
/// stagings; only the key-sharing is seeded, through the recorder.
#[test]
fn member_stop_shared_staging_key_refuses_both_holds() {
    let (fixture1, _view1, _module1, _pins1) = loaded_seed_provider();
    let pid1 = fixture1.child.id();
    let library1 = fixture1._dir.path().join("seed-provider.so");
    let (fixture2, _view2, _module2, _pins2) = loaded_seed_provider();
    let pid2 = fixture2.child.id();
    let library2 = fixture2._dir.path().join("seed-provider.so");
    stop_member_for_test(pid1);
    stop_member_for_test(pid2);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(
        pid1,
        member_stop_row(pid1, &library1, member_exec_key_for_test(pid1, &library1)),
    );
    io.rows.insert(
        pid2,
        member_stop_row(pid2, &library2, member_exec_key_for_test(pid2, &library2)),
    );
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds both mappers");
    assert_eq!(
        engine.member_stop_stats_for_test().provider_holds,
        2,
        "two holds, one per mapper"
    );
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        2,
        "both providers stage"
    );
    let file1 = std::fs::File::open(&library1).unwrap();
    let id1 = crate::fanotify::file_generation(&file1).unwrap();
    let file2 = std::fs::File::open(&library2).unwrap();
    let id2 = crate::fanotify::file_generation(&file2).unwrap();
    assert_ne!(id1, id2, "two staged identities");
    // Only the alias is seeded: both identities stage under one key.
    let shared = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    engine.member_stops.note_staged_key(id1.numbers().into(), shared);
    engine.member_stops.note_staged_key(id2.numbers().into(), shared);
    engine.retire.pending_rejected_keys.insert(shared);
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        !engine.member_stops_held(),
        "the shared rejection refuses both holds"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 2, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(
        files_the_first_use_row(&engine),
        "the refused holds file the first-use row"
    );
}

/// The watchdog gone, the observer alone must not keep anyone stopped:
/// the next pass deactivates (and detaches) the stops and resumes every
/// held and pending member, and later passes resume any row that is
/// still found.
#[test]
fn member_stop_watchdog_loss_releases_every_member() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.member_stops_held(),
        "held: {:?}",
        engine.member_stop_stats_for_test()
    );
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(io.deactivated, "no new stops");
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid), "the held member runs again");
    assert!(
        files_the_first_use_row(&engine),
        "the held provider mapper resumed unattached: the gap is named"
    );
    assert_eq!(engine.member_stop_stats_for_test().lost_guard_resumes, 1);
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    engine.service_member_stops(&mut io, &mut session, Some(30));
    assert!(
        !io.rows.contains_key(&pid),
        "a row that appears after the loss is still resumed"
    );
}

/// After the watchdog loss the hook is detached, so any row still found
/// (an invocation that passed the active check before the detach) is
/// owed a resume: every later pass drains the whole table.
#[test]
fn member_stop_row_after_watchdog_loss_is_resumed() {
    let mut io = ScriptedMemberStops {
        guard_lost: true,
        ..Default::default()
    };
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(io.deactivated);
    let (_child, pid, stop_ns) = stopped_member_with_row(&mut io);
    engine.service_member_stops(&mut io, &mut session, Some(stop_ns + 1_000_000));
    assert!(member_resumed_for_test(pid), "the late member runs again");
    assert!(!io.rows.contains_key(&pid), "its row is withdrawn");
    assert!(files_the_first_use_row(&engine), "its file is unproven");
}

/// Capture end after a lost watchdog: a stopped member whose run-tree
/// membership cannot be read still resumes, through the start-time
/// guarded forced resume (nothing else would bound it: no watchdog and
/// no further stops), and files the first-use row.
#[test]
fn member_stop_release_after_watchdog_loss_resumes_an_unreadable_member() {
    let mut io = ScriptedMemberStops {
        guard_lost: true,
        ..Default::default()
    };
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(io.deactivated);
    let (_child, pid, _stop_ns) = stopped_member_with_row(&mut io);
    io.membership_errors.insert(pid);
    engine.release_member_stops(&mut io);
    assert!(
        member_resumed_for_test(pid),
        "an unreadable member is not left stopped"
    );
    assert!(!io.rows.contains_key(&pid), "its row is withdrawn");
    assert!(files_the_first_use_row(&engine));
}

/// Twin: capture end after a lost watchdog with a member that cannot be
/// pinned (descriptor or `/proc` pressure): it still resumes, through
/// the start-time guarded forced resume, and files the first-use row.
#[test]
fn member_stop_release_after_watchdog_loss_resumes_an_unpinnable_member() {
    let mut io = ScriptedMemberStops {
        guard_lost: true,
        ..Default::default()
    };
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(io.deactivated);
    let (_child, pid, _stop_ns) = stopped_member_with_row(&mut io);
    engine.member_stops.pin_fail.insert(pid);
    engine.release_member_stops(&mut io);
    assert!(
        member_resumed_for_test(pid),
        "an unpinnable member is not left stopped"
    );
    assert!(!io.rows.contains_key(&pid), "its row is withdrawn");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.forced_resumes, 1, "{stats:?}");
    assert!(files_the_first_use_row(&engine));
}

/// A held provider mapper that exits before its provider attaches must
/// not clear the provider: the next mapper is then stopped and held (or
/// files the row), instead of running unprotected with no row.
#[test]
fn member_stop_departed_unattached_hold_keeps_the_provider_uncleared() {
    let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.member_stops_held(),
        "held: {:?}",
        engine.member_stop_stats_for_test()
    );
    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(!engine.member_stops_held());
    assert_eq!(engine.member_stop_stats_for_test().departed, 1);
    assert!(
        !io.cleared.contains(&key),
        "the unattached provider still stops its next mapper"
    );
}

/// The same at a watchdog loss: a departed hold leaves its unattached
/// provider uncleared.
#[test]
fn member_stop_watchdog_loss_keeps_a_departed_holds_provider_uncleared() {
    let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.member_stops_held(),
        "held: {:?}",
        engine.member_stop_stats_for_test()
    );
    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert_eq!(engine.member_stop_stats_for_test().departed, 1);
    assert!(!io.cleared.contains(&key));
}

/// Stops the kernel refused (table full, signal refused, identity
/// unread) let a member run unprotected: each release files the named
/// first-use row; stops the kernel made are no gap.
#[test]
fn member_stop_kernel_refusals_file_the_first_use_row_at_release() {
    let mut io = ScriptedMemberStops {
        counters: [3, 1, 0, 0],
        ..Default::default()
    };
    let mut engine = member_stop_engine();
    engine.release_member_stops(&mut io);
    assert!(files_the_first_use_row(&engine), "a full table is a gap");
    let mut quiet = ScriptedMemberStops {
        counters: [3, 0, 0, 0],
        ..Default::default()
    };
    let mut engine = member_stop_engine();
    engine.release_member_stops(&mut quiet);
    assert!(!files_the_first_use_row(&engine), "made stops are no gap");
    let mut lost = ScriptedMemberStops {
        counters: [0, 0, 0, 2],
        guard_lost: true,
        ..Default::default()
    };
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut lost, &mut session, Some(10));
    assert!(files_the_first_use_row(&engine), "the loss release too");
}

/// A stopped member's file on a FUSE mount is never opened (its server
/// may be another stopped member): the member resumes at once and the
/// named first-use gap is filed.
#[test]
fn member_stop_never_proves_a_fuse_backed_file() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    let exe = wait_sleep_exec_row(pid);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &exe);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &exe, key));
    let mut engine = member_stop_engine();
    engine.member_stops.fuse_devs = Some(BTreeSet::from([key.dev]));
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert!(!io.rows.contains_key(&pid));
    assert_eq!(engine.member_stop_stats_for_test().fuse_resumes, 1);
    assert!(files_the_first_use_row(&engine), "the gap is named");
}

/// A row whose process is gone (and so cannot be pinned) is withdrawn
/// at release: a normal finish leaves nothing for the watchdog to sweep.
#[test]
fn member_stop_release_withdraws_a_gone_members_row() {
    let mut gone = std::process::Command::new("true").spawn().unwrap();
    let pid = gone.id();
    let _ = gone.wait();
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(
        pid,
        p11scope_ebpf_common::MemberStop {
            file: p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 },
            hook_ts_ns: 1,
            vm_start: 0x1000,
            vm_end: 0x2000,
        },
    );
    let mut engine = member_stop_engine();
    engine.release_member_stops(&mut io);
    assert!(
        !io.rows.contains_key(&pid),
        "the gone member's row is withdrawn"
    );
}

/// An unknown stop instant proves nothing: doubt resumes a stopped
/// member moved out of the tree rather than leaving it stopped.
#[test]
fn member_stop_unknown_stop_instant_is_doubt() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    wait_sleep_child_settled(pid);
    stop_member_for_test(pid);
    let pin = crate::process::PidPin::open(pid).unwrap();
    assert!(super::stopped_member_moved_out(&pin, 0));
}

/// Twin: without a service pass the stopped member stays stopped (the
/// resume above is the service's, not the fixture's).
#[test]
fn member_stop_member_stays_stopped_without_a_service_pass() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    // Settle the exec before stopping: SIGSTOP freezes the child wherever
    // it lands, and the exe link alone is not readiness.
    wait_sleep_child_settled(pid);
    stop_member_for_test(pid);
    std::thread::sleep(std::time::Duration::from_millis(50));
    let states = crate::discovery::pause::read_task_states(pid).unwrap();
    assert!(states.values().all(|state| *state == b'T'));
}

/// A member stopped with a provider mapped stays stopped while the
/// provider stages (no first-use row: its first call has not run), and
/// resumes once the staging is attached; the provider file is cleared
/// only then.
#[test]
fn member_stop_holds_a_provider_mapper_until_its_staging_attaches() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    // A pause-owned batch defers the event-driven apply: the staging
    // stays unattached until the batch ends.
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the provider stages"
    );
    assert!(
        engine.member_stops_held(),
        "the provider mapper is held: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert!(
        !io.cleared.contains(&key),
        "the provider is not cleared before its attach"
    );
    assert!(io.withdrawn.is_empty(), "the row stays while held");
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public
            .iter()
            .all(|skip| skip.name != "learned provider file"),
        "a held first mapper owes no first-use row: {public:?}"
    );
    let states = crate::discovery::pause::read_task_states(pid).unwrap();
    assert!(
        states.values().all(|state| *state == b'T'),
        "still stopped while unattached"
    );
    // The batch ends: the next pass applies the staging and resumes.
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(!engine.learn.learned_unapplied, "the staging applied");
    assert!(!engine.member_stops_held());
    assert!(
        io.cleared.contains(&key),
        "the attached provider is cleared"
    );
    assert_eq!(io.withdrawn, vec![pid]);
    assert!(
        member_resumed_for_test(pid),
        "the member resumes after the attach"
    );
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
    assert_eq!(engine.member_stop_stats_for_test().timed_out, 0);
    // End state: the stop-staged suppression held through the resume
    // and the withdraw — a held-then-attached first mapper owes no
    // first-use row at any point.
    assert!(
        !files_the_first_use_row(&engine),
        "no first-use row after an attached hold: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: a second mapper of a stop-staged-but-unattached provider is
/// held too, never resumed unprotected. The staging is shared (one
/// pending file), the hold is per member, and no first-use row is owed
/// while either is held; both resume attached once the staging lands.
#[test]
fn member_stop_holds_a_second_mapper_of_a_stop_staged_provider() {
    let (mut fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let peer = fixture.spawn_peer();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    stop_member_for_test(peer);
    let key = member_exec_key_for_test(pid, &library);
    assert_eq!(
        member_exec_key_for_test(peer, &library),
        key,
        "both members map the same provider file"
    );
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    io.rows.insert(peer, member_stop_row(peer, &library, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "one shared staging for both mappers"
    );
    assert_eq!(
        engine.member_stop_stats_for_test().provider_holds,
        2,
        "both mappers held: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert!(
        !files_the_first_use_row(&engine),
        "no row while either mapper is held"
    );
    // The batch ends: the staging applies once and both resume attached.
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(!engine.learn.learned_unapplied, "the staging applied");
    assert!(!engine.member_stops_held());
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 2);
    assert_eq!(engine.member_stop_stats_for_test().timed_out, 0);
    assert!(member_resumed_for_test(pid));
    assert!(member_resumed_for_test(peer));
    assert!(
        !files_the_first_use_row(&engine),
        "no first-use row after attached holds: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: one service pass takes the 64 oldest stops (the production
/// intake cap) and leaves the rest stopped with their rows for the
/// next pass, oldest first. Departed tgids stand in for stopped
/// members here: no signals, no maps reads, only the intake bound.
#[test]
fn member_stop_intake_takes_64_oldest_per_pass() {
    let mut io = ScriptedMemberStops::default();
    for n in 0..65u32 {
        let tgid = 4_200_000_000 + n;
        io.rows.insert(
            tgid,
            p11scope_ebpf_common::MemberStop {
                file: p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 },
                hook_ts_ns: u64::from(n + 1),
                vm_start: 0x1000,
                vm_end: 0x2000,
            },
        );
    }
    let mut engine = member_stop_engine();
    assert!(
        engine.member_stops.intake_cap.is_none(),
        "the twin pins the production intake cap, not an override"
    );
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(1_000));
    assert_eq!(io.withdrawn.len(), 64);
    assert_eq!(io.rows.len(), 1);
    assert!(
        io.rows.contains_key(&4_200_000_064),
        "the newest stop waits for the next pass: {:?}",
        io.rows.keys()
    );
    assert_eq!(engine.member_stop_stats_for_test().stopped, 64);
    assert_eq!(engine.member_stop_stats_for_test().departed, 64);
    engine.service_member_stops(&mut io, &mut session, Some(2_000));
    assert!(io.rows.is_empty());
    assert_eq!(io.withdrawn.len(), 65);
    assert_eq!(engine.member_stop_stats_for_test().stopped, 65);
    assert_eq!(engine.member_stop_stats_for_test().departed, 65);
}

/// Twin: an apply whose target preflight refused attached nothing, so
/// the staging stays unapplied and the provider mapper stays held (it
/// must not resume as attached with its first calls unobserved).
#[test]
fn member_stop_keeps_holding_when_the_staging_apply_preflight_refuses() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::refusing_preflight();
    session.stamp_attached_slots = Some(5);
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert!(
        engine.learn.learned_unapplied,
        "a refused preflight applied nothing"
    );
    assert!(
        engine.member_stops_held(),
        "the provider mapper stays held: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert!(!io.cleared.contains(&key), "the provider is not cleared");
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 0);
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "still held on the next pass: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 0);
}

/// Twin: a candidate accepted with additions blocked (its attach
/// mutation never ran) did not consume the learned staging: the latch
/// stays set, so a lost watchdog still marks the stop-staged provider
/// unattached.
#[test]
fn member_stop_staging_stays_unapplied_after_an_accept_without_additions() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert!(
        engine.member_stops_held(),
        "held: {:?}",
        engine.member_stop_stats_for_test()
    );
    engine.owned_run.pause_owned_batch = false;
    let candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine.publish.modules.iter().map(|m| m.scanned.clone()).collect(),
            vec![],
        )
        .unwrap();
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut false, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert!(
        engine.learn.learned_unapplied,
        "an accept that attached nothing leaves the staging unapplied"
    );
}

/// Twin: in counter mode a refused bank growth still ran the attach
/// call, so the accepted candidate consumed the learned staging and the
/// latch clears (it would otherwise rebuild a whole-scope candidate every
/// tick). The provider never attached: the hold stays per file, and a
/// watchdog loss still files the first-use row.
#[test]
fn member_stop_counter_refusal_clears_the_latch_and_still_files_the_row() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    session.capture_policy = Some(CapturePolicy::Counter(CounterMode::Counts));
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert!(engine.learn.learned_unapplied, "the staging waits for the batch");
    engine.owned_run.pause_owned_batch = false;
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        !session.staged_counter_calls.is_empty(),
        "the apply ran the counter growth"
    );
    assert!(
        !engine.learn.learned_unapplied,
        "an accepted apply whose attach call ran consumed the staging"
    );
    assert!(
        engine.member_stops_held(),
        "the refused provider is not attached: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 0);
    io.guard_lost = true;
    engine.service_member_stops(&mut io, &mut session, Some(30));
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid));
    assert!(
        files_the_first_use_row(&engine),
        "the unattached provider's gap is named"
    );
}

/// Twin: an accepted apply whose session reports no attach-complete
/// stamp for the provider's slots is no attach: the hold keeps waiting
/// for real stamps, and at the bound it files the first-use row.
#[test]
fn member_stop_counts_a_provider_attached_only_from_real_attach_stamps() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert!(
        engine.member_stops_held(),
        "no attach stamp, no attached resume: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 0);
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(10 + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(!engine.member_stops_held(), "the bound ends the hold");
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 0);
    assert!(
        files_the_first_use_row(&engine),
        "an unattached resume files the first-use row"
    );
    assert!(member_resumed_for_test(pid));
}

/// Twin: attach stamps without a live link (a stamp outlives a detach)
/// are no attach: the hold keeps waiting.
#[test]
fn member_stop_counts_a_provider_attached_only_with_a_live_link() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.member_stops_held(),
        "no stamp, still held: {:?}",
        engine.member_stop_stats_for_test()
    );
    let active: Vec<u32> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index))
        .map(|slot| slot.index)
        .collect();
    assert!(!active.is_empty(), "the staging attached slots");
    for slot in active {
        session.scripted_stamps.insert(slot, 5);
    }
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(
        engine.member_stops_held(),
        "stamped but unlinked slots are not attached: {:?}",
        engine.member_stop_stats_for_test()
    );
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 0);
}

/// Twin: a provider staging that never attaches resumes the member at
/// the hold bound and files the named first-use row (never silent,
/// never a wedged member).
#[test]
fn member_stop_resumes_at_the_bound_and_files_the_first_use_row() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.owned_run.pause_owned_batch = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.member_stops_held(),
        "held: {:?}",
        engine.member_stop_stats_for_test()
    );
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(10 + super::member_stop::MEMBER_STOP_HOLD_NS / 2),
    );
    assert!(
        engine.member_stops_held(),
        "inside the bound the hold stays: {:?}",
        engine.member_stop_stats_for_test()
    );
    engine.service_member_stops(
        &mut io,
        &mut session,
        Some(10 + super::member_stop::MEMBER_STOP_HOLD_NS),
    );
    assert!(!engine.member_stops_held());
    assert!(member_resumed_for_test(pid), "the bound resumes the member");
    assert_eq!(engine.member_stop_stats_for_test().timed_out, 1);
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == "learned provider file"
                && skip.reason
                    == "a provider file was learned after its first use; \
                         its earlier calls were not observed"
        }),
        "an unattached resume files the first-use row: {public:?}"
    );
}

/// Capture end resumes every held member and every untaken row, after
/// switching new stops off.
#[test]
fn member_stop_release_resumes_held_and_untaken_members() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let other = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let other_pid = other.pid();
    wait_sleep_child_settled(other_pid);
    stop_member_for_test(other_pid);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.member_stops_held(),
        "held: {:?}",
        engine.member_stop_stats_for_test()
    );
    // A row the service never took (it arrived after the last pass).
    io.rows
        .insert(other_pid, member_stop_row(pid, &library, key));
    engine.release_member_stops(&mut io);
    assert!(io.deactivated, "new stops switch off first");
    assert!(!engine.member_stops_held());
    assert!(io.rows.is_empty(), "every row is withdrawn");
    assert!(member_resumed_for_test(pid));
    assert!(member_resumed_for_test(other_pid));
}

/// When the event-driven apply can run, a provider mapper's whole hold
/// is one pass: staged, attached and resumed before the next tick.
#[test]
fn member_stop_attaches_and_resumes_a_provider_mapper_in_one_pass() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert!(!engine.learn.learned_unapplied, "the staging applied in the pass");
    assert!(!engine.member_stops_held());
    assert!(io.cleared.contains(&key));
    assert!(member_resumed_for_test(pid));
    assert_eq!(engine.member_stop_stats_for_test().attached_resumes, 1);
}

/// One watch member in a scratch run cgroup beside the test process,
/// for the cadence and exec twins below.
fn watch_engine_with_member(member: u32) -> (tempfile::TempDir, Engine) {
    let dir = tempfile::tempdir().expect("watch cgroup dir");
    let me = std::process::id();
    std::fs::write(dir.path().join("cgroup.procs"), format!("{me}\n{member}\n"))
        .expect("write cgroup.procs");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: dir.path().into(),
        dir: Arc::new(File::open(dir.path()).expect("open watch dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.owned_watch.owned_watch_run_budget_ns = u64::MAX;
    (dir, engine)
}
