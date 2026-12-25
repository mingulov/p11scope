
/// A staged hold whose key is never rejected stays held: rejection alone
/// refuses, never the staging itself.
#[test]
fn member_stop_staged_unrejected_hold_stays_held() {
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
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        engine.member_stops_held(),
        "no rejection: the hold waits for its attach"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert_eq!(stats.attached_resumes, 0, "{stats:?}");
}

/// Every reachable learned-staging refusal records the hold refusal for
/// its identity, so a hold on it ends refused (never at the bound): the
/// per-capture cap, the replaced-file refusal, and the terminal pin
/// refusal (driven here through an unidentifiable file). The whole-budget
/// refusal needs 512+ pinned objects and stays a named residual.
#[test]
fn learned_staging_refusals_record_the_hold_refusal() {
    let mut engine = member_stop_engine();
    // One file per site: each refusal settles its identity, so sharing
    // a file would let an earlier site mask a later one.
    let dir = tempfile::tempdir().unwrap();
    let bogus = dir.path().join("libbogus-cap.so");
    std::fs::write(&bogus, b"not an ELF provider at all").unwrap();
    // The per-capture cap site.
    let file = std::fs::File::open(&bogus).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    engine.refuse_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        stamp,
        display_path: bogus.to_string_lossy().into_owned(),
        loader_exe: None,
        loader_unknown_reason: None,
        loader_pid: None,
        run_learned: false,
        proving_retained: false,
    });
    assert!(
        engine.hold_refused_for_test(stamp),
        "the cap refusal records the hold refusal"
    );
    // The replaced-file site.
    let bogus = dir.path().join("libbogus-gone.so");
    std::fs::write(&bogus, b"not an ELF provider at all").unwrap();
    let file = std::fs::File::open(&bogus).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    engine.refuse_learned_gone_file(stamp, "libbogus-gone.so");
    assert!(
        engine.hold_refused_for_test(stamp),
        "the replaced-file refusal records the hold refusal"
    );
    // The terminal pin refusal, through the real staging path: an
    // unidentifiable file proves nothing and files at once.
    let bogus = dir.path().join("libbogus-terminal.so");
    std::fs::write(&bogus, b"not an ELF provider at all").unwrap();
    let file = std::fs::File::open(&bogus).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: bogus.to_string_lossy().into_owned(),
            loader_exe: None,
            loader_unknown_reason: None,
            loader_pid: None,
            run_learned: false,
            proving_retained: false,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "an unidentifiable file never stages"
    );
    assert!(
        engine.hold_refused_for_test(stamp),
        "the terminal refusal records the hold refusal"
    );
}

/// A bind that drops a staged identity's module for its rejected key
/// refuses the hold even when nothing commits: rejections that never
/// reach the committed pins (a dropped candidate) still prove the attach
/// impossible, and the hold must not wait for them.
#[test]
fn member_stop_bind_rejected_key_refuses_the_hold_without_a_commit() {
    let (fixture, _view, module, _pins) = loaded_seed_provider();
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
    assert_eq!(
        module.key, staged_key,
        "the fixture scan names the staged key"
    );
    // Reject in a working copy only: the committed pins stay clean, so
    // only the bind observes the rejection (a dropped candidate).
    let mut working = engine.publish.pinned.clone();
    working.reapply_rejected_keys(&std::collections::BTreeSet::from([staged_key]));
    assert!(working.rejects(staged_key), "the working copy rejects");
    assert!(
        !engine.publish.pinned.rejects(staged_key),
        "committed stays clean: no commit"
    );
    let _candidate = engine.live_candidate_with_pending(
        working,
        vec![module],
        Vec::new(),
        None,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        None,
    );
    assert!(
        engine.retire.pending_rejected_keys.contains(&staged_key),
        "a bind rejection queues the pending key"
    );
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        !engine.member_stops_held(),
        "a bind rejection refuses the hold"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert!(
        files_the_first_use_row(&engine),
        "the refused hold files the first-use row"
    );
}

/// A scan that observes a new generation of a staged file (same bytes,
/// stepped ctime) supersedes the staged pin in the working copy: the key
/// stays routable (no rejection), the bind harvests the supersede into
/// the pending set, and the hold on the stale generation ends refused
/// before its bound with the first-use row — while the fresh generation
/// races on toward attach.
#[test]
fn member_stop_superseded_staging_key_refuses_the_hold() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    // Generation 1.
    touch_for_test(&library, 1_000_000);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    // The drain stages generation 1 through the real path.
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "generation 1 stages"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    // Generation 2: metadata only (bytes identical, ctime stepped). The
    // scan's fresh observation of it absorbs into a working copy only
    // (a dropped candidate): committed stays clean.
    touch_for_test(&library, 2_000_000);
    let mut budget = CaptureWorkBudget::default();
    let (scan2, _scan_skips) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    assert_eq!(scan2.pinned().count(), 1, "the scan observes generation 2");
    // Non-vacuity: the fresh scan pins are innocent on their own — the
    // working copy rejects (today) only through the conflict below.
    let mut probe = PinnedObjects::empty();
    let probe_skips = probe.absorb(scan2.clone());
    assert!(
        probe_skips.is_empty(),
        "fresh scan pins file clean: {probe_skips:?}"
    );
    assert!(!probe.rejects(staged_key), "fresh scan pins reject nothing");
    let mut working = engine.publish.pinned.clone();
    let absorbed = working.absorb(scan2);
    assert!(
        !working.rejects(staged_key),
        "a touched file is not a collision"
    );
    assert!(working.supersedes(staged_key), "the rotation is recorded");
    assert!(absorbed.is_empty(), "supersede files no skip: {absorbed:?}");
    assert!(
        working.sweep_match_keys().contains_key(&staged_key),
        "the key routes the fresh pin"
    );
    assert!(
        !engine.publish.pinned.rejects(staged_key),
        "committed stays clean: no commit"
    );
    assert!(
        !engine.publish.pinned.supersedes(staged_key),
        "committed stays clean: no commit"
    );
    let _candidate = engine.live_candidate_with_pending(
        working,
        vec![module],
        Vec::new(),
        None,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        None,
    );
    assert!(
        engine.retire.pending_superseded_keys.contains(&staged_key),
        "the bind harvests the supersede"
    );
    // Resolve BEFORE the bound (10 ms after an intake at ~0).
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    assert!(
        !engine.member_stops_held(),
        "a superseded staging key refuses the hold"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert!(
        files_the_first_use_row(&engine),
        "the refused hold files the first-use row"
    );
}

/// A hold whose staged key superseded still attaches once its provider
/// is really attached (stamps plus live links): the supersede refusal
/// yields to a proven attach instead of ending refused forever. The
/// unattached direction still refuses (the superseded and committed
/// twins beside this one).
#[test]
fn member_stop_superseded_key_attaches_once_proven() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    // Generation 1.
    touch_for_test(&library, 1_000_000);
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
        "generation 1 stages"
    );
    assert!(engine.member_stops_held(), "intake holds the mapper");
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    // Generation 2 supersedes in a working copy only (a dropped
    // candidate): the rotation is recorded, nothing commits.
    touch_for_test(&library, 2_000_000);
    let mut budget = CaptureWorkBudget::default();
    let (scan2, _scan_skips) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    assert_eq!(scan2.pinned().count(), 1, "the scan observes generation 2");
    let mut working = engine.publish.pinned.clone();
    let absorbed = working.absorb(scan2);
    assert!(
        !working.rejects(staged_key),
        "a touched file is not a collision"
    );
    assert!(working.supersedes(staged_key), "the rotation is recorded");
    assert!(absorbed.is_empty(), "supersede files no skip: {absorbed:?}");
    let _candidate = engine.live_candidate_with_pending(
        working,
        vec![module],
        Vec::new(),
        None,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        None,
    );
    assert!(
        engine.retire.pending_superseded_keys.contains(&staged_key),
        "the bind harvests the supersede"
    );
    // The batch ends: apply the staging directly (a service pass would
    // resolve the hold first) and stamp it attached — the supersede
    // must not override the proven attach.
    engine.owned_run.pause_owned_batch = false;
    engine.apply_learned_staging(&mut session);
    assert!(!engine.learn.learned_unapplied, "the staging applied");
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(!engine.member_stops_held(), "the hold resolves");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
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
        "an attached hold files no first-use row: {public:?}"
    );
}

/// The superseded refusal is judged per provider identity: a hold whose
/// superseded provider is really attached never ends refused because a
/// learned retry of that identity is still queued (common under churn).
/// The queued retry only keeps the hold waiting; once it drains, the
/// hold ends attached.
#[test]
fn member_stop_superseded_attached_provider_with_queued_retry_never_refuses() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    touch_for_test(&library, 1_000_000);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    touch_for_test(&library, 2_000_000);
    let mut budget = CaptureWorkBudget::default();
    let (scan2, _scan_skips) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    let mut working = engine.publish.pinned.clone();
    assert!(working.absorb(scan2).is_empty());
    assert!(working.supersedes(staged_key), "the rotation is recorded");
    let _candidate = engine.live_candidate_with_pending(
        working,
        vec![module],
        Vec::new(),
        None,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        None,
    );
    assert!(engine.retire.pending_superseded_keys.contains(&staged_key));
    engine.owned_run.pause_owned_batch = false;
    engine.apply_learned_staging(&mut session);
    assert!(!engine.learn.learned_unapplied, "the staging applied");
    // A learned retry of the same identity is still queued.
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    engine
        .learn.pending_learned
        .push(crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            loader_exe: None,
            loader_unknown_reason: Some("test"),
            loader_pid: None,
            run_learned: false,
            proving_retained: false,
        });
    engine.service_member_stops(&mut io, &mut session, Some(20));
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(
        stats.refused_resumes, 0,
        "an attached superseded provider never refuses: {stats:?}"
    );
    assert!(
        engine.member_stops_held(),
        "the queued retry keeps the hold waiting"
    );
    engine.learn.pending_learned.clear();
    engine.service_member_stops(&mut io, &mut session, Some(30));
    assert!(!engine.member_stops_held(), "the hold resolves");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
}

/// Multi-provider hold: a superseded provider that is really attached
/// never refuses the hold because another, unrelated provider is still
/// unattached; the hold keeps waiting for that provider instead of
/// resuming early with its first calls unobserved. The single-provider
/// healthy twin is `member_stop_superseded_key_attaches_once_proven`.
#[test]
fn member_stop_superseded_attached_provider_waits_for_another_provider() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    touch_for_test(&library, 1_000_000);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    touch_for_test(&library, 2_000_000);
    let mut budget = CaptureWorkBudget::default();
    let (scan2, _scan_skips) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    let mut working = engine.publish.pinned.clone();
    assert!(working.absorb(scan2).is_empty());
    assert!(working.supersedes(staged_key), "the rotation is recorded");
    let _candidate = engine.live_candidate_with_pending(
        working,
        vec![module],
        Vec::new(),
        None,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
        None,
    );
    assert!(engine.retire.pending_superseded_keys.contains(&staged_key));
    engine.owned_run.pause_owned_batch = false;
    engine.apply_learned_staging(&mut session);
    assert!(!engine.learn.learned_unapplied, "the staging applied");
    // An unrelated second provider: never staged, no slots.
    let probe = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&probe).unwrap();
    let other = scopekit_identity::Stamp::joined(stamp.numbers().0, scopekit_identity::file::change::Pin::from_parts(stamp.numbers().1.wrapping_add(0x5eed), 0, (0, 0)));
    assert!(engine.add_held_provider_for_test(pid, other));
    engine.service_member_stops(&mut io, &mut session, Some(20));
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(
        stats.refused_resumes, 0,
        "the attached superseded provider never refuses: {stats:?}"
    );
    assert_eq!(stats.attached_resumes, 0, "{stats:?}");
    assert!(
        engine.member_stops_held(),
        "the hold must wait for the unrelated unattached provider"
    );
}

/// The churn seam end to end (df2401d80's path): a file-changed HIT
/// requeues, the retry stages generation 1, a scan observes generation
/// 2, and the bind keeps the module — across a second rotation the same
/// object id routes (in-place rotation retires nothing). Slot liveness
/// itself is proven by the attaches-once-proven twin.
#[test]
fn member_stop_retry_staged_rotation_keeps_stable_object() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    // Generation 1.
    touch_for_test(&library, 1_000_000);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    let probe = std::fs::File::open(&library).unwrap();
    let identity = crate::fanotify::file_generation(&probe).unwrap();
    // The first prove HITs the race and requeues instead of refusing.
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(engine.member_stops_held(), "intake holds the mapper");
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "the HIT stages nothing yet"
    );
    assert_eq!(
        engine.learn.learned_pin_retries.get(&identity.numbers()).copied(),
        Some(1),
        "the HIT requeues"
    );
    // The retry re-proves the settled file and stages.
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the retry stages generation 1"
    );
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    // Generation 2: the scan's observation supersedes in a working copy
    // and the bind keeps the module with slots for the file.
    touch_for_test(&library, 2_000_000);
    let mut budget = CaptureWorkBudget::default();
    let (scan2, _scan_skips) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    assert_eq!(scan2.pinned().count(), 1, "the scan observes generation 2");
    let mut working = engine.publish.pinned.clone();
    assert!(working.absorb(scan2).is_empty());
    assert!(working.supersedes(staged_key), "the rotation is recorded");
    let candidate = engine
        .live_candidate_with_pending(
            working,
            vec![module.clone()],
            Vec::new(),
            None,
            &std::collections::BTreeSet::new(),
            &std::collections::BTreeSet::new(),
            &std::collections::BTreeSet::new(),
            None,
        )
        .expect("the candidate builds");
    assert!(
        candidate
            .modules
            .iter()
            .any(|bound| bound.scanned.key == staged_key),
        "the rotated module binds"
    );
    let objects: std::collections::BTreeSet<_> = candidate
        .pinned
        .pinned()
        .filter(|pin| pin.key == staged_key)
        .map(|pin| pin.id)
        .collect();
    assert_eq!(objects.len(), 1, "one file, one object");
    assert!(
        candidate
            .plan
            .slots
            .iter()
            .any(|slot| { candidate.plan.is_active(slot.index) && objects.contains(&slot.object) }),
        "generation 2 binds an active slot on the stable object"
    );
    // Generation 3: a second rotation keeps the same slot objects —
    // nothing retires for one touched file.
    touch_for_test(&library, 3_000_000);
    let (scan3, _scan_skips) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    let mut working = candidate.pinned.clone();
    assert!(working.absorb(scan3).is_empty());
    assert!(working.supersedes(staged_key), "the rotation is recorded");
    let candidate = engine
        .live_candidate_with_pending(
            working,
            vec![module],
            Vec::new(),
            None,
            &std::collections::BTreeSet::new(),
            &std::collections::BTreeSet::new(),
            &std::collections::BTreeSet::new(),
            None,
        )
        .expect("the candidate builds");
    assert!(
        candidate
            .modules
            .iter()
            .any(|bound| bound.scanned.key == staged_key),
        "the twice-rotated module binds"
    );
    let objects_after: std::collections::BTreeSet<_> = candidate
        .pinned
        .pinned()
        .filter(|pin| pin.key == staged_key)
        .map(|pin| pin.id)
        .collect();
    assert_eq!(
        objects_after, objects,
        "a second rotation keeps the object id"
    );
    assert!(
        candidate.plan.slots.iter().any(|slot| {
            candidate.plan.is_active(slot.index) && objects_after.contains(&slot.object)
        }),
        "generation 3 keeps an active slot on the stable object"
    );
}

/// The churn freeze end to end: a staged learned pin joins the committed
/// set unattached, the run loop's pin sweep sees the touched file and
/// latches the committed history, and every later candidate clones that
/// history. Without a re-proof the stale staging never attaches; once a
/// scan observation of the same bytes rotates the pin in place, the
/// production identity gate judges the rotated pins as they are now and
/// the staging attaches, the hold resumes attached, and the history stays
/// latched for the report.
#[test]
fn staged_provider_attaches_after_a_latched_sweep_once_a_scan_reproves_it() {
    let (fixture, view, module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    // Generation 1.
    touch_for_test(&library, 1_000_000);
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    let mut engine = member_stop_engine();
    // A pause-owned batch defers the event-driven apply, as a busy tick
    // does: the staging stays unattached while the file moves on.
    engine.owned_run.pause_owned_batch = true;
    let mut session = attaching_session();
    session.preflight_checks_pins = true;
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "generation 1 stages"
    );
    assert!(engine.member_stops_held(), "intake holds the mapper");
    let staged_key = engine
        .inputs.prearm_input
        .as_ref()
        .and_then(|prearm| prearm.inputs.first().map(|input| input.key))
        .expect("staging records its key");
    // Generation 2 lands; the run loop's pin sweep latches the committed
    // history (`check_unchanged` on the committed set, as `run.rs` does).
    touch_for_test(&library, 2_000_000);
    assert_eq!(
        engine.publish.pinned.check_unchanged(),
        Ok(false),
        "the sweep sees the change"
    );
    assert!(
        engine.publish.pinned.provider_changed(),
        "the committed history latches"
    );
    // Control: without a re-proof the stale staging cannot attach.
    engine.owned_run.pause_owned_batch = false;
    engine.apply_learned_staging(&mut session);
    assert!(engine.learn.learned_unapplied, "a stale pin never attaches");
    // A scan observes generation 2 (same bytes) and joins the committed
    // set: the pin rotates in place under the same object id.
    let mut budget = CaptureWorkBudget::default();
    let (scan2, _scan_skips) =
        pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
    assert_eq!(scan2.pinned().count(), 1, "the scan observes generation 2");
    assert!(engine.publish.pinned.absorb(scan2).is_empty());
    assert!(
        engine.publish.pinned.supersedes(staged_key),
        "the rotation is recorded"
    );
    engine.apply_learned_staging(&mut session);
    assert!(!engine.learn.learned_unapplied, "the re-proved staging attaches");
    let staged_objects: std::collections::BTreeSet<_> = engine
        .publish.pinned
        .pinned()
        .filter(|pin| pin.key == staged_key)
        .map(|pin| pin.id)
        .collect();
    assert_eq!(staged_objects.len(), 1, "one file, one object");
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index) && staged_objects.contains(&slot.object)),
        "the plan holds an active slot for the re-proved file"
    );
    assert!(
        engine.publish.pinned.provider_changed(),
        "the history stays latched for the report"
    );
    engine.service_member_stops(&mut io, &mut session, Some(20));
    assert!(!engine.member_stops_held(), "the hold resolves");
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.attached_resumes, 1, "{stats:?}");
    assert_eq!(stats.refused_resumes, 0, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
}

/// Staging a new generation over a committed scan pin (the scan-first
/// order) supersedes in the committed set directly: no candidate runs,
/// so the hold refuses through the committed markers alone.
#[test]
fn member_stop_committed_supersede_refuses_the_hold() {
    let (fixture, _view, _module, pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    let library = fixture._dir.path().join("seed-provider.so");
    let mut engine = member_stop_engine();
    let mut session = ScriptedSession::default();
    // The scan-first order: a scan pin commits before any staging. The
    // committed set is empty (no intake yet), so the scan files clean.
    let scan_key = pins
        .pinned()
        .next()
        .map(|pin| pin.key)
        .expect("scan pins its file");
    let setup_skips = engine.publish.pinned.absorb(pins);
    assert!(
        setup_skips.is_empty(),
        "the scan files clean: {setup_skips:?}"
    );
    assert!(
        engine.publish.pinned.sweep_match_keys().contains_key(&scan_key),
        "the scan routes its pin"
    );
    // Generation 2: metadata only (bytes identical, ctime stepped). No
    // intake ran yet, so the twin drives the real staging path directly
    // for the new generation.
    touch_for_test(&library, 2_000_000);
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        stamp,
        display_path: library.to_string_lossy().into_owned(),
        loader_exe: None,
        loader_unknown_reason: None,
        loader_pid: None,
        run_learned: false,
        proving_retained: false,
    });
    // Scan-covered staging stages silently (no count, no row): the pins
    // still join the committed set, and the staged key is recorded.
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "scan-covered staging counts nothing"
    );
    assert!(
        !engine.publish.pinned.rejects(scan_key),
        "a touched file is not a collision"
    );
    assert!(
        engine.publish.pinned.supersedes(scan_key),
        "the rotation is recorded"
    );
    // In-place rotation keeps the scan entry (and its alias) under the
    // same id with the fresh pin: the key routes and the pin is live.
    assert!(
        engine.publish.pinned.sweep_match_keys().contains_key(&scan_key),
        "the key routes the fresh pin"
    );
    assert_eq!(engine.publish.pinned.pinned().count(), 1, "one generation routes");
    let kept_id = engine.publish.pinned.pinned().next().expect("one pin").id;
    let kept_pin = engine.publish.pinned.pin_for(kept_id).expect("the kept pin");
    let live_pin =
        scopekit_identity::file::change::pin_of(&std::fs::File::open(&library).unwrap()).unwrap();
    assert_eq!(kept_pin, live_pin, "generation 2 is kept");
    assert!(
        engine.retire.pending_superseded_keys.is_empty(),
        "no candidate ran: committed-only"
    );
    // A member stops on the settled file: intake creates the hold
    // without queueing, and the same pass refuses it through the
    // committed markers alone (the rotation predates the stop, so no
    // wait is owed).
    stop_member_for_test(pid);
    let key = member_exec_key_for_test(pid, &library);
    let mut io = ScriptedMemberStops::default();
    io.rows.insert(pid, member_stop_row(pid, &library, key));
    engine.service_member_stops(&mut io, &mut session, Some(10));
    assert!(
        engine.retire.pending_superseded_keys.is_empty(),
        "the apply harvests nothing new"
    );
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(
        stats.provider_holds, 1,
        "intake creates the hold: {stats:?}"
    );
    assert!(
        !engine.member_stops_held(),
        "a committed supersede refuses the hold at once"
    );
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
    assert!(member_resumed_for_test(pid), "the member runs again");
    assert!(
        files_the_first_use_row(&engine),
        "the refused hold files the first-use row"
    );
    // Stability: a later pass changes nothing.
    engine.service_member_stops(&mut io, &mut session, Some(10_000_000));
    let stats = engine.member_stop_stats_for_test();
    assert_eq!(stats.refused_resumes, 1, "{stats:?}");
    assert_eq!(stats.timed_out, 0, "{stats:?}");
}
