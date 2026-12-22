
#[test]
fn scanned_module_copy_is_exact() {
    let (child, engine, _) = engine_with_one_accepted_provider();
    let _accepted = SystemScopeChildGuard::new(child.into_inner());
    let mut source = engine.publish.modules[0].scanned.clone();
    source
        .exports
        .extend(["extra-a".to_string(), "extra-b".to_string()]);
    if source.interfaces.is_empty() {
        source.interfaces.push(ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: None,
        });
    }
    while source.interfaces.len() < 2 {
        let mut face = source.interfaces[0].clone();
        face.index = source.interfaces.len();
        source.interfaces.push(face);
    }
    source.interfaces[0].name_lossy = Some("lossy-name".to_string());
    source.interfaces[0].name_private = Some(vec![7u8; 32]);
    source.interfaces[1].name_lossy = None;
    source.interfaces[1].name_private = None;
    if source.tables.is_empty() {
        source.tables.push(ScannedTable {
            version: (3, 0),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Initialize",
                object: source.key,
                object_path: "/provider.so".to_string(),
                file_offset: 0,
            }],
            null_entries: Vec::new(),
            unpinned: Vec::new(),
            address: 0,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        });
    }
    // The explicit flag comparison needs set flags to bite: both tables
    // below (this one and its `wide` clone) carry every observation flag.
    source.tables[0].live_return = true;
    source.tables[0].manifest_supported = true;
    source.tables[0].extension_impossible = true;
    // The whole-row equality above needs a set stop verdict to bite:
    // the copy must carry the source observation's own verdict.
    source.tables_decode_stopped = true;
    let mut wide = source.tables[0].clone();
    wide.entries.push(ScannedEntry {
        name: "extra-entry",
        object: source.key,
        object_path: "/extra/path.so".to_string(),
        file_offset: 0x40,
    });
    wide.null_entries = vec!["null-entry"; 5000];
    wide.unpinned.push(Skipped {
        subject: "unpinned-subject".to_string(),
        reason: "unpinned-reason".to_string(),
    });
    source.tables.push(wide);
    // One cursor over two modules: it resets between rows.
    let mut cursor = ScannedModuleCopy::new();
    let mut rows = Vec::with_capacity(2);
    for module in [&source, &engine.publish.modules[0].scanned] {
        let mut done = false;
        for _ in 0..100_000 {
            if cursor.step(module, &mut rows) {
                done = true;
                break;
            }
        }
        assert!(done, "the copy must complete");
    }
    assert_eq!(rows.len(), 2);
    assert_scanned_module_copy_is_exact(&rows[0], &source);
    assert_scanned_module_copy_is_exact(&rows[1], &engine.publish.modules[0].scanned);
    // The 4096 null-entry chunk rule: 5000 nulls cost exactly one step more
    // than 10 nulls with everything else identical.
    let mut few = source.clone();
    few.tables[1].null_entries = vec!["null-entry"; 10];
    let count_steps = |module: &ScannedModule| {
        let mut probe = ScannedModuleCopy::new();
        let mut scratch = Vec::with_capacity(1);
        let mut steps = 0usize;
        for _ in 0..100_000 {
            steps += 1;
            if probe.step(module, &mut scratch) {
                return steps;
            }
        }
        panic!("the copy must complete");
    };
    assert_eq!(count_steps(&source) - count_steps(&few), 1);
}

/// The stop-time exact-capacity copy keeps the scan-time operator-named
/// `--module` match: a lossy copy would silently un-name retained rows.
#[test]
fn scanned_module_copy_preserves_the_operator_module_hint() {
    let mut source = overlay_module(overlay_key(7));
    source.module_hint = Some(PathBuf::from("/opt/operator/provider.so"));
    let mut cursor = ScannedModuleCopy::new();
    let mut rows = Vec::with_capacity(1);
    let mut done = false;
    for _ in 0..100_000 {
        if cursor.step(&source, &mut rows) {
            done = true;
            break;
        }
    }
    assert!(done, "the copy must complete");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].module_hint, source.module_hint,
        "the copy keeps the operator-named signal"
    );
    assert_scanned_module_copy_is_exact(&rows[0], &source);
}

/// The stop-time exact-capacity copy keeps the decode-attempt bit:
/// the copy is the same observation.
#[test]
fn scanned_module_copy_preserves_the_decode_attempt() {
    let mut source = overlay_module(overlay_key(7));
    source.table_decode_attempted = true;
    let mut cursor = ScannedModuleCopy::new();
    let mut rows = Vec::with_capacity(1);
    let mut done = false;
    for _ in 0..100_000 {
        if cursor.step(&source, &mut rows) {
            done = true;
            break;
        }
    }
    assert!(done, "the copy must complete");
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].table_decode_attempted,
        "the copy keeps the attempt of its source"
    );
}

/// The stop-time exact-capacity copy keeps the decode stop verdict: the
/// copy is the same observation, so an installed record keeps the
/// scan's own stop/exhaustion/refusal verdict either way — unstopped
/// still discloses, stopped still withholds. The stopped arm kills a
/// copy that drops the verdict (the shell defaults clear).
#[test]
fn scanned_module_copy_preserves_the_decode_stopped() {
    for stopped in [false, true] {
        let mut source = overlay_module(overlay_key(7));
        source.tables_decode_stopped = stopped;
        let mut cursor = ScannedModuleCopy::new();
        let mut rows = Vec::with_capacity(1);
        let mut done = false;
        for _ in 0..100_000 {
            if cursor.step(&source, &mut rows) {
                done = true;
                break;
            }
        }
        assert!(done, "stopped={stopped}: the copy must complete");
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].tables_decode_stopped, stopped,
            "stopped={stopped}: the copy keeps the stop verdict of its source"
        );
    }
}

/// T4b helper: a collected retirement case whose leader exit is dispatched.
/// The closer is released up front when `release` is set.
fn graph_case_with_exit(release: bool) -> CollectedFinishGraphCase {
    let mut case = CollectedFinishGraphCase::new(false);
    case.child.reap().unwrap();
    assert_eq!(case.engine.view_table.views[0].original_exited(), Ok(true));
    case.engine.update_counter_snapshot(&case.session).unwrap();
    case.engine.dispatch_lifecycle_record(
        &mut case.session,
        &collected_finish_leader_exit(case.child.pid()),
        &mut PendingViewRetirements::new(),
    );
    assert!(case.engine.leader_exit.pending_leader_exit_views.contains(&case.view));
    if release {
        case.release();
    }
    case
}

/// Drives one collected-finish credit per iteration until `settled`
/// returns true, returning the credit count. Per-credit assertions live
/// in `settled`, which runs after every credit. 30 s wall-clock hang
/// guard; sleeps 1 ms only while the graph is in NativePoll or owes a
/// ticket cancel (the cleanup worker settling the batch), so loaded
/// hosts wait on the worker instead of racing it with a fixed count.
fn drive_graph_until(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    mut settled: impl FnMut(&mut Engine, &mut ScriptedSession, BacklogOutcome) -> bool,
) -> u64 {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut credits = 0u64;
    loop {
        let outcome = engine
            .service_collected_finish_records(session, Vec::new(), 0, 1)
            .unwrap();
        credits += 1;
        if settled(engine, session, outcome) {
            return credits;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the graph did not settle within 30 s ({credits} credits)"
        );
        let worker_settling = engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::NativePoll || graph.native_cancel_owed);
        if worker_settling {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

/// T4b helper: drives a graph case to `!pending`, returning the credit count.
/// Panics when the hang guard trips.
fn drive_graph_case_to_drained(case: &mut CollectedFinishGraphCase) -> u64 {
    drive_graph_until(&mut case.engine, &mut case.session, |_, _, outcome| {
        !outcome.pending
    })
}

/// T4b helper: a non-blocking native carrier over the engine's current
/// plan and pins. Released before return; the caller holds the receivers
/// alive so the closer never fails a send.
fn attach_nonblocking_native_carrier(
    engine: &Engine,
    session: &mut ScriptedSession,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Receiver<()>) {
    let release = std::sync::Arc::new((std::sync::Mutex::new(true), std::sync::Condvar::new()));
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
                        std::time::Duration::from_secs(5),
                        |ready| !*ready,
                    )
                    .map_err(|error| error.to_string())?;
                if !*released.0 {
                    return Err("owned graph retirement release deadline".into());
                }
                returned_sender
                    .send(())
                    .map_err(|error| error.to_string())?;
            }
            drop(owned);
            Ok(())
        }),
    );
    session.global_retirement = Some(std::cell::RefCell::new(retirement));
    (entered, returned)
}

#[test]
fn collected_graph_revalidate_mismatch_retains_native_debt() {
    let mut case = graph_case_with_exit(false);
    // Drive to the first NativePoll credit; the blocked closer parks there.
    if !case
        .engine
        .graph.collected_graph
        .as_ref()
        .is_some_and(|graph| graph.phase == GraphPhase::NativePoll)
    {
        drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
            engine
                .graph.collected_graph
                .as_ref()
                .is_some_and(|graph| graph.phase == GraphPhase::NativePoll)
        });
    }
    let graph = case
        .engine
        .graph.collected_graph
        .as_ref()
        .expect("a graph must reach NativePoll");
    assert_eq!(graph.phase, GraphPhase::NativePoll);
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1,
        "native must be reached"
    );
    assert!(graph.mutated, "begin must have transferred");
    assert!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking()
    );
    // The real mutation between NativePoll credits.
    case.engine.settle_frame_deferrals_at_capture_end();
    let revision = case.engine.publish.pinned.revision();
    let slots = case.engine.publish.plan.slots.clone();
    let charged = case.engine.graph.collected_test_pool.snapshot().charged_bytes;
    let outcome = case.service(1);
    assert!(outcome.pending);
    let graph = case
        .engine
        .graph.collected_graph
        .as_ref()
        .expect("refused graph stays boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedRetained));
    assert_eq!(
        case.engine.collected_graph_refused(),
        Some("native ownership uncertain")
    );
    assert!(!graph.installed, "no Install after a revalidate mismatch");
    assert_eq!(case.engine.publish.pinned.revision(), revision);
    assert_eq!(case.engine.publish.plan.slots, slots);
    assert_eq!(
        case.engine.graph.collected_test_pool.snapshot().charged_bytes,
        charged,
        "leases kept"
    );
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1
    );
    assert!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the native debt stays live"
    );
    for _ in 0..4 {
        assert!(case.service(1).pending);
    }
}

#[test]
fn collected_graph_install_refuses_a_stale_epoch() {
    // Install's own revalidation (epoch plus Freeze scalars): a mutation
    // after NativePoll must refuse retained without installing, leaving
    // the pins revision and the plan untouched.
    let mut case = graph_case_with_exit(true);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut reached = false;
    while std::time::Instant::now() < deadline {
        if case
            .engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Install && graph.install_step == 0)
        {
            reached = true;
            break;
        }
        case.service(1);
        std::thread::yield_now();
    }
    assert!(reached, "Install before its first credit");
    let revision = case.engine.publish.pinned.revision();
    let slots = case.engine.publish.plan.slots.clone();
    case.engine.note_graph_inputs_mutated();
    assert!(case.service(1).pending);
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(
        graph.verdict,
        Some(Verdict::RefusedRetained),
        "a stale epoch must not install"
    );
    assert!(!graph.installed);
    assert_eq!(case.engine.publish.pinned.revision(), revision);
    assert_eq!(case.engine.publish.plan.slots, slots);
}

#[test]
fn collected_graph_prepare_error_cancels_preflight_and_returns_input() {
    // Before the take: a live preflight exists, then prepare fails.
    let mut case = graph_case_with_exit(true);
    drive_graph_until(&mut case.engine, &mut case.session, |engine, session, _| {
        let blocking = session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking();
        let held = engine.graph.collected_graph.as_ref().is_some_and(|graph| {
            graph.phase == GraphPhase::NativePrepare && graph.removed.is_some()
        });
        blocking && held
    });
    case.session.fail_collected_prepare.set(true);
    let outcome = case.service(1);
    assert!(outcome.pending);
    let graph = case
        .engine
        .graph.collected_graph
        .as_ref()
        .expect("refused graph stays boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedUntouched));
    assert_eq!(
        case.engine.collected_graph_refused(),
        Some("terminal graph refused before native mutation")
    );
    assert!(
        graph.removed.is_some(),
        "the untaken input stays with the graph"
    );
    assert!(
        !case
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the cancel clears the preflight"
    );
    assert_eq!(
        case.engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "collected native retirement")
            .count(),
        1
    );
    // After the take: the take happened, then prepare fails; the ticket
    // cancel returns the input.
    let mut case = graph_case_with_exit(true);
    drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
        engine.graph.collected_graph.as_ref().is_some_and(|graph| {
            graph.phase == GraphPhase::NativePrepare
                && graph.removed.is_none()
                && graph.ticket.is_some()
        })
    });
    case.session.fail_collected_prepare.set(true);
    let mut verdict = None;
    // The release half of the cancel waits on the async worker; the
    // drive waits on it instead of racing it with a fixed count.
    drive_graph_until(&mut case.engine, &mut case.session, |engine, _, outcome| {
        assert!(outcome.pending);
        verdict = engine
            .graph.collected_graph
            .as_ref()
            .and_then(|graph| graph.verdict);
        verdict.is_some()
    });
    assert_eq!(
        verdict,
        Some(Verdict::RefusedUntouched),
        "the cancelled take returns untouched"
    );
    let graph = case
        .engine
        .graph.collected_graph
        .as_ref()
        .expect("refused graph stays boxed");
    assert!(
        graph.removed.is_some(),
        "the ticket cancel returns the input"
    );
    assert!(
        !case
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the cancel drains the cursor"
    );
    assert_eq!(
        case.engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "collected native retirement")
            .count(),
        1
    );
}

#[test]
fn collected_graph_begin_error_before_mutation_returns_input() {
    // A NativeBegin error before the first transfer owes a ticket cancel:
    // the cancel runs one credit at a time until the input comes back
    // untouched and the native cursor drains.
    let mut case = graph_case_with_exit(true);
    if !case
        .engine
        .graph.collected_graph
        .as_ref()
        .is_some_and(|graph| graph.phase == GraphPhase::NativeBegin && !graph.mutated)
    {
        drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
            engine
                .graph.collected_graph
                .as_ref()
                .is_some_and(|graph| graph.phase == GraphPhase::NativeBegin && !graph.mutated)
        });
    }
    case.session.fail_collected_begin.set(true);
    assert!(case.service(1).pending);
    case.session.fail_collected_begin.set(false);
    // The owed cancel settles the batch within bounded credits; the wall
    // guard covers the async worker, not the credit count.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut credits = 0u32;
    let mut verdict = None;
    while verdict.is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the owed begin cancel did not settle"
        );
        assert!(case.service(1).pending);
        credits += 1;
        // The release half waits on the async worker: yield while the
        // cancel is owed instead of spinning against it.
        if case
            .engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.native_cancel_owed)
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        verdict = case
            .engine
            .graph.collected_graph
            .as_ref()
            .and_then(|graph| graph.verdict);
    }
    assert_eq!(verdict, Some(Verdict::RefusedUntouched));
    eprintln!("begin-owed-cancel: settled in {credits} credits");
    assert!(
        credits <= 4096,
        "the owed cancel settles within bounded credits ({credits})"
    );
    let graph = case.engine.graph.collected_graph.as_ref().expect("boxed");
    assert!(graph.removed.is_some(), "the owed cancel returns the input");
    assert!(
        !case
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the owed cancel drains the native cursor"
    );
}

#[test]
fn collected_graph_wedged_native_poll_reaches_finite_incomplete_stop() {
    // The native cleanup worker is alive but wedged: the closer blocks
    // forever (no release deadline), so the retirement batch stays Pending
    // forever. The graph must not spin in NativePoll without bound: a
    // stay-Pending poll claims no progress, and a run that observes no
    // retirement progress for the whole wedge deadline falls through to
    // the existing post-mutation incomplete stop with its existing
    // disclosure. The bound is wall-time, not a poll count: a tight driver
    // spins thousands of polls while a healthy worker closes.
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let mut child = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let admission = engine.view_table.views[0].view_admission();
    let original_slot = engine.publish.plan.slots[0].clone();
    let original_owner = engine.publish.plan.module_of_slot(original_slot.index).unwrap();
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
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = changed.wait(ready).map_err(|error| error.to_string())?;
                }
                returned_sender
                    .send(())
                    .map_err(|error| error.to_string())?;
            }
            drop(owned);
            Ok(())
        }),
    );
    let mut session = ScriptedSession::default();
    session.global_retirement = Some(std::cell::RefCell::new(retirement));
    child.reap().unwrap();
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    engine.update_counter_snapshot(&session).unwrap();
    engine.dispatch_lifecycle_record(
        &mut session,
        &collected_finish_leader_exit(child.pid()),
        &mut PendingViewRetirements::new(),
    );
    assert!(engine.leader_exit.pending_leader_exit_views.contains(&view));
    let service = |engine: &mut Engine, session: &mut ScriptedSession| {
        engine
            .service_collected_finish_records(session, Vec::new(), 0, 1)
            .unwrap()
    };
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::NativePoll)
    });
    entered
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("the live worker enters the blocked closer");
    assert!(
        session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the native cursor is still held while the worker is wedged"
    );
    // Fast RED on a boundless poll: the first stay-Pending polls claim no
    // progress. The 30 s wait below only runs once the gating holds.
    let start = std::time::Instant::now();
    for parked in 1..=4u32 {
        assert!(
            engine.graph.collected_graph.as_ref().is_some_and(|graph| {
                graph.phase == GraphPhase::NativePoll && graph.verdict.is_none()
            }),
            "still polling with no verdict at parked poll {parked}"
        );
        let outcome = service(&mut engine, &mut session);
        assert!(
            !outcome.progressed,
            "stay-Pending poll {parked} claims no progress"
        );
        assert!(outcome.pending, "the wedged debt keeps Finish pending");
    }
    // Polite wait: poll for the trip on a 10 ms cadence so this 30 s test
    // does not starve sibling tests of CPU. The 60 s fail-safe only fires
    // when the deadline never trips.
    let mut polls = 0u64;
    loop {
        let outcome = service(&mut engine, &mut session);
        polls += 1;
        assert!(outcome.pending, "the wedged debt keeps Finish pending");
        if engine.collected_graph_refused().is_some() {
            assert!(
                outcome.progressed,
                "only the refusal credit claims progress"
            );
            break;
        }
        assert!(!outcome.progressed, "stay-Pending poll claims no progress");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(60),
            "NativePoll never reached the finite stop"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let elapsed = start.elapsed();
    eprintln!("wedged-native-poll: tripped after {polls} polls in {elapsed:?}");
    assert!(
        elapsed >= std::time::Duration::from_secs(30),
        "the trip waits out the deadline, tripped after {elapsed:?}"
    );
    let graph = engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedRetained));
    assert_eq!(
        engine.collected_graph_refused(),
        Some("native ownership uncertain")
    );
    assert!(
        graph
            .first_error
            .as_ref()
            .is_some_and(|error| error.contains("no retirement progress for 30s")),
        "the kept first error names the deadline: {:?}",
        graph.first_error
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "global native retirement"
                    && skip.reason
                        == "original static ownership remains uncertain; replacement admission is blocked"
            })
            .count(),
        1,
        "the existing incomplete-stop disclosure ships exactly once"
    );
    // Still wedged at the trip: the closer never returned (sender alive),
    // so the worker was running and the batch was Pending throughout.
    assert_eq!(
        returned.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    );
    assert!(
        session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .blocking(),
        "the native cursor is still held at the trip"
    );
    CollectedFinishGraphCase::assert_original_pending_in(
        &mut engine,
        &session,
        view,
        &admission,
        &original_slot,
        original_owner,
    );
    // The worker was alive throughout: releasing now lets it close, and
    // the trip stays terminal with its disclosure exactly once.
    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    returned
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("the released worker closes the batch");
    for _ in 0..4 {
        let outcome = service(&mut engine, &mut session);
        assert!(outcome.pending && !outcome.progressed);
    }
    let graph = engine.graph.collected_graph.as_ref().expect("boxed");
    assert_eq!(graph.verdict, Some(Verdict::RefusedRetained));
    assert_eq!(
        engine.collected_graph_refused(),
        Some("native ownership uncertain")
    );
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "global native retirement"
                    && skip.reason
                        == "original static ownership remains uncertain; replacement admission is blocked"
            })
            .count(),
        1,
        "the disclosure still ships exactly once after release"
    );
}

#[test]
fn collected_graph_slow_native_poll_closes_without_disclosure() {
    // Twin: the worker is slow but progressing. It parks in the closer
    // for a full machine-yield window of stay-Pending polls (none claims
    // progress), then releases and the retirement closes normally with no
    // refusal and no disclosure.
    let mut case = graph_case_with_exit(false);
    drive_graph_until(&mut case.engine, &mut case.session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::NativePoll)
    });
    case.entered
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("the live worker enters the blocked closer");
    for parked in 1..=64u64 {
        assert!(
            case.engine.graph.collected_graph.as_ref().is_some_and(|graph| {
                graph.phase == GraphPhase::NativePoll && graph.verdict.is_none()
            }),
            "still polling with no verdict at parked poll {parked}"
        );
        let outcome = case.service(1);
        assert!(
            !outcome.progressed,
            "stay-Pending poll {parked} claims no progress"
        );
        assert!(outcome.pending, "the parked debt keeps Finish pending");
    }
    case.release();
    case.returned
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("the released worker closes the batch");
    let credits = drive_graph_case_to_drained(&mut case);
    eprintln!("slow-native-poll: drained in {credits} credits after 64 parked polls");
    assert!(
        case.engine.collected_graph_refused().is_none(),
        "a slow worker closes with no refusal"
    );
    assert!(
        !case.engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "global native retirement"
                && skip.reason
                    == "original static ownership remains uncertain; replacement admission is blocked"
        }),
        "a slow worker closes with no disclosure"
    );
    assert!(
        !case.engine.retire.pending_retirements.contains(&case.view),
        "the retired view is consumed"
    );
}
