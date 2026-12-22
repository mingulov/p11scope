
/// Late provider under churn: a live holder's refresh request must queue
/// even when the pending queue holds only departed pids. Without relief
/// the bounded queue refuses it, so a provider loaded after capture start
/// never attaches on a busy host.
#[test]
fn late_holder_refresh_queues_past_departed_pending() {
    let guards = e06_spawn_sleeps(1);
    let holder = guards[0].pid();
    let scope_dir = tempfile::tempdir().expect("a scope directory");
    e06_write_listing(scope_dir.path(), &[holder]);
    let scope = crate::scope::cgroup(scope_dir.path()).expect("open scope directory");
    let args = e06_cgroup_args(scope_dir.path(), vec![], None);
    let mut engine = Engine::discover(&args, &scope, None).expect("a cgroup capture");
    engine.refresh_queue.remove_for_test(&holder);
    let mut fake = 4_000_000u32;
    let mut filled = 0;
    while filled < MAX_PENDING_REFRESH {
        let proc = format!("/proc/{fake}");
        if fake != holder && !std::path::Path::new(&proc).exists() {
            assert!(
                engine.request_refresh(fake, Some(1_000_000)),
                "the queue accepts departed pid {fake} while filling"
            );
            filled += 1;
        }
        fake += 1;
        assert!(fake < 4_200_000, "enough unused pids to fill the queue");
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let queued: BTreeSet<u32> = engine.refresh_queue.keys().copied().collect();
    assert!(
        engine.request_refresh(holder, Some(2_000_000)),
        "a live holder queues past departed pending"
    );
    assert!(engine.refresh_queue.contains_key(&holder));
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "relief replaces exactly one entry, the queue stays bounded"
    );
    let evicted: Vec<u32> = queued
        .iter()
        .filter(|pid| !engine.refresh_queue.contains_key(pid))
        .copied()
        .collect();
    assert_eq!(
        evicted.len(),
        1,
        "relief evicts exactly one departed entry: {evicted:?}"
    );
    assert!(
        (4_000_000..4_200_000).contains(&evicted[0]) && evicted[0] != holder,
        "the evicted entry is a departed filler pid: {evicted:?}"
    );
}

/// Relief selectivity: a live holder's consumed refresh evicts exactly one
/// departed ownerless entry while every protected request keeps its full
/// value (owner-bearing, view-bearing, live /proc) and the bound holds.
#[test]
fn late_holder_relief_preserves_protected_requests_and_bound() {
    let guards = e06_spawn_sleeps(2);
    let holder = guards[0].pid();
    let live = guards[1].pid();
    assert_ne!(holder, live);
    assert!(
        holder < FAKE_PID_FLOOR && live < FAKE_PID_FLOOR,
        "real pids sort below the fake fill range"
    );
    let mut engine = Engine::empty();
    // Live /proc entry with no view and no owner: protected by liveness.
    assert!(engine.request_refresh_consumed(live, Some(100)));
    // Owner-bearing departed entry: protected by its retained owner.
    let owned = FAKE_PID_FLOOR;
    assert!(
        engine.request_refresh_consumed_for_view(owned, Some(200), ProcessViewId(7)),
        "the owner-bearing filler queues"
    );
    // View-bearing departed entry: a reaped pid whose retained view still
    // names it is protected by the view alone (no owner, no /proc).
    let reaped = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(reaped.pid());
    let reaped_pid = reaped.pid();
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId(1), reaped_pid).unwrap());
    engine.view_table.next_view_id = 2;
    reaped.close();

    assert!(
        !std::path::Path::new(&format!("/proc/{reaped_pid}")).exists(),
        "the reaped pid stays absent"
    );
    assert!(
        engine.request_refresh(reaped_pid, Some(300)),
        "the view-bearing departed pid queues"
    );
    assert_eq!(
        engine.refresh_queue[&reaped_pid].owner, None,
        "the reaped view confers no owner, only view protection"
    );
    let mut offset = 1u32;
    while engine.refresh_queue.len() < MAX_PENDING_REFRESH {
        assert!(
            engine.request_refresh(FAKE_PID_FLOOR + offset, Some(400)),
            "the queue accepts departed pid {} while filling",
            FAKE_PID_FLOOR + offset
        );
        offset += 1;
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let before = engine.refresh_queue.snapshot_map_for_test();
    assert!(
        engine.request_refresh_consumed(holder, Some(500)),
        "a live holder's consumed refresh evicts one departed entry"
    );
    assert!(engine.refresh_queue.contains_key(&holder));
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "relief replaces exactly one entry, the queue stays bounded"
    );
    for pid in [live, owned, reaped_pid] {
        assert_eq!(
            engine.refresh_queue.get(&pid),
            before.get(&pid),
            "the protected request for {pid} keeps its full value"
        );
    }
    let evicted: Vec<u32> = before
        .keys()
        .filter(|pid| !engine.refresh_queue.contains_key(pid))
        .copied()
        .collect();
    assert_eq!(
        evicted.len(),
        1,
        "relief evicts exactly one departed entry: {evicted:?}"
    );
    assert!(
        evicted[0] >= FAKE_PID_FLOOR && evicted[0] != owned,
        "the evicted entry is an ownerless departed filler: {evicted:?}"
    );
}

/// Relief refusal: when every queued entry carries a retained owner, a
/// live arrival is still refused and the queue is left untouched.
#[test]
fn late_holder_relief_refuses_when_every_entry_is_protected() {
    let guards = e06_spawn_sleeps(1);
    let holder = guards[0].pid();
    let mut engine = Engine::empty();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(
            engine.request_refresh_consumed_for_view(
                FAKE_PID_FLOOR + offset,
                Some(1_000 + u64::from(offset)),
                ProcessViewId(u32::MAX)
            ),
            "the owner-bearing filler queues"
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let before = engine.refresh_queue.snapshot_map_for_test();
    assert!(
        !engine.request_refresh(holder, Some(2_000)),
        "a live arrival is refused when every entry is protected"
    );
    assert_eq!(
        engine.refresh_queue.snapshot_map_for_test(),
        before,
        "a refused arrival mutates nothing"
    );
    assert!(!engine.refresh_queue.contains_key(&holder));
}

/// A failed live produced read keeps the prior triple and files the
/// live cross-check stale instead of silently keeping the old numbers.
#[test]
fn failed_live_produced_read_files_the_stale_cross_check() {
    let (_fixture, mut engine, _context, _add, _session) = armed_seed_route(1);
    engine.note_ring_reading(
        ProducedSnapshot {
            discovery: 100,
            events: 100,
        },
        crate::ring_accounting::RingConsumed {
            discovery: Some(100),
            events: Some(100),
        },
        crate::ring_accounting::RingPositions {
            discovery: Some((92800, 92800)),
            events: Some((500, 500)),
        },
    );
    engine.note_ring_reading_failed();
    let readings = engine.capture_facts().ring_readings();
    assert_eq!(
        readings.discovery.produced, 100,
        "the failed read retains the prior produced total"
    );
    assert_eq!(
        readings.discovery.consumed,
        Some(100),
        "the failed read retains the prior consumed total"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live ring accounting"
                && skip.reason
                    == "the produced-counter read failed; the prior ring reading was retained"
        }),
        "the failure names the live cross-check: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Relief victim protection across a leader exit: a queued ownerless,
/// viewless request for a group whose leader turned zombie while a worker
/// still runs must survive relief. A zombie leader is not proof the group
/// exited, and eviction records no truncation or live loss.
#[test]
fn review_relief_keeps_live_group_after_leader_exit() {
    use crate::process::cold_view_tests::ColdLeaderSubject;

    let mut group = ColdLeaderSubject::spawn(1);
    let tgid = group.pid();
    assert!(
        tgid < FAKE_PID_FLOOR,
        "the real group sorts below the fake fill range"
    );
    let pin = crate::process::PidPin::open(tgid).expect("pin the live group");
    let mut engine = Engine::empty();
    assert!(
        engine.request_refresh_consumed(tgid, Some(100)),
        "the live group queues while its leader is alive"
    );
    let mut offset = 0u32;
    while engine.refresh_queue.len() < MAX_PENDING_REFRESH {
        assert!(
            engine.request_refresh(FAKE_PID_FLOOR + offset, Some(200)),
            "the queue accepts departed pid {} while filling",
            FAKE_PID_FLOOR + offset
        );
        offset += 1;
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    group.leave_leader();
    assert!(
        process::process_is_zombie(tgid),
        "the leader is a real zombie"
    );
    assert_eq!(
        pin.original_exited(),
        Ok(false),
        "the original pidfd generation still runs"
    );
    group.call_three();
    let guards = e06_spawn_sleeps(1);
    let arrival = guards[0].pid();
    assert_ne!(arrival, tgid);
    let before: std::collections::BTreeSet<u32> = engine.refresh_queue.keys().copied().collect();
    assert!(
        engine.request_refresh_consumed(arrival, Some(300)),
        "a live arrival triggers relief"
    );
    assert!(
        engine.refresh_queue.contains_key(&tgid),
        "relief keeps the live group's request"
    );
    group.call_three();
    let evicted: Vec<u32> = before
        .iter()
        .filter(|pid| !engine.refresh_queue.contains_key(pid))
        .copied()
        .collect();
    assert_eq!(
        evicted.len(),
        1,
        "relief evicts exactly one departed entry: {evicted:?}"
    );
    assert!(
        evicted[0] >= FAKE_PID_FLOOR,
        "the evicted entry is a departed filler, not the live group: {evicted:?}"
    );
}

/// Relief newcomer liveness across a leader exit: a group whose leader is
/// zombie while a worker still runs still counts as live, so a
/// departed-filled queue must admit its refresh request through relief.
#[test]
fn review_relief_admits_live_group_after_leader_exit() {
    use crate::process::cold_view_tests::ColdLeaderSubject;

    let mut group = ColdLeaderSubject::spawn(1);
    let tgid = group.pid();
    assert!(
        tgid < FAKE_PID_FLOOR,
        "the real group sorts below the fake fill range"
    );
    let pin = crate::process::PidPin::open(tgid).expect("pin the live group");
    group.leave_leader();
    assert!(
        process::process_is_zombie(tgid),
        "the leader is a real zombie"
    );
    assert_eq!(
        pin.original_exited(),
        Ok(false),
        "the original pidfd generation still runs"
    );
    group.call_three();
    let mut engine = Engine::empty();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(
            engine.request_refresh(FAKE_PID_FLOOR + offset, Some(100)),
            "the queue accepts departed pid {} while filling",
            FAKE_PID_FLOOR + offset
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert!(
        engine.request_refresh_consumed(tgid, Some(200)),
        "a live group admits past departed pending after its leader exits"
    );
    assert!(engine.refresh_queue.contains_key(&tgid));
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "relief replaces exactly one entry, the queue stays bounded"
    );
    group.call_three();
}

/// A fanotify-learned candidate stages through the pre-arm path: the pin
/// opens the held fd (`/proc/self/fd/N`), the record carries the readlink
/// display path and the loading program, one first-run gap is filed, and
/// the expedited frame is owed so attach lands before the next run.
#[test]
fn learned_candidate_stages_through_prearm_and_marks_first_run_gap() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    // Two opens by one loader plus one by another: the note counts
    // distinct loaders (dupes collapse), like the drain's Load tally.
    for pid in [4242, 4242, 4243] {
        tx.send(crate::fanotify::LearnMsg::Load { dev, ino, pid })
            .unwrap();
    }
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            dev,
            ino,
            display_path: library.to_string_lossy().into_owned(),
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    // The drain stays alive for the whole service: dropping `tx` here
    // would model unexpected drain death (tested separately below).
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the learned file stages"
    );
    let notes: Vec<_> = engine.learn.learned_notes.values().collect();
    assert_eq!(notes.len(), 1, "one loader note per staged file");
    assert_eq!(notes[0].exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
    assert_eq!(
        notes[0].pre_attach_loads, 2,
        "the note counts distinct pre-stage loaders"
    );
    assert!(
        engine
            .inputs.prearm_input
            .iter()
            .flat_map(|input| input.inputs.iter())
            .any(|entry| entry.path.ends_with("seed-provider.so")),
        "the staged record carries the display path"
    );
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
        "staging files the named first-run gap: {public:?}"
    );
    assert!(
        engine.learned_frame_owed_for_test(),
        "staging owes the expedited frame"
    );
}

/// A candidate that carries its loader pid stages exactly like one
/// without when the observer's table names the mount: the loader
/// table is only a fallback for a foreign mount id, never a
/// different first resolution.
#[test]
fn learned_candidate_with_loader_pid_stages_through_the_observer_table() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        dev,
        ino,
        display_path: library.to_string_lossy().into_owned(),
        loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
        loader_unknown_reason: None,
        loader_pid: Some(
            crate::process::LoaderPid::for_self_for_test().expect("pin the live test process"),
        ),
        run_learned: false,
        proving_retained: false,
    });
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the loader-carrying candidate stages"
    );
    assert!(
        engine
            .inputs.prearm_input
            .iter()
            .flat_map(|input| input.inputs.iter())
            .any(|entry| entry.path.ends_with("seed-provider.so")),
        "the staged record carries the display path"
    );
}

/// Ordering proof for the loader fallback: a candidate whose loader
/// table is unreadable (a dead pid) still stages when the observer's
/// table names the mount — the loader table is consulted only after
/// an observer miss, never first. A loader-first reordering, or an
/// unconditional loader read that fails staging, fails here.
#[test]
fn learned_candidate_with_dead_loader_pid_stages_through_the_observer_table() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        dev,
        ino,
        display_path: library.to_string_lossy().into_owned(),
        loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
        loader_unknown_reason: None,
        loader_pid: Some(crate::process::LoaderPid::dead_for_test(u32::MAX)),
        run_learned: false,
        proving_retained: false,
    });
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "a dead loader table must not disturb observer-table staging"
    );
}

/// Terminal flush under an exhausted budget refuses every queued
/// candidate loudly and stages nothing: the two unpaced passes stay
/// finite because the queue is bounded and each attempt is bounded,
/// and no refusal is silent — every queued file keeps its named row.
#[test]
fn learned_terminal_flush_under_an_exhausted_budget_refuses_everything_loudly() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let seed = fixture._dir.path().join("seed-provider.so");
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let mut displays = Vec::new();
    for index in 0..10 {
        let copy = fixture._dir.path().join(format!("seed-burst-{index}.so"));
        std::fs::copy(&seed, &copy).unwrap();
        {
            use std::io::Write as _;
            let mut trailer = std::fs::OpenOptions::new()
                .append(true)
                .open(&copy)
                .unwrap();
            trailer.write_all(&[index as u8; 256]).unwrap();
        }
        let display = copy.to_string_lossy().into_owned();
        let file = std::fs::File::open(&copy).unwrap();
        let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
        tx.send(crate::fanotify::LearnMsg::Candidate(
            crate::fanotify::LearnedCandidate {
                file,
                dev,
                ino,
                display_path: display.clone(),
                loader_exe: None,
                loader_unknown_reason: None,
                loader_pid: None,
                run_learned: false,
                proving_retained: false,
            },
        ))
        .unwrap();
        displays.push(display);
    }
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    assert!(!engine.budget.charge(u64::MAX), "the budget must exhaust");
    engine.set_learned_rx_for_test(rx);
    engine.flush_learned_files_at_capture_end();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "an exhausted budget stages nothing"
    );
    assert!(
        engine.learn.learned_notes.is_empty(),
        "an exhausted budget files no loader notes"
    );
    let mut refused: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(|skip| skip.subject.clone())
        .collect();
    refused.sort();
    displays.sort();
    assert_eq!(
        refused, displays,
        "every queued file keeps its named refusal row"
    );
}

/// A fanotify queue overflow files one aggregate gap: some short-lived
/// loads may not have been learned, counted but never per-file.
#[test]
fn learned_overflow_files_an_aggregate_gap() {
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::QueueOverflow).unwrap();
    // The drain stays alive for the whole service: dropping `tx` here
    // would model unexpected drain death (tested separately below).
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(engine.learned_event_loss_for_test(), 1);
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
                    == "file-learning events were lost; \
                         some provider files may not have been learned"
        }),
        "overflow files the aggregate gap: {public:?}"
    );
}

/// A settled proof that stayed unproven files one fixed-name gap row
/// per cause plus the aggregate count: every `ProofGap` reason maps to
/// its row, and each row classifies back to its typed cause.
#[test]
fn learned_proof_gap_files_one_row_per_cause() {
    use p11scope_manifest::identity::ProofGapReason as G;
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    for reason in [
        G::PastRetention,
        G::ScatteredDoubt,
        G::WitnessFault,
        G::Refused(p11scope_manifest::identity::RefusalCause::Parse),
        G::HashBudgetExhausted,
    ] {
        tx.send(crate::fanotify::LearnMsg::ProofGap { reason })
            .unwrap();
    }
    // The drain stays alive for the whole service: dropping `tx` here
    // would model unexpected drain death (tested separately above).
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(engine.learned_proof_gaps_for_test(), 5);
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    for (want_reason, want_cause) in [
        (
            "a provider file's tables extended past the proof's byte retention, so its exports could not be established; it was not learned",
            crate::records::skip::LearnedReason::ProofPastRetention,
        ),
        (
            "a provider file's section and dynamic-segment views disagreed, so its exports could not be established; it was not learned",
            crate::records::skip::LearnedReason::ProofScattered,
        ),
        (
            "a provider file's exports witness faulted mid-walk, so its exports could not be established; it was not learned",
            crate::records::skip::LearnedReason::ProofWitness,
        ),
        (
            "a provider file refused examination, so its exports could not be established; it was not learned",
            crate::records::skip::LearnedReason::ProofRefused,
        ),
        (
            "a provider file exhausted the hash-work budget, so its exports could not be established; it was not learned",
            crate::records::skip::LearnedReason::ProofBudget,
        ),
    ] {
        assert!(
            public
                .iter()
                .any(|skip| { skip.name == "learned provider file" && skip.reason == want_reason }),
            "the {want_cause:?} gap row is filed: {public:?}"
        );
        assert_eq!(
            crate::records::skip::SkipKind::classify("learned provider file", want_reason, false),
            crate::records::skip::SkipKind::Learned(want_cause),
            "the row classifies back to its typed cause"
        );
    }
}

/// Capture level: settled proof doubts seal into the terminal
/// evidence — the count rides `evidence.learned_proof_gaps` and each
/// fixed-name row rides `evidence.skipped`.
#[test]
fn learned_proof_gaps_seal_into_terminal_evidence() {
    use p11scope_manifest::identity::ProofGapReason as G;
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    for reason in [
        G::PastRetention,
        G::ScatteredDoubt,
        G::WitnessFault,
        G::Refused(p11scope_manifest::identity::RefusalCause::Parse),
        G::HashBudgetExhausted,
    ] {
        tx.send(crate::fanotify::LearnMsg::ProofGap { reason })
            .unwrap();
    }
    // The drain stays alive for the whole service: dropping `tx` here
    // would model unexpected drain death (tested separately above).
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    // The batch-tail merge folds the filed rows into the published
    // plan, exactly as a capture's tail does before sealing.
    record_object_skips(
        &mut engine.publish.plan,
        &engine.publish.counters.object_skips,
        &mut engine
            .publish.capture_facts
            .visible_history_mut()
            .scan_gap_tombstones,
    );
    let state = semantics::State::new(engine.plan());
    let ev = crate::run::evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        crate::metrics::KernelEvidence::default(),
        crate::process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );
    assert_eq!(ev.learned_proof_gaps, 5);
    let rows: Vec<(&str, &str)> = ev
        .skipped
        .iter()
        .map(|skip| (skip.name.as_str(), skip.reason.as_str()))
        .collect();
    for want in [
        crate::render::LEARNED_PROOF_PAST_RETENTION_REASON,
        crate::render::LEARNED_PROOF_SCATTERED_REASON,
        crate::render::LEARNED_PROOF_WITNESS_REASON,
        crate::render::LEARNED_PROOF_REFUSED_REASON,
        crate::render::LEARNED_PROOF_BUDGET_REASON,
    ] {
        assert!(
            rows.contains(&("learned provider file", want)),
            "the sealed evidence carries the {want:?} row: {rows:?}"
        );
    }
}

/// An unexpectedly dead drain funnels into the same loss aggregate:
/// a dropped sender (the drain thread owns it alone) counts once and
/// files the aggregate gap, then the channel is dropped so it fires once.
#[test]
fn learned_drain_death_files_event_loss_once() {
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    drop(tx);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    engine.service_learned_files();
    assert_eq!(engine.learned_event_loss_for_test(), 1);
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
                    == "file-learning events were lost; \
                         some provider files may not have been learned"
        }),
        "drain death files the aggregate gap: {public:?}"
    );
}

/// A scan-covered file stays unstaged and silent: its calls are already
/// observed, so learning it would file a misleading gap. No note, no
/// count, no row.
#[test]
fn learned_scan_covered_file_stays_unstaged_and_silent() {
    let (fixture, _view, _module, pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            dev,
            ino,
            display_path: library.to_string_lossy().into_owned(),
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned.absorb(pins);
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.service_learned_files();
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    assert!(engine.learn.learned_notes.is_empty());
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        !public
            .iter()
            .any(|skip| skip.name == "learned provider file"),
        "no learned gap for a scan-covered file: {public:?}"
    );
}

/// A learned pin that hits the file-changed race (the file was
/// modified mid-identify) requeues for a later tick instead of filing
/// immediately. No gap, no settle, no count on the failed attempt; the
/// retry re-proves the settled file through the production pin path and
/// stages with its first-use row. The budget is the `profile --system`
/// lifecycle (`Engine::empty` plus `Scope::System`, default allowance,
/// never replaced): recovery comes from the settled file, not from a
/// hand-fed budget.
#[test]
fn learned_pin_failure_retries_before_filing() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let (dev, ino) = crate::fanotify::file_identity(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            dev,
            ino,
            display_path: library.to_string_lossy().into_owned(),
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a retried pin files nothing yet: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.learn.learned_settled.contains(&(dev, ino)),
        "a retried pin settles nothing yet"
    );
    assert!(
        !engine.learn.pending_learned.is_empty(),
        "a retried pin requeues the candidate"
    );
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the retry stages once the file settles"
    );
    assert!(engine.learn.learned_settled.contains(&(dev, ino)));
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        !public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "no prearm gap after a retried pin stages: {public:?}"
    );
    assert!(
        public
            .iter()
            .any(|skip| skip.name == "learned provider file"),
        "the staged file files its first-use row: {public:?}"
    );
}
