
/// Catches committing a quota-rejected preview or retaining its pin during
/// replacement. The capture pays one read per accepted PID despite rereads.
#[test]
fn d3a_segment_replay_preview_is_uncommitted() {
    let world = d3a_caller_world(&[1001, 1002]);
    let mut policy = SegmentPolicy::from_headroom(64, 4, world.len());
    policy.max_ranges = 1;
    let expected_io: u64 = world
        .values()
        .map(|script| script.confirm_maps.as_ref().unwrap().len() as u64)
        .sum();
    for threads in [1, 4] {
        let (out, state, events, owner) =
            d3a_policy_run(&world, policy, threads, u64::MAX, None, None, None);
        assert_eq!(
            out.members
                .iter()
                .map(|member| member.pid)
                .collect::<Vec<_>>(),
            [1001, 1002]
        );
        assert!(out.losses.is_empty());
        assert!(out.unexamined_objects.is_empty());
        assert_eq!(state.0.attempted_io_bytes, expected_io);
        assert_eq!(state.0.stop, None);
        assert!(!state.0.stop_reported);
        assert_eq!(state.1, 2);
        let events = events.lock().unwrap();
        assert_eq!(
            events.requests,
            [
                (1001, 0x1000_1000, 0x1000_2000),
                (1002, 0x1000_1000, 0x1000_2000)
            ]
        );
        assert_eq!(
            events
                .events
                .iter()
                .filter(|event| **event == (1002, "maps"))
                .count(),
            2
        );
        assert!(events.pins.is_empty());
        assert_eq!(owner.snapshot().used, [0; 4]);
    }
}

#[test]
fn d3a_idle_candidates_fix_the_pid_prefix_and_boundary_promotions() {
    let mut world = d3a_caller_world(&[1001, 1002, 1003]);
    world.get_mut(&1001).unwrap().phase_one.clear();
    world.get_mut(&1002).unwrap().phase_one = scopekit_procfs::maps::parse_maps(
        object_lines(0x2000_0000, LIBC, "/usr/lib/libc.so.6").as_bytes(),
    )
    .unwrap();
    let policy = SegmentPolicy::from_headroom(7, 4, world.len()); // fixed prefix of two PIDs
    for threads in [1, 4] {
        let (out, state, events, owner) =
            d3a_policy_run(&world, policy, threads, 2, Some(1002), None, None);
        assert_eq!(
            out.members
                .iter()
                .map(|member| member.pid)
                .collect::<Vec<_>>(),
            [1002]
        );
        assert_eq!(
            out.member_losses[&1003].0,
            crate::discovery::sweep_attribution::AttributionLoss::Budget
        );
        assert!(out.unexamined_objects.is_empty());
        assert_eq!(state.1, 2);
        let events = events.lock().unwrap();
        let maps: Vec<_> = events
            .events
            .iter()
            .filter(|(_, event)| *event == "maps")
            .map(|(pid, _)| *pid)
            .collect();
        assert_eq!(maps, [1002, 1003]);
        assert_eq!(
            events.requests,
            [
                (1002, 0x2000_1000, 0x2000_2000),
                (1002, 0x1000_1000, 0x1000_2000)
            ]
        );
        assert!(events.pins.is_empty());
        assert_eq!(owner.snapshot().used, [0; 4]);
    }
}

#[test]
fn d3a_oversized_pid_is_one_immediate_segment() {
    let mut world = d3a_caller_world(&[1001]);
    let text = world[&1001].confirm_maps.as_ref().unwrap().clone()
        + &line(
            0x1000_3000,
            "r-xp",
            PROVIDER,
            "/usr/lib/softhsm/libsofthsm2.so",
        );
    world.get_mut(&1001).unwrap().phase_one =
        scopekit_procfs::maps::parse_maps(text.as_bytes()).unwrap();
    world.get_mut(&1001).unwrap().confirm_maps = Some(text.clone());
    let mut policy = SegmentPolicy::from_headroom(64, 4, world.len());
    policy.max_ranges = 1;
    let (out, state, events, owner) = d3a_policy_run(&world, policy, 4, u64::MAX, None, None, None);
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [1001]
    );
    assert_eq!(state.1, 2);
    assert_eq!(state.0.attempted_io_bytes, text.len() as u64);
    let events = events.lock().unwrap();
    assert_eq!(
        events.requests,
        [
            (1001, 0x1000_1000, 0x1000_2000),
            (1001, 0x1000_3000, 0x1000_4000)
        ]
    );
    assert_eq!(
        events
            .events
            .iter()
            .filter(|event| **event == (1001, "maps"))
            .count(),
        2
    );
    assert!(events.pins.is_empty());
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert_eq!(owner.snapshot().peak[2], 1); // immediate pin was actually used
}

#[test]
fn d3a_prepare_prove_finish_failures_release_every_handle() {
    use crate::discovery::sweep_attribution::AttributionLoss;
    let world = d3a_caller_world(&[1001]);
    for headroom in [3, 6, 64] {
        let policy = SegmentPolicy::from_headroom(headroom, 4, world.len());
        for (stage, loss) in [
            ("pin", AttributionLoss::ConfirmUnreadable),
            ("before", AttributionLoss::ConfirmUnreadable),
            ("maps", AttributionLoss::ConfirmUnreadable),
            ("proof", AttributionLoss::MapFilesUnavailable),
            ("after", AttributionLoss::ConfirmUnreadable),
            ("start", AttributionLoss::ConfirmUnreadable),
        ] {
            let (out, _, events, owner) =
                d3a_policy_run(&world, policy, 4, u64::MAX, None, Some((1001, stage)), None);
            assert!(out.members.is_empty(), "H={headroom} stage={stage}");
            assert_eq!(
                out.member_losses[&1001].0, loss,
                "H={headroom} stage={stage}"
            );
            assert!(events.lock().unwrap().pins.is_empty());
            assert_eq!(owner.snapshot().used, [0; 4]);
        }
    }
}

#[test]
fn d3a_cancellation_joins_tail_and_stops_new_dispatch() {
    use crate::discovery::sweep_attribution::AttributionLoss;
    let world = d3a_caller_world(&[1001, 1002, 1003, 1004, 1005, 1006]);
    let policy = SegmentPolicy::from_headroom(9, 4, world.len()); // W=P=2
    for stage in ["maps", "proof"] {
        let (out, _, events, owner) =
            d3a_policy_run(&world, policy, 2, u64::MAX, None, None, Some((1001, stage)));
        assert!(out.members.is_empty());
        assert_eq!(
            out.member_losses.keys().copied().collect::<Vec<_>>(),
            [1001, 1002, 1003, 1004, 1005, 1006]
        );
        assert!(
            out.member_losses
                .values()
                .all(|(loss, _)| *loss == AttributionLoss::ConfirmUnreadable)
        );
        let events = events.lock().unwrap();
        assert!(events.pins.is_empty());
        assert!(!events.events.iter().any(|(pid, _)| *pid >= 1003));
        assert_eq!(owner.snapshot().used, [0; 4]);
    }
}

/// Catches losing a failed spend's sticky/window/report mutation or replacing
/// capture state with the shadow, including refusal paths that look pure.
#[test]
fn d3a_shadow_journal_budget_equivalence() {
    for work in [0, 1, 2] {
        for reported in [false, true] {
            let mut budget = legacy(3, work)();
            if reported {
                let _ = budget.spend(work + 1);
                let _ = budget.take_scan_stop_reason();
            }
            let before = budget.confirm_state_for_test();
            let mut journal = BudgetJournal::new(&budget);
            let mut expected = budget.shard_shadow();
            for _ in 0..3 {
                assert_eq!(journal.spend(), expected.spend(1));
            }
            assert_eq!(
                journal.take_scan_stop_reason(),
                expected.take_scan_stop_reason()
            );
            let wanted = 8;
            let allowed = journal.allowed_capture_io(wanted);
            assert_eq!(
                allowed,
                MapsReadBudget::allowed_capture_io(&mut expected, wanted)
            );
            journal.record_io(allowed);
            expected.record_io(allowed);
            assert_eq!(
                journal.check_deadline(Some(T0)),
                expected.check_deadline(Some(T0))
            );
            assert_eq!(
                journal.take_scan_stop_reason(),
                expected.take_scan_stop_reason()
            );
            assert_eq!(
                budget.confirm_state_for_test(),
                before,
                "preview touched capture state"
            );
            journal.commit(&mut budget).unwrap();
            assert_eq!(
                budget.confirm_state_for_test(),
                expected.confirm_state_for_test()
            );
        }
    }
    for (io, work, deadline, now) in [
        (1, 1, u64::MAX, Some(T0)),
        (8, 1, T0, Some(T0)),
        (8, 1, T0 + 1, None),
    ] {
        let limits = InventoryDiscoveryLimits::new(
            1,
            InventoryWindowLimits::new(io, work, 64, 1 << 16, 64).unwrap(),
            InventoryRetainedLimits::new(16, 16, 16, 4, 4, 64 * 1024).unwrap(),
        )
        .unwrap();
        let mut budget = CaptureWorkBudget::for_inventory(limits);
        let token = budget.begin_window(WindowId::new(1), deadline).unwrap();
        budget.checkpoint(token).unwrap();
        let mut expected = budget.shard_shadow();
        let mut journal = BudgetJournal::new(&budget);
        assert_eq!(journal.check_deadline(now), expected.check_deadline(now));
        let allowed = journal.allowed_capture_io(8);
        assert_eq!(
            allowed,
            MapsReadBudget::allowed_capture_io(&mut expected, 8)
        );
        journal.record_io(allowed);
        expected.record_io(allowed);
        assert_eq!(
            journal.allowed_capture_io(8),
            MapsReadBudget::allowed_capture_io(&mut expected, 8)
        );
        for _ in 0..2 {
            assert_eq!(journal.spend(), expected.spend(1));
        }
        assert_eq!(
            journal.take_scan_stop_reason(),
            expected.take_scan_stop_reason()
        );
        journal.commit(&mut budget).unwrap();
        assert_eq!(
            budget.confirm_state_for_test(),
            expected.confirm_state_for_test()
        );
        assert_eq!(budget.window_exhaustions(), 1);
    }
    let mut budget = legacy(u64::MAX, 3)();
    let mut stale = BudgetJournal::new(&budget);
    stale.spend().unwrap();
    budget.spend(1).unwrap();
    assert_eq!(stale.commit(&mut budget), Err(DIVERGED));
    let mut budget = legacy(u64::MAX, 0)();
    assert!(budget.spend(1).is_err());
    let mut report = BudgetJournal::new(&budget);
    assert!(report.take_scan_stop_reason().is_some());
    assert!(budget.take_scan_stop_reason().is_some());
    assert_eq!(
        report.commit(&mut budget),
        Err(DIVERGED),
        "a consumed stop report must not be silently accepted"
    );
    let mut budget = legacy(u64::MAX, 0)();
    assert!(budget.spend(1).is_err());
    let empty = BudgetJournal::new(&budget);
    assert!(budget.take_scan_stop_reason().is_some());
    assert_eq!(
        empty.commit(&mut budget),
        Err(DIVERGED),
        "even an empty journal must reject report-only drift"
    );
}

/// Catches dropping only recorded answers while retaining a real speculative
/// pin, and charging physical rereads as additional accepted logical work.
#[test]
fn d3a_replay_mark_rejection_releases_before_reread() {
    let mut world = d3a_caller_world(&[1001, 1002, 1003, 1004]);
    let anon: String = (0..300u64)
        .map(|i| {
            let start = 0x5000_0000 + i * 0x2000;
            format!("{start:x}-{:x} rw-p 00000000 00:00 0 \n", start + 0x1000)
        })
        .collect();
    let first = world[&1001].confirm_maps.as_ref().unwrap().clone() + &anon;
    let heavy: String = (0..40u64)
        .map(|i| {
            line(
                0x1000_0000 + i * 0x2000,
                "r-xp",
                PROVIDER,
                "/usr/lib/softhsm/libsofthsm2.so",
            )
        })
        .collect();
    let idle = object_lines(0x2000_0000, LIBC, "/usr/lib/libc.so.6");
    for (pid, text) in [(1001, first.clone()), (1002, heavy), (1003, idle)] {
        world.get_mut(&pid).unwrap().phase_one =
            scopekit_procfs::maps::parse_maps(text.as_bytes()).unwrap();
        world.get_mut(&pid).unwrap().confirm_maps = Some(text);
    }
    let policy = SegmentPolicy::from_headroom(14, 2, world.len());
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    let mut oracle = None;
    for threads in [1, 2] {
        let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
        let make_io = || D3aIo {
            world: &world,
            events: events.clone(),
            exe_reads: Cell::new(0),
            stale_idle: None,
            bad_range: None,
            changed_generation: false,
            changed_exe: false,
            fail_at: None,
            panic_at: None,
        };
        let owner = ReservationOwner::new(policy);
        let ceiling = first.len() as u64 + 200;
        let mut budget = legacy(ceiling, 25)();
        let out = attribute_unselected_with_policy(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index(),
            &mut budget,
            policy,
            &owner,
            threads,
            &make_io,
        );
        assert_eq!(
            out.members
                .iter()
                .map(|member| member.pid)
                .collect::<Vec<_>>(),
            [1001]
        );
        assert_eq!(
            out.member_losses.keys().copied().collect::<Vec<_>>(),
            [1002, 1004]
        );
        assert!(
            out.member_losses
                .values()
                .all(|(loss, _)| *loss
                    == crate::discovery::sweep_attribution::AttributionLoss::Budget)
        );
        assert!(out.unexamined_objects.is_empty());
        let state = budget.confirm_state_for_test();
        assert_eq!(state.0.attempted_io_bytes, ceiling);
        assert_eq!(state.0.stop, None); // detailed I/O refusal is non-sticky
        assert_eq!(state.1, 2);
        if let Some((expected, expected_state)) = &oracle {
            assert_eq!(&out, expected);
            assert_eq!(&state, expected_state);
        } else {
            oracle = Some((out.clone(), state));
        }
        let events = events.lock().unwrap();
        let opens = events
            .events
            .iter()
            .filter(|event| **event == (1004, "pin"))
            .count();
        assert_eq!(
            opens,
            if threads == 2 { 2 } else { 1 },
            "the cell must exercise uncovered replay"
        );
        assert!(events.pins.is_empty());
        assert!(events.peak_pins <= policy.retained);
        assert_eq!(owner.snapshot().used, [0; 4]);
    }
}

/// Exercises the actual resource-aware one-PID helper used by phase D,
/// including unwind after pin acquisition, rather than its legacy wrapper.
#[test]
fn d3a_phase_d_helper_releases_immediate_resources() {
    use crate::discovery::sweep_attribution::AttributionLoss;
    let world = d3a_caller_world(&[1001]);
    let policy = SegmentPolicy::from_headroom(3, 4, world.len());
    for (stage, loss) in [
        ("pin", AttributionLoss::ConfirmUnreadable),
        ("before", AttributionLoss::ConfirmUnreadable),
        ("maps", AttributionLoss::ConfirmUnreadable),
        ("proof", AttributionLoss::MapFilesUnavailable),
        ("after", AttributionLoss::ConfirmUnreadable),
        ("start", AttributionLoss::ConfirmUnreadable),
    ] {
        let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
        let owner = ReservationOwner::new(policy);
        let mut io = D3aIo {
            world: &world,
            events: events.clone(),
            exe_reads: Cell::new(0),
            stale_idle: None,
            bad_range: None,
            changed_generation: false,
            changed_exe: false,
            fail_at: Some((1001, stage)),
            panic_at: None,
        };
        let confirmation = confirm_with_resources(
            &mut io,
            1001,
            &index().map_files_keys(),
            &mut legacy(u64::MAX, u64::MAX)(),
            Some(&owner.immediate()),
        );
        match confirmation {
            Confirmation::Lost(actual, _) => assert_eq!(actual, loss, "{stage}"),
            Confirmation::Confirmed(read) if stage == "proof" => {
                assert_eq!(
                    read.mapped[&(0x1000_1000, 0x1000_2000)],
                    crate::discovery::sweep_attribution::RangeProof::Unavailable(
                        "scripted proof unavailable".into()
                    )
                );
            }
            other => panic!("{stage}: {other:?}"),
        }
        assert!(events.lock().unwrap().pins.is_empty());
        assert_eq!(owner.snapshot().used, [0; 4]);
        assert!(owner.snapshot().peak_total <= 3);
    }
    for stage in ["maps", "proof", "after"] {
        let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
        let owner = ReservationOwner::new(policy);
        let mut io = D3aIo {
            world: &world,
            events: events.clone(),
            exe_reads: Cell::new(0),
            stale_idle: None,
            bad_range: None,
            changed_generation: false,
            changed_exe: false,
            fail_at: None,
            panic_at: Some((1001, stage)),
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            confirm_with_resources(
                &mut io,
                1001,
                &index().map_files_keys(),
                &mut legacy(u64::MAX, u64::MAX)(),
                Some(&owner.immediate()),
            )
        }));
        assert!(result.is_err());
        assert!(events.lock().unwrap().pins.is_empty());
        assert_eq!(owner.snapshot().used, [0; 4]);
    }
}

#[test]
fn d3a_r1_one_worker_stays_on_caller() {
    let world = d3a_caller_world(&[1001, 1002, 1003]);
    let policy = SegmentPolicy::from_headroom(6, 4, world.len());
    let (out, state, events, owner) = d3a_policy_run(&world, policy, 4, u64::MAX, None, None, None);
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [1001, 1002, 1003]
    );
    assert!(out.member_losses.is_empty());
    assert!(out.unexamined_objects.is_empty());
    assert_eq!(state.1, 3);
    let events = events.lock().unwrap();
    let caller = HashSet::from([std::thread::current().id()]);
    assert_eq!(
        events.prepare_threads, caller,
        "one-worker preparation must not spawn per PID"
    );
    assert_eq!(
        events.proof_threads, caller,
        "one-worker proof must stay on the caller"
    );
    assert!(events.pins.is_empty());
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert_eq!(owner.snapshot().peak[0], 1);
}

#[test]
fn d3a_r1_caller_queue_stops_after_later_record_panics() {
    let world = d3a_caller_world(&[1001, 1002, 1003, 1004, 1005, 1006]);
    let policy = SegmentPolicy::from_headroom(19, 4, world.len());
    assert_eq!((policy.workers, policy.retained), (4, 6));
    let owner = ReservationOwner::new(policy);
    let resources = owner.batch();
    let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
    let make_io = || D3aIo {
        world: &world,
        events: events.clone(),
        exe_reads: Cell::new(0),
        stale_idle: None,
        bad_range: None,
        changed_generation: false,
        changed_exe: false,
        fail_at: None,
        panic_at: Some((1003, "maps")),
    };
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    let index = index();
    let none = BTreeSet::new();
    let mut budget = legacy(u64::MAX, u64::MAX)();
    // With two executors and W=4, the caller owns positions0/2. Accepting
    // position0 queues position4; while waiting for the earlier worker's
    // reply, position2 panics. Position4 must never start after that panic.
    let (prepared, cancelled) = prepare_segment(
        &sweep,
        0..sweep.len(),
        &none,
        &none,
        &index,
        &index.map_files_keys(),
        &mut budget,
        policy,
        &resources,
        2,
        &make_io,
    );
    assert!(cancelled);
    assert_eq!(prepared.iter().map(|(at, _)| *at).collect::<Vec<_>>(), [0]);
    assert_eq!(budget.confirm_state_for_test().1, 1);
    assert_eq!(
        budget.confirm_state_for_test().0.attempted_io_bytes,
        world[&1001].confirm_maps.as_ref().unwrap().len() as u64
    );
    drop(prepared);
    let events = events.lock().unwrap();
    assert!(
        !events.events.iter().any(|(pid, _)| *pid >= 1005),
        "cancelled caller started another queued record"
    );
    assert!(events.requests.is_empty());
    assert!(events.pins.is_empty());
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert!(owner.snapshot().peak[0] <= policy.retained);
    assert!(owner.snapshot().peak[1] <= 2 * policy.workers);
    assert!(owner.snapshot().peak_total <= policy.headroom);
}

/// Run each phase independently so pthread calls2/3 refuse respectively its
/// first/second worker. The reviewer injector is attached only to this test
/// process, never the compiler; normal runs remain preservation controls.
fn d3a_r1_spawn_refusal_phase(preparation: bool) {
    let world = d3a_caller_world(&[1001, 1002, 1003]);
    let policy = SegmentPolicy::from_headroom(12, 3, world.len());
    let owner = ReservationOwner::new(policy);
    let resources = owner.batch();
    let events = std::sync::Arc::new(Mutex::new(D3aEvents::default()));
    let make_io = || D3aIo {
        world: &world,
        events: events.clone(),
        exe_reads: Cell::new(0),
        stale_idle: None,
        bad_range: None,
        changed_generation: false,
        changed_exe: false,
        fail_at: None,
        panic_at: None,
    };
    let sweep: Vec<_> = world
        .iter()
        .map(|(&pid, script)| (pid, script.phase_one.clone()))
        .collect();
    let index = index();
    let prove = index.map_files_keys();
    let none = BTreeSet::new();
    let mut budget = legacy(u64::MAX, u64::MAX)();
    let prepared = if preparation {
        let (prepared, cancelled) = prepare_segment(
            &sweep,
            0..sweep.len(),
            &none,
            &none,
            &index,
            &prove,
            &mut budget,
            policy,
            &resources,
            3,
            &make_io,
        );
        assert!(!cancelled, "spawn refusal must not cancel attribution");
        prepared
    } else {
        sweep
            .iter()
            .enumerate()
            .map(|(at, (pid, entries))| {
                let recorded = record(
                    *pid,
                    entries,
                    &none,
                    &none,
                    &index,
                    &prove,
                    &mut budget.shard_shadow(),
                    &resources,
                    &make_io,
                );
                let (prepared, journal) = preview(recorded, *pid, &prove, &budget, &resources);
                journal.commit(&mut budget).unwrap();
                (at, prepared)
            })
            .collect()
    };
    assert_eq!(prepared.len(), 3);
    let proven = prove_segment(
        prepared,
        &sweep,
        &resources,
        if preparation { 1 } else { 3 },
    )
    .unwrap();
    let mut out = SweepAttribution::default();
    for (at, prepared) in proven {
        let PreparedState::Confirm { io, plan } = prepared.state else {
            panic!("caller preparation lost")
        };
        let confirmation = finish_confirmation(
            &io,
            sweep[at].0,
            plan,
            prepared.mapped,
            Some(&resources),
            &mut budget,
        );
        let mut probe = FinishedProbe {
            confirmation: Some(confirmation),
            mapped: MappedIdentities::new(),
        };
        attribute_one(
            &mut out,
            sweep[at].0,
            &sweep[at].1,
            &none,
            &none,
            &index,
            &prove,
            &mut probe,
            &mut budget,
            AttributeGate::Replay,
        );
    }
    assert_eq!(
        out.members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [1001, 1002, 1003]
    );
    assert!(out.losses.is_empty());
    assert!(out.unexamined_objects.is_empty());
    assert_eq!(out.probed, 3);
    let state = budget.confirm_state_for_test();
    assert_eq!(state.1, 3);
    assert_eq!(
        state.0.attempted_io_bytes,
        world
            .values()
            .map(|script| script.confirm_maps.as_ref().unwrap().len() as u64)
            .sum::<u64>()
    );
    assert_eq!(state.0.stop, None);
    assert!(!state.0.stop_reported);
    let events = events.lock().unwrap();
    let mut requests = events.requests.clone();
    requests.sort_unstable();
    assert_eq!(
        requests,
        [
            (1001, 0x1000_1000, 0x1000_2000),
            (1002, 0x1000_1000, 0x1000_2000),
            (1003, 0x1000_1000, 0x1000_2000)
        ]
    );
    assert!(events.pins.is_empty());
    assert_eq!(events.peak_pins, 3);
    let threads = if preparation {
        &events.prepare_threads
    } else {
        &events.proof_threads
    };
    if let Ok(fail_at) = std::env::var("D3A_REVIEW_FAIL_PTHREAD_AT") {
        let expected = match fail_at.as_str() {
            "2" => 1,
            "3" => 2,
            _ => panic!("control requires refusal at first/second worker"),
        };
        assert_eq!(
            threads.len(),
            expected,
            "partial pool must be used with caller fallback"
        );
        assert!(threads.contains(&std::thread::current().id()));
    }
    assert_eq!(owner.snapshot().used, [0; 4]);
    assert!(owner.snapshot().peak[0] <= policy.retained);
    assert!(owner.snapshot().peak[1] <= 2 * policy.workers);
    assert!(owner.snapshot().peak_total <= policy.headroom);
}

#[test]
fn d3a_r1_prepare_spawn_refusal_keeps_segment() {
    d3a_r1_spawn_refusal_phase(true);
}

#[test]
fn d3a_r1_proof_spawn_refusal_keeps_segment() {
    d3a_r1_spawn_refusal_phase(false);
}

#[test]
fn preview_reuses_worker_proof_ranges() {
    let world = world(90);
    let threads = Mutex::new(HashSet::new());
    let make_io = || FakeIo {
        world: &world,
        exe_reads: Cell::new(0),
        pid: Cell::new(0),
        threads: &threads,
    };
    let sweep: Vec<(u32, Vec<MapEntry>)> = world
        .iter()
        .map(|(pid, script)| (*pid, script.phase_one.clone()))
        .collect();
    let selected: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| pid % 41 == 0)
        .collect();
    let unavailable: BTreeSet<u32> = sweep
        .iter()
        .map(|(pid, _)| *pid)
        .filter(|pid| pid % 43 == 1)
        .collect();
    let index = index();
    let mut budget = legacy(u64::MAX, u64::MAX)();
    let policy = SegmentPolicy::from_headroom(64, 4, sweep.len());
    let owner = ReservationOwner::new(policy);
    let (out, recomputes) = count_preview_recomputes_for_test(|| {
        attribute_unselected_with_policy(
            &sweep,
            &unavailable,
            &selected,
            &index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
        )
    });
    assert!(out.members.len() > 10, "the confirm arm must run: {out:?}");
    assert_eq!(recomputes, 0, "preview must reuse worker proof ranges");
}

#[test]
fn witness_window_covers_its_budget() {
    // RED: the per-pass witness window covers one budget of
    // consecutive refused candidates, whatever the budget is.
    for index in 0..300usize {
        assert!(
            super::witness_window_member(index, 0, 300, 1024),
            "a no-route budget covers every refused candidate: {index}"
        );
        assert_eq!(
            super::witness_window_member(index, 0, 300, 8),
            index < 8,
            "the kernel-pass budget still covers exactly eight: {index}"
        );
    }
}

/// A process that maps memory while its confirmation reads is confirmed all
/// the same; one whose listing never settles is a named loss, not a
/// conclusion from what the torn listing happens to show.
#[test]
fn a_torn_confirmation_listing_is_read_again_and_never_believed() {
    let world_torn = |opens: usize| {
        let world = world(120);
        for script in world.values() {
            script.torn_opens.store(opens, Ordering::Relaxed);
        }
        world
    };
    let budget = legacy(u64::MAX, u64::MAX);
    for shards in [1, 4] {
        let settled = run(&world_torn(0), shards, &budget).attribution;
        let once = run(&world_torn(1), shards, &budget).attribution;
        assert_eq!(once, settled, "{shards} shards");
        let always = run(&world_torn(usize::MAX), shards, &budget).attribution;
        assert!(always.members.len() < settled.members.len());
        assert!(
            always
                .member_losses
                .values()
                .any(|(loss, reason)| *loss == AttributionLoss::ConfirmUnreadable
                    && reason == TORN_MAPS_REASON),
            "{shards} shards: {:?}",
            always.member_losses
        );
    }
}
