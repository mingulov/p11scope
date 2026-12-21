
#[test]
fn nested_confirm_without_pidfd_fails_closed_without_target_run() {
    // The pidfd-less nested confirm (exhaustion, seccomp, denial) must
    // not run: a whole-system walk over a permissive bitmap would
    // attribute by cross-domain numeric pid lookup. The witness
    // refuses userspace proof by construction, so this honest gap —
    // never a numeric join on the colliding scripted tgid — is the
    // only exact answer.
    let out = nested_pidfd_cell(false, true);
    assert_userspace_mapped(&out.confirmation);
    assert_eq!(
        out.fallback,
        [(6100, segment_range(0).0, segment_range(0).1)],
        "the refused request falls back inside its original pin"
    );
    assert!(
        out.scopes.is_empty(),
        "a refused nested confirm wrote scope: {:?}",
        out.scopes
    );
    assert_eq!(
        out.concrete_runs, 0,
        "a refused nested confirm ran the iterator"
    );
    assert_eq!(out.outcomes, 0, "a refused nested confirm recorded a run");
    assert_eq!(
        out.attempts, 0,
        "a refused nested confirm counted an attempt"
    );
    assert!(out.failed_target.is_none(), "a refusal demoted the pass");
    assert_eq!(
        out.per_pid.get(&6100),
        Some(&KernelFallbackReason::Scope),
        "the refusal names its cause per request: {:?}",
        out.per_pid
    );
    assert_eq!(
        out.totals,
        KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(KernelFallbackReason::Scope),
        }
    );
}

#[test]
fn nested_confirm_with_pidfd_still_promotes_by_kernel() {
    // Healthy twin: the pidfd-bound nested promotion proves the sole
    // emitter by construction, so the fail-closed gate must not touch
    // it. The same colliding scripted tgid proves by kernel here.
    let out = nested_pidfd_cell(true, true);
    assert_kernel_slot(&out.confirmation, Slot(0));
    assert_eq!(out.attempts, 1, "the promotion did not run exactly once");
    assert_eq!(out.concrete_runs, 1, "the promotion ran no iterator");
    assert_eq!(out.scopes.len(), 1, "the promotion recorded no run");
    assert!(out.failed_target.is_none());
    assert!(
        out.fallback.is_empty(),
        "the promotion fell back: {:?}",
        out.fallback
    );
    assert_eq!(
        out.totals,
        KernelFallbackTotals {
            passes: 0,
            pids: 0,
            keys: 0,
            first_reason: None,
        }
    );
}

/// pidfd_open resolves in the observer's namespace while request pids
/// come from the mounted /proc: with a foreign /proc (allowed for
/// --system scans) the pidfd could bind the wrong task, so even a
/// pidfd-carrying confirm must fail closed without a target run.
#[test]
fn foreign_proc_confirm_with_pidfd_fails_closed_without_target_run() {
    let numbering = crate::pidns::PidNumbering {
        observer: crate::pidns::ObserverPidNs::Initial,
        proc_view: crate::pidns::ProcView::Foreign("test foreign /proc".into()),
    };
    let out = numbered_pidfd_cell(true, numbering);
    assert_userspace_mapped(&out.confirmation);
    assert_eq!(
        out.fallback,
        [(6100, segment_range(0).0, segment_range(0).1)],
        "the refused request falls back inside its original pin"
    );
    assert!(
        out.scopes.is_empty(),
        "a refused foreign-/proc confirm wrote scope: {:?}",
        out.scopes
    );
    assert_eq!(
        out.concrete_runs, 0,
        "a refused foreign-/proc confirm ran the iterator"
    );
    assert_eq!(
        out.outcomes, 0,
        "a refused foreign-/proc confirm recorded a run"
    );
    assert_eq!(
        out.attempts, 0,
        "a refused foreign-/proc confirm counted an attempt"
    );
    assert!(out.failed_target.is_none(), "a refusal demoted the pass");
    assert_eq!(
        out.per_pid.get(&6100),
        Some(&KernelFallbackReason::Scope),
        "the refusal names its cause per request: {:?}",
        out.per_pid
    );
    assert_eq!(
        out.totals,
        KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(KernelFallbackReason::Scope),
        }
    );
}

/// The nested-observer twin: a foreign /proc voids the pidfd binding
/// whichever namespace the observer runs in.
#[test]
fn nested_foreign_proc_confirm_with_pidfd_fails_closed_without_target_run() {
    let numbering = crate::pidns::PidNumbering {
        observer: crate::pidns::ObserverPidNs::Nested,
        proc_view: crate::pidns::ProcView::Foreign("test foreign /proc".into()),
    };
    let out = numbered_pidfd_cell(true, numbering);
    assert_userspace_mapped(&out.confirmation);
    assert!(
        out.scopes.is_empty(),
        "a refused nested foreign-/proc confirm wrote scope: {:?}",
        out.scopes
    );
    assert_eq!(
        out.concrete_runs, 0,
        "a refused nested foreign-/proc confirm ran the iterator"
    );
    assert_eq!(
        out.attempts, 0,
        "a refused nested foreign-/proc confirm counted an attempt"
    );
    assert!(out.failed_target.is_none(), "a refusal demoted the pass");
    assert_eq!(
        out.per_pid.get(&6100),
        Some(&KernelFallbackReason::Scope),
        "the refusal names its cause per request: {:?}",
        out.per_pid
    );
}

#[test]
fn agreed_confirm_without_pidfd_still_runs_whole_system() {
    // Numbering twin: without a nested observer the numeric lookup is
    // same-domain, so a pidfd-less confirm still runs whole-system and
    // proves by kernel. The gate is nested-only.
    let out = nested_pidfd_cell(false, false);
    assert_kernel_slot(&out.confirmation, Slot(0));
    assert_eq!(out.attempts, 1, "the whole-system run did not count");
    assert_eq!(out.concrete_runs, 1);
    assert_eq!(out.scopes.len(), 1);
    assert!(
        out.fallback.is_empty(),
        "the whole-system run fell back: {:?}",
        out.fallback
    );
}

#[test]
fn nested_multi_confirm_without_pidfd_fails_closed_without_target_run() {
    // The multi-request shape never promotes either, so the same gate
    // refuses it before any whole-system walk.
    use super::super::confirm_shards::SegmentProof as _;
    const FIRST: u32 = 6200;
    const SECOND: u32 = 6201;
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let (world_map, identities) = d3c_world_map(&world, &[(FIRST, vec![0]), (SECOND, vec![0])]);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        1,
        16,
        2,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            1,
            &[(FIRST, segment_range(0), 0), (SECOND, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, refused) = d3c_index(&world);
    assert!(refused.is_empty());
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let resources = pass.owner.batch();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let mut io = TogglePidfdIo {
        inner: SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        offer_pidfd: false,
    };
    let first = super::super::sweep_attribution::prepare_confirmation(
        &mut io,
        FIRST,
        &prove_set,
        &mut budget,
        Some(&resources),
    )
    .expect("the first request prepares");
    let second = super::super::sweep_attribution::prepare_confirmation(
        &mut io,
        SECOND,
        &prove_set,
        &mut budget,
        Some(&resources),
    )
    .expect("the second request prepares");
    let plans = [(FIRST, first), (SECOND, second)];
    let batch = super::super::confirm_shards::accepted_batch_for_test(&plans);
    assert!(
        batch
            .requests()
            .iter()
            .all(|request| request.pidfd().is_none()),
        "the multi-request batch carries no pidfd to promote"
    );
    let decision =
        crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), || {
            probe.segment_proof().prove(&batch, &mut budget, &resources)
        });
    assert!(
        matches!(decision, ProofDecision::Userspace(RunFailure::Scope)),
        "a nested multi-request batch ran instead of refusing"
    );
    drop(decision);
    drop(batch);
    drop(probe);
    assert_eq!(installed.target_attempts, 0);
    assert!(installed.failed_target.is_none());
    drop(installed);
    let trace = pass.runs.lock().unwrap();
    assert!(
        trace.scopes.is_empty(),
        "a refused batch wrote scope: {:?}",
        trace.scopes
    );
    assert_eq!(trace.concrete_runs, 0);
    assert!(trace.outcomes.is_empty());
    drop(trace);
    assert_eq!(
        session.fallback_totals(),
        KernelFallbackTotals {
            passes: 1,
            pids: 2,
            keys: 1,
            first_reason: Some(KernelFallbackReason::Scope),
        }
    );
}

#[test]
fn d3c_wrong_batch_or_pass_cannot_reuse_verdict() {
    // Batch 2 must not serve batch 1's verdicts: its PID is unvisited, so
    // it falls back inside its own pin while batch 1 stays kernel-positive.
    let batches = segment_cell(
        &[(5501, vec![0]), (5502, vec![0])],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[5501], 0)),
            FixtureTarget::Bytes(target_stream(&[])),
        ],
    );
    assert_eq!(
        batches
            .out
            .members
            .iter()
            .map(|member| member.pid)
            .collect::<Vec<_>>(),
        [5501, 5502]
    );
    assert_eq!(batches.charges, 2);
    assert_eq!(batches.attempts, 2);
    assert_eq!(batches.runs.lock().unwrap().scopes.len(), 2);
    assert_eq!(
        batches.events.lock().unwrap().fallback,
        [(5502, segment_range(0).0, segment_range(0).1)],
        "the second batch reused the first batch's verdicts"
    );
    assert_eq!(
        batches.fallback,
        KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(KernelFallbackReason::Unvisited),
        }
    );

    // A new pass with a new installation cannot serve the old verdicts: its
    // slot is uninstalled, so it falls back without running at all.
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let (world_map, identities) = d3c_world_map(&world, &[(5601, vec![0]), (5602, vec![0])]);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        1,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            1,
            &[(5601, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let first = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        5601,
        &mut budget,
    );
    assert_kernel_slot(&first, Slot(0));
    drop(probe);
    drop(installed);
    let bad_shape = crate::attach::identity_iter::ANCHOR_BAD_SHAPE;
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        2,
        16,
        1,
        &[(0, bad_shape, 0), (1, bad_shape, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            2,
            &[(5602, segment_range(0), 0)],
        ))],
        deadline,
    );
    let runs_before = pass.runs.lock().unwrap().scopes.len();
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let second = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        5602,
        &mut budget,
    );
    assert_userspace_mapped(&second);
    assert_eq!(
        pass.runs.lock().unwrap().scopes.len(),
        runs_before,
        "the new pass served the old installation's verdicts"
    );
    drop(probe);
    assert_eq!(installed.target_attempts, 0);
    drop(installed);
    assert_eq!(
        session.fallback.totals(),
        KernelFallbackTotals {
            passes: 1,
            pids: 1,
            keys: 1,
            first_reason: Some(KernelFallbackReason::AnchorNotInstalled),
        }
    );
}

#[test]
fn d3c_invalid_stream_sticks_across_passes() {
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let (world_map, identities) = d3c_world_map(&world, &[(5201, vec![0]), (5202, vec![0])]);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let mut bad = gen_target(1, &[(5201, segment_range(0), 0)]);
    bad[0] = 0;
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        1,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(bad)],
        deadline,
    );
    let runs = pass.runs.clone();
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let poisoned = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &runs,
        &pass.owner,
        &prove_set,
        5201,
        &mut budget,
    );
    assert_userspace_mapped(&poisoned);
    assert_eq!(budget.work_units_count(), 1);
    drop(probe);
    assert_eq!(installed.failed_target, Some(RunFailure::StreamInvalid));
    assert_eq!(installed.target_attempts, 1);
    drop(installed);
    assert_eq!(session.sticky, Some(KernelSticky::StreamInvalid));

    // The next pass installs cleanly and offers valid bytes, but the sticky
    // session failure refuses every target run.
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        2,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            2,
            &[(5202, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let stuck = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &runs,
        &pass.owner,
        &prove_set,
        5202,
        &mut budget,
    );
    assert_userspace_mapped(&stuck);
    assert_eq!(budget.work_units_count(), 1);
    drop(probe);
    assert_eq!(installed.target_attempts, 0);
    drop(installed);
    assert_eq!(
        runs.lock().unwrap().scopes.len(),
        1,
        "a sticky invalid stream attempted another target run"
    );
    assert_eq!(
        events.lock().unwrap().fallback.len(),
        2,
        "sticky fallback did not stay inside the original pins"
    );
    assert_eq!(
        session.fallback.totals(),
        KernelFallbackTotals {
            passes: 2,
            pids: 2,
            keys: 2,
            first_reason: Some(KernelFallbackReason::StreamInvalid),
        }
    );
}

#[test]
fn d3c_three_attempted_deadlines_become_sticky() {
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let pids: Vec<(u32, Vec<usize>)> = (0..4).map(|i| (5210 + i, vec![0])).collect();
    let (world_map, identities) = d3c_world_map(&world, &pids);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    let mut runs_seen = 0usize;
    for (pass_no, pid) in [5210, 5211, 5212].into_iter().enumerate() {
        let generation = pass_no as u64 + 1;
        let (mut installed, pass) = d3c_install(
            &world,
            &mut session,
            generation,
            16,
            1,
            &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
            vec![FixtureTarget::Deadline(gen_target(
                generation,
                &[(pid, segment_range(0), 0)],
            ))],
            deadline,
        );
        let (mut index, _) = d3c_index(&world);
        let prove_set = index.map_files_keys();
        let mut budget = CaptureWorkBudget::default();
        let mut probe = KernelMemberProbe::new(
            &mut installed,
            SegmentIo {
                world: &world_map,
                identities: &identities,
                events: events.clone(),
                runs: pass.runs.clone(),
                owner: pass.owner.clone(),
                exe_reads: Cell::new(0),
                imm_base: pass.owner.state_for_test().0[3],
            },
            deadline,
        );
        probe.install_expectations(&mut index).unwrap();
        let late = d3c_packet(
            probe.segment_proof(),
            &world_map,
            &identities,
            &events,
            &pass.runs,
            &pass.owner,
            &prove_set,
            pid,
            &mut budget,
        );
        runs_seen = pass.runs.lock().unwrap().scopes.len();
        assert_userspace_mapped(&late);
        assert_eq!(budget.work_units_count(), 1);
        drop(probe);
        assert_eq!(installed.failed_target, Some(RunFailure::Deadline));
        assert_eq!(installed.target_attempts, 1);
        drop(installed);
        assert_eq!(session.consecutive_deadlines, generation as u32);
    }
    assert_eq!(
        session.sticky,
        Some(KernelSticky::Deadlines),
        "three consecutive attempted deadlines did not stick"
    );
    assert_eq!(runs_seen, 3);

    // The fourth pass offers valid bytes but must not run.
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        4,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            4,
            &[(5213, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let stuck = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        5213,
        &mut budget,
    );
    assert_userspace_mapped(&stuck);
    drop(probe);
    assert_eq!(installed.target_attempts, 0);
    drop(installed);
    assert_eq!(
        pass.runs.lock().unwrap().scopes.len(),
        3,
        "the deadline-stuck session attempted another target run"
    );
    assert_eq!(
        session.fallback.totals(),
        KernelFallbackTotals {
            passes: 4,
            pids: 4,
            keys: 4,
            first_reason: Some(KernelFallbackReason::Deadline),
        }
    );
}

#[test]
fn witness_reset_clears_deadlines_but_not_stream_invalid() {
    // Each witness query resets its deadline streak first: a Deadlines
    // stick clears, a StreamInvalid stick survives, and the counter
    // always clears.
    let mut session = fixture_session();
    session.consecutive_deadlines = 2;
    session.sticky = Some(KernelSticky::Deadlines);
    session.reset_witness_deadline_streak();
    assert_eq!(session.consecutive_deadlines, 0);
    assert_eq!(session.sticky, None);
    session.consecutive_deadlines = 5;
    session.sticky = Some(KernelSticky::StreamInvalid);
    session.reset_witness_deadline_streak();
    assert_eq!(session.consecutive_deadlines, 0);
    assert_eq!(session.sticky, Some(KernelSticky::StreamInvalid));
}

#[test]
fn witness_three_overdue_then_proves() {
    // Twin to the sticky sweep test: three overdue witness queries
    // (each reset first, like the witness path) never stick, so the
    // fourth query with valid bytes runs and proves instead of
    // blacking out.
    let world = d3c_world();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut session = fixture_session();
    let pids: Vec<(u32, Vec<usize>)> = (0..4).map(|i| (5210 + i, vec![0])).collect();
    let (world_map, identities) = d3c_world_map(&world, &pids);
    let events = Arc::new(std::sync::Mutex::new(SegmentEvents::default()));
    for (pass_no, pid) in [5210, 5211, 5212].into_iter().enumerate() {
        session.reset_witness_deadline_streak();
        let generation = pass_no as u64 + 1;
        let (mut installed, pass) = d3c_install(
            &world,
            &mut session,
            generation,
            16,
            1,
            &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
            vec![FixtureTarget::Deadline(gen_target(
                generation,
                &[(pid, segment_range(0), 0)],
            ))],
            deadline,
        );
        let (mut index, _) = d3c_index(&world);
        let prove_set = index.map_files_keys();
        let mut budget = CaptureWorkBudget::default();
        let mut probe = KernelMemberProbe::new(
            &mut installed,
            SegmentIo {
                world: &world_map,
                identities: &identities,
                events: events.clone(),
                runs: pass.runs.clone(),
                owner: pass.owner.clone(),
                exe_reads: Cell::new(0),
                imm_base: pass.owner.state_for_test().0[3],
            },
            deadline,
        );
        probe.install_expectations(&mut index).unwrap();
        let late = d3c_packet(
            probe.segment_proof(),
            &world_map,
            &identities,
            &events,
            &pass.runs,
            &pass.owner,
            &prove_set,
            pid,
            &mut budget,
        );
        assert_userspace_mapped(&late);
        drop(probe);
        assert_eq!(installed.failed_target, Some(RunFailure::Deadline));
        drop(installed);
        assert_eq!(session.consecutive_deadlines, 1);
        assert_eq!(session.sticky, None);
    }
    // The fourth query resets like the others, then runs and proves.
    session.reset_witness_deadline_streak();
    let (mut installed, pass) = d3c_install(
        &world,
        &mut session,
        4,
        16,
        1,
        &[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)],
        vec![FixtureTarget::Bytes(gen_target(
            4,
            &[(5213, segment_range(0), 0)],
        ))],
        deadline,
    );
    let (mut index, _) = d3c_index(&world);
    let prove_set = index.map_files_keys();
    let mut budget = CaptureWorkBudget::default();
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        SegmentIo {
            world: &world_map,
            identities: &identities,
            events: events.clone(),
            runs: pass.runs.clone(),
            owner: pass.owner.clone(),
            exe_reads: Cell::new(0),
            imm_base: pass.owner.state_for_test().0[3],
        },
        deadline,
    );
    probe.install_expectations(&mut index).unwrap();
    let proved = d3c_packet(
        probe.segment_proof(),
        &world_map,
        &identities,
        &events,
        &pass.runs,
        &pass.owner,
        &prove_set,
        5213,
        &mut budget,
    );
    assert_kernel_slot(&proved, Slot(0));
    drop(probe);
    assert_eq!(installed.failed_target, None);
    assert_eq!(installed.target_attempts, 1);
    drop(installed);
    assert_eq!(
        pass.runs.lock().unwrap().scopes.len(),
        4,
        "the fourth witness query must run after three overdue"
    );
    assert_eq!(session.consecutive_deadlines, 0);
    assert_eq!(session.sticky, None);
}
