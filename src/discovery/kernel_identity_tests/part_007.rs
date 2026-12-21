
fn member_cell(spec: MemberCellSpec) -> MemberObservation {
    assert_eq!(spec.mint.len(), spec.outcomes.len());
    let dir = tempfile::tempdir().unwrap();
    let (file, provider) = opened(dir.path(), "provider.so");
    drop(file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("provider.so"),
        None,
        1,
        "member-custody-fixture",
    );
    let id = pins.pinned().next().unwrap().id;
    let (held, examined) = opened(dir.path(), "examined.so");
    let children: Vec<SleepChild> = spec.mint.iter().map(|_| SleepChild::spawn()).collect();
    let pids: Vec<u32> = children.iter().map(SleepChild::pid).collect();
    let ranges: Vec<(u64, u64)> = pids
        .iter()
        .enumerate()
        .map(|(position, _)| segment_range(position))
        .collect();
    // Scripted target bytes per request: Slot verdicts keyed by the real
    // child pid (the member run emits the TGID), or a scripted failure.
    let steps: Vec<FixtureTarget> = spec
        .outcomes
        .iter()
        .enumerate()
        .filter_map(|(position, outcome)| match outcome {
            MemberOutcome::Slot => Some(FixtureTarget::Bytes(target_stream(&[(
                pids[position],
                ranges[position],
                0,
            )]))),
            MemberOutcome::Failure(reason) => Some(FixtureTarget::Failure(*reason)),
            MemberOutcome::NoRead => None,
        })
        .collect();
    let entries: Vec<Vec<MapEntry>> = pids
        .iter()
        .enumerate()
        .map(|(position, _)| {
            vec![MapEntry {
                start: ranges[position].0,
                end: ranges[position].1,
                permissions: *b"r-xp",
                file_offset: 0,
                device: provider.key.device,
                inode: provider.key.inode,
                raw_path: Some(b"/fixture/provider.so".to_vec()),
            }]
        })
        .collect();
    // The multi prove runs once over all requests: merge every
    // request's records into one scripted run.
    let multi_steps = vec![FixtureTarget::Bytes(target_stream(
        &spec
            .mint
            .iter()
            .enumerate()
            .filter(|(_, mint)| !**mint)
            .map(|(position, _)| (pids[position], ranges[position], 0))
            .collect::<Vec<_>>(),
    ))];
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 1);
    let mut custody = ExaminedCustody::new(owner.clone(), BTreeMap::new());
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(scan, examined, held));
    let mut session = fixture_session();
    let runs = if let SessionObject::Fixture {
        anchor,
        target_steps,
        target_trace,
        ..
    } = &mut session.object
    {
        *anchor = anchor_stream(&[(0, ANCHOR_OK, 0), (1, ANCHOR_OK, 0)]);
        *target_steps.borrow_mut() = if spec.multi { multi_steps } else { steps }.into();
        target_trace.clone()
    } else {
        unreachable!()
    };
    custody
        .reconcile(SegmentPolicy::from_headroom(64, 2, spec.mint.len()))
        .unwrap();
    let pass = AnchorPass::prepare(&pins, [(provider.key, id)], custody);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut installed = session.install_anchors(pass, 1, deadline).unwrap();
    // Config failure starts after installation: the install itself
    // must succeed so the proves exercise the member path.
    if spec.fail_config {
        if let SessionObject::Fixture {
            fail_config,
            fail_config_after,
            ..
        } = &mut installed.session.object
        {
            *fail_config = true;
            *fail_config_after = spec.fail_config_after;
        } else {
            unreachable!()
        }
    }
    let (mut index, refused) = KnownKeyIndex::build(
        [(provider.key, Some(id))],
        &BTreeMap::from([(provider.key, id)]),
        [examined],
        &AdapterChecks(provider.identity, Some(0x01021994)),
    );
    assert!(refused.is_empty());
    let mut probe = KernelMemberProbe::new(
        &mut installed,
        MemberIo::canned(
            vec![],
            provider.identity,
            false,
            Rc::new(RefCell::new(vec![])),
        ),
        deadline,
    );
    if let Some(threshold) = spec.threshold {
        probe = probe.with_auto_threshold(threshold);
    }
    probe.install_expectations(&mut index).unwrap();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let fallback_reads = Rc::new(RefCell::new(Vec::new()));
    let resources = owner.batch();
    let prove_set = BTreeSet::from([provider.key]);
    let mut confirmations = Vec::new();
    let mut answers = Vec::new();
    if spec.multi {
        use super::super::confirm_shards::SegmentProof as _;
        use super::super::confirm_shards::accepted_batch_for_test;
        let mut ios: Vec<MemberIo> = spec
            .mint
            .iter()
            .enumerate()
            .map(|(position, mint)| {
                MemberIo::canned(
                    entries[position].clone(),
                    provider.identity,
                    *mint,
                    fallback_reads.clone(),
                )
            })
            .collect();
        let mut plans = Vec::new();
        for (position, io) in ios.iter_mut().enumerate() {
            let prepared = super::super::sweep_attribution::prepare_confirmation(
                io,
                pids[position],
                &prove_set,
                &mut budget,
                Some(&resources),
            )
            .expect("member request prepares");
            plans.push((pids[position], prepared));
        }
        let batch = accepted_batch_for_test(&plans);
        let decision = probe.segment_proof().prove(&batch, &mut budget, &resources);
        for position in 0..plans.len() {
            answers.push(decision.answer(&batch, position).cloned());
        }
        drop(batch);
        // Emulate the segment driver for unanswered requests: prove by
        // userspace exactly as `prove_and_finish_prepared` would.
        for (position, answer) in answers.iter().enumerate() {
            if answer.is_none() {
                let mapped = super::super::sweep_attribution::read_ranges_reserved(
                    &mut ios[position],
                    pids[position],
                    &plans[position].1.ranges,
                    Some(&resources),
                );
                assert!(
                    mapped.values().all(|proof| matches!(
                        proof,
                        super::super::sweep_attribution::RangeProof::MapFiles(_)
                    )),
                    "unanswered request proves by userspace: {mapped:?}"
                );
            }
        }
        drop(plans);
        drop(ios);
    } else {
        for (position, mint) in spec.mint.iter().enumerate() {
            let mut io = MemberIo::canned(
                entries[position].clone(),
                provider.identity,
                *mint,
                fallback_reads.clone(),
            );
            let prepared = super::super::sweep_attribution::prepare_confirmation(
                &mut io,
                pids[position],
                &prove_set,
                &mut budget,
                Some(&resources),
            )
            .expect("member request prepares");
            confirmations.push(super::super::confirm_shards::prove_and_finish_prepared(
                &mut io,
                pids[position],
                prepared,
                probe.segment_proof(),
                &resources,
                &mut budget,
            ));
        }
    }
    let attempts = installed.target_attempts;
    let failed_target = installed.failed_target;
    let binding_valid = installed.session.binding.is_some();
    let per_pid = installed
        .session
        .fallback
        .current
        .as_ref()
        .map(|pass| pass.per_pid.clone())
        .unwrap_or_default();
    drop(installed);
    let fallback = session.fallback_totals();
    let trace = runs.lock().unwrap();
    let observation = MemberObservation {
        confirmations,
        answers,
        pids,
        attempts,
        failed_target,
        fallback,
        tids: trace.tids.clone(),
        pidfds: trace.pidfds.clone(),
        scopes: trace.scopes.clone(),
        config_writes: trace.config_writes.clone(),
        per_pid,
        binding_valid,
        fallback_reads: fallback_reads.borrow().clone(),
    };
    drop(children);
    observation
}

#[test]
fn tid_run_encoding_uses_tid_only() {
    let out = member_cell(MemberCellSpec {
        mint: vec![true],
        outcomes: vec![MemberOutcome::Slot],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    assert_eq!(out.confirmations.len(), 1);
    assert_kernel_slot(&out.confirmations[0], Slot(0));
    // The run carried the member's (tgid, tid) with no pidfd and no
    // scope write: TID selection only.
    assert_eq!(out.tids.len(), 1);
    let (tgid, tid) = out.tids[0].expect("member run records its target");
    assert_eq!(tgid, tid, "leader-as-member fixture");
    assert_eq!(out.pidfds, [None]);
    // The run executed under the stale install scope (the observer),
    // never a replaced batch scope: member runs write no scope.
    assert_eq!(out.scopes, [BTreeSet::from([std::process::id()])]);
    assert_ne!(out.pids[0], std::process::id());
    assert_eq!(out.attempts, 1);
    assert!(out.failed_target.is_none());
    // Exactly one config write plus its reset: install, target, zeroed.
    assert_eq!(out.config_writes.len(), 3);
    let install = &out.config_writes[0];
    assert_eq!((install.target_tgid, install.target_tid), (0, 0));
    let target = &out.config_writes[1];
    assert_eq!(target.generation, 1);
    assert_eq!((target.target_tgid, target.target_tid), (tgid, tid));
    assert_eq!(target.observer_tgid, std::process::id());
    let reset = &out.config_writes[2];
    assert_eq!((reset.target_tgid, reset.target_tid), (0, 0));
    assert!(out.fallback.passes == 0 && out.fallback.pids == 0 && out.fallback.keys == 0);
    assert!(out.fallback.first_reason.is_none());
    assert!(out.fallback_reads.is_empty(), "no userspace proof reads");
}

#[test]
fn tid_run_zeroes_target_fields_on_other_runs() {
    let out = member_cell(MemberCellSpec {
        mint: vec![false, true, false],
        outcomes: vec![
            MemberOutcome::Slot,
            MemberOutcome::Slot,
            MemberOutcome::Slot,
        ],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    assert_eq!(out.confirmations.len(), 3);
    for confirmation in &out.confirmations {
        assert_kernel_slot(confirmation, Slot(0));
    }
    // Only the member run selected by TID; the ordinary runs wrote
    // scope instead and never touched the target fields.
    assert_eq!(out.tids.len(), 3);
    assert!(out.tids[0].is_none() && out.tids[2].is_none());
    assert!(out.tids[1].is_some());
    assert_eq!(out.pidfds, [None, None, None]);
    // Ordinary runs replace the scope; the member run in the middle
    // executed under the stale first scope and replaced nothing.
    assert_eq!(
        out.scopes,
        [
            BTreeSet::from([out.pids[0]]),
            BTreeSet::from([out.pids[0]]),
            BTreeSet::from([out.pids[2]]),
        ]
    );
    assert_eq!(out.config_writes.len(), 3, "ordinaries add no config write");
    for (position, config) in out.config_writes.iter().enumerate() {
        if position == 1 {
            assert_ne!(
                (config.target_tgid, config.target_tid),
                (0, 0),
                "the member write names its target"
            );
        } else {
            assert_eq!((config.target_tgid, config.target_tid), (0, 0));
        }
    }
    assert_eq!(out.attempts, 3);
}

#[test]
fn zombie_request_in_batch_is_named_zombie_batch_fallback() {
    let out = member_cell(MemberCellSpec {
        mint: vec![true, false],
        outcomes: vec![MemberOutcome::Slot, MemberOutcome::Slot],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: true,
    });
    assert_eq!(out.answers.len(), 2);
    // The zombie-group request cannot run inside a shared batch: it
    // answers nothing and falls back under its own name, while the
    // ordinary request still proves by kernel.
    assert!(
        out.answers[0].is_none(),
        "zombie request answers nothing in a shared batch"
    );
    let ordinary = out.answers[1].as_ref().expect("ordinary request proves");
    assert!(
        ordinary.values().all(|proof| {
            *proof == super::super::sweep_attribution::RangeProof::Kernel(Slot(0))
        }),
        "ordinary request still proves by kernel: {ordinary:?}"
    );
    assert_eq!(out.tids, [None], "the shared run is not a TID run");
    assert_eq!(out.attempts, 1);
    // The name stays in the oracle: per-request ZombieBatch with its
    // label, while the surfaced first reason never carries it.
    let (zombie_pid, _) = out
        .per_pid
        .iter()
        .find(|(_, reason)| **reason == KernelFallbackReason::ZombieBatch)
        .expect("zombie request named in the oracle");
    assert_eq!(KernelFallbackReason::ZombieBatch.label(), "zombie_batch");
    assert!(
        out.fallback_reads
            .iter()
            .any(|(pid, _, _)| pid == zombie_pid),
        "zombie request falls back to userspace proof"
    );
    assert_eq!(out.fallback.passes, 1);
    assert_eq!(out.fallback.pids, 1);
    assert_eq!(out.fallback.keys, 1);
    assert_ne!(
        out.fallback.first_reason,
        Some(KernelFallbackReason::ZombieBatch),
        "zombie_batch never surfaces: {:?}",
        out.fallback.first_reason
    );
}

#[test]
fn auto_single_member_run_is_below_threshold() {
    let out = member_cell(MemberCellSpec {
        mint: vec![true],
        outcomes: vec![MemberOutcome::Slot],
        threshold: Some(2_400),
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    // A single member run never clears the auto gate: no run, no
    // target write, userspace proof under the threshold name.
    assert_eq!(
        out.fallback.first_reason,
        Some(KernelFallbackReason::BelowThreshold)
    );
    assert_eq!(
        KernelFallbackReason::BelowThreshold.label(),
        "below_threshold"
    );
    assert_eq!(out.attempts, 0);
    assert!(out.tids.is_empty(), "no run was attempted");
    assert_eq!(out.config_writes.len(), 1, "install only");
    assert_eq!(
        (
            out.config_writes[0].target_tgid,
            out.config_writes[0].target_tid
        ),
        (0, 0)
    );
    assert_eq!(out.confirmations.len(), 1);
    assert_userspace_mapped(&out.confirmations[0]);
    assert!(
        !out.fallback_reads.is_empty(),
        "userspace proved the ranges"
    );
}

#[test]
fn forced_kernel_member_run_is_positive() {
    let out = member_cell(MemberCellSpec {
        mint: vec![true],
        outcomes: vec![MemberOutcome::Slot],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    assert_eq!(out.confirmations.len(), 1);
    assert_kernel_slot(&out.confirmations[0], Slot(0));
    assert_eq!(out.attempts, 1);
    assert!(out.failed_target.is_none());
    assert!(out.per_pid.is_empty(), "no per-request fallback");
    assert!(out.fallback.passes == 0 && out.fallback.pids == 0 && out.fallback.keys == 0);
    assert!(out.fallback.first_reason.is_none());
    assert_eq!(out.tids.len(), 1);
    assert!(out.tids[0].is_some());
    assert!(out.fallback_reads.is_empty(), "no userspace proof reads");
}

#[test]
fn member_run_attempt_cap_counts_target_runs() {
    // Three member runs reach the cap; the fourth falls back under the
    // attempt name without attempting.
    let capped = member_cell(MemberCellSpec {
        mint: vec![true, true, true, true],
        outcomes: vec![
            MemberOutcome::Slot,
            MemberOutcome::Slot,
            MemberOutcome::Slot,
            MemberOutcome::Slot,
        ],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    assert_eq!(capped.confirmations.len(), 4);
    for confirmation in &capped.confirmations[..3] {
        assert_kernel_slot(confirmation, Slot(0));
    }
    assert_userspace_mapped(&capped.confirmations[3]);
    assert_eq!(capped.attempts, 3);
    assert!(capped.failed_target.is_none(), "the cap is not a failure");
    assert_eq!(capped.tids.len(), 3, "the fourth run never attempted");
    assert_eq!(
        capped.fallback.first_reason,
        Some(KernelFallbackReason::TargetLimit)
    );
    assert_eq!(KernelFallbackReason::TargetLimit.label(), "fd_headroom");
    assert_eq!(
        KernelFallbackReason::TargetLimit.detail(),
        Some("target_run_limit")
    );
    // A failed member attempt demotes later segments instead.
    let demoted = member_cell(MemberCellSpec {
        mint: vec![true, true, true],
        outcomes: vec![
            MemberOutcome::Slot,
            MemberOutcome::Failure(RunFailure::AttachOrRead),
            MemberOutcome::Slot,
        ],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    assert_kernel_slot(&demoted.confirmations[0], Slot(0));
    assert_userspace_mapped(&demoted.confirmations[1]);
    assert_userspace_mapped(&demoted.confirmations[2]);
    assert_eq!(demoted.attempts, 2);
    assert_eq!(demoted.failed_target, Some(RunFailure::AttachOrRead));
    assert_eq!(demoted.tids.len(), 2, "the demoted run never attempted");
    assert_eq!(
        demoted.fallback.first_reason,
        Some(KernelFallbackReason::TargetUnavailable)
    );
    // The failed attempt named its target, so the reset below pins a
    // real installed target rather than a vacuous zero. The demoted
    // run writes nothing: it refuses before any target write.
    assert_eq!(
        demoted.config_writes.len(),
        5,
        "install, member target, success reset, failed target, failure reset"
    );
    assert_eq!(
        (
            demoted.config_writes[3].target_tgid,
            demoted.config_writes[3].target_tid
        ),
        (demoted.pids[1], demoted.pids[1]),
        "the failed write named its target"
    );
    // The attempted-run failure exit resets the target: the trailing
    // write zeroes it, so the stale target cannot hijack a later run.
    let last = demoted.config_writes.last().expect("the install wrote");
    assert_eq!(
        (last.target_tgid, last.target_tid),
        (0, 0),
        "the trailing config write zeroes the member target"
    );
}

/// A target that exits between validation and the run is a dead
/// selector, not an attempted run: the pre-syscall gate refuses before
/// any syscall, so the skip resets the target without counting an
/// attempt or demoting later segments, and the answers name it per
/// request.
#[test]
fn target_exited_before_member_run_skips_without_demoting() {
    let out = member_cell(MemberCellSpec {
        mint: vec![true, true],
        outcomes: vec![
            MemberOutcome::Failure(RunFailure::TargetExited),
            MemberOutcome::Slot,
        ],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    assert_eq!(out.confirmations.len(), 2);
    // The exited target skips its run (userspace proof under its own
    // per-request name); the later member run still proves by kernel —
    // no demotion.
    assert_userspace_mapped(&out.confirmations[0]);
    assert_kernel_slot(&out.confirmations[1], Slot(0));
    assert_eq!(out.attempts, 1, "the skip is not an attempt");
    assert!(out.failed_target.is_none(), "no demotion");
    // Both reads were entered (the gate refuses inside the read), but
    // only the second attempted: invocation is not an attempt.
    assert_eq!(out.tids.len(), 2);
    assert_eq!(out.tids[0], Some((out.pids[0], out.pids[0])));
    assert_eq!(out.tids[1], Some((out.pids[1], out.pids[1])));
    // The name stays in the oracle: per-request ZombieBatch with its
    // userspace proof, while the surfaced first reason stays empty.
    assert_eq!(
        out.per_pid.get(&out.pids[0]),
        Some(&KernelFallbackReason::ZombieBatch),
        "the skipped request keeps its own name"
    );
    assert!(
        out.fallback_reads
            .iter()
            .any(|(pid, _, _)| *pid == out.pids[0]),
        "the skipped request falls back to userspace proof"
    );
    assert_eq!(out.fallback.passes, 1);
    assert_eq!(out.fallback.pids, 1);
    assert_eq!(out.fallback.keys, 1);
    assert_eq!(
        out.fallback.first_reason, None,
        "zombie_batch never surfaces: {:?}",
        out.fallback.first_reason
    );
    // The skipped write named its target, so the resets below pin real
    // installed targets rather than vacuous zeroes.
    assert_eq!(
        out.config_writes.len(),
        5,
        "install, skipped target, skip reset, member target, reset"
    );
    assert_eq!(
        (
            out.config_writes[1].target_tgid,
            out.config_writes[1].target_tid
        ),
        (out.pids[0], out.pids[0]),
        "the skipped write named its target"
    );
    let last = out.config_writes.last().expect("the install wrote");
    assert_eq!(
        (last.target_tgid, last.target_tid),
        (0, 0),
        "the trailing config write zeroes the member target"
    );
}

#[test]
fn failed_config_write_invalidates_binding() {
    let out = member_cell(MemberCellSpec {
        mint: vec![true, false],
        outcomes: vec![MemberOutcome::Slot, MemberOutcome::Slot],
        threshold: None,
        fail_config: true,
        fail_config_after: 0,
        multi: false,
    });
    // The failed target write invalidates the binding: both the member
    // prove and the later ordinary prove fall back, with no attempts.
    assert_eq!(out.confirmations.len(), 2);
    for confirmation in &out.confirmations {
        assert_userspace_mapped(confirmation);
    }
    assert_eq!(out.fallback.first_reason, Some(KernelFallbackReason::Scope));
    assert!(!out.binding_valid, "binding invalidated");
    assert_eq!(out.attempts, 0);
    assert!(out.tids.is_empty(), "no run was attempted");
    assert_eq!(
        out.config_writes.len(),
        2,
        "install plus the failed target write"
    );
    assert_ne!(
        (
            out.config_writes[1].target_tgid,
            out.config_writes[1].target_tid
        ),
        (0, 0),
        "the failed write named its target"
    );
}

/// A failed refusal reset invalidates the binding exactly like a failed
/// target write, while the refusal still names its own site: the target
/// installs (grace 1), the work check refuses, and the drop-guard reset
/// fails, so the later ordinary prove finds no binding to run on.
#[test]
fn failed_reset_write_invalidates_binding() {
    arm_pre_member_check_expiry();
    let out = member_cell(MemberCellSpec {
        mint: vec![true, false],
        outcomes: vec![MemberOutcome::NoRead, MemberOutcome::Slot],
        threshold: None,
        fail_config: true,
        fail_config_after: 1,
        multi: false,
    });
    assert_eq!(out.confirmations.len(), 2);
    // Both prove by userspace: the first refuses at its work check,
    // the second finds the binding already invalidated.
    assert_userspace_mapped(&out.confirmations[0]);
    assert_userspace_mapped(&out.confirmations[1]);
    assert_eq!(out.attempts, 0, "no run was attempted");
    assert!(out.failed_target.is_none(), "no demotion");
    assert!(out.tids.is_empty(), "no run was selected");
    assert!(
        !out.binding_valid,
        "the failed reset invalidated the binding"
    );
    assert_eq!(
        out.fallback.first_reason,
        Some(KernelFallbackReason::Deadline),
        "the refusal names its site: {:?}",
        out.fallback.first_reason
    );
    // The target write installed, so the failed write below is the
    // refusal reset rather than a vacuous first write.
    assert_eq!(
        out.config_writes.len(),
        3,
        "install, member target, then the failed reset"
    );
    assert_eq!(
        (
            out.config_writes[1].target_tgid,
            out.config_writes[1].target_tid
        ),
        (out.pids[0], out.pids[0]),
        "the member write named its target"
    );
    let last = out.config_writes.last().expect("the install wrote");
    assert_eq!(
        (last.target_tgid, last.target_tid),
        (0, 0),
        "the failed write carried the reset bytes"
    );
}

#[test]
fn fd_headroom_member_refusal_resets_target_before_ordinary_run() {
    let out = member_cell(MemberCellSpec {
        mint: vec![true, false],
        outcomes: vec![
            MemberOutcome::Failure(RunFailure::FdHeadroom),
            MemberOutcome::Slot,
        ],
        threshold: None,
        fail_config: false,
        fail_config_after: 0,
        multi: false,
    });
    assert_eq!(out.confirmations.len(), 2);
    // The refused member run falls back without attempting; the
    // ordinary run still proves by kernel.
    assert_userspace_mapped(&out.confirmations[0]);
    assert_kernel_slot(&out.confirmations[1], Slot(0));
    assert_eq!(out.attempts, 1, "the refusal is not an attempt");
    assert!(out.failed_target.is_none(), "no demotion");
    assert_eq!(out.tids.len(), 2);
    let (tgid, tid) = out.tids[0].expect("the member run selected by TID");
    assert!(out.tids[1].is_none(), "the ordinary run selects by scope");
    // The member write named its target, so the reset below pins a
    // real installed target rather than a vacuous zero.
    assert!(
        out.config_writes.len() >= 2,
        "install plus the member target write"
    );
    assert_eq!(
        (
            out.config_writes[1].target_tgid,
            out.config_writes[1].target_tid
        ),
        (tgid, tid),
        "the member write named its target"
    );
    // The refusal reset the target before the ordinary run: the
    // trailing write zeroes it, so the ordinary run executes under
    // no member target. Ordinaries add no config write, so the reset
    // precedes the ordinary run.
    let last = out.config_writes.last().expect("the install wrote");
    assert_eq!(
        (last.target_tgid, last.target_tid),
        (0, 0),
        "the trailing config write zeroes the member target"
    );
    assert_eq!(
        out.config_writes.len(),
        3,
        "install, member target, then the refusal reset"
    );
}

/// A member-carrying preparation whose member re-proof refuses while
/// the IO exe answers the same identity is NOT confirmed. The member
/// is the only exe authority when one is carried: after a same-binary
/// nonleader exec the survivor's TID is released (re-proof refuses)
/// while the TGID exe serves the same binary, and falling back to it
/// would confirm on pre-exec proofs.
#[test]
fn refused_member_exe_with_matching_io_exe_is_not_confirmed() {
    use super::super::sweep_attribution::{finish_confirmation, prepare_confirmation};
    let child = SleepChild::spawn();
    let pid = child.pid();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let mut io = MemberIo::canned(
        vec![],
        FileIdentity { dev: 1, ino: 2 },
        true,
        Rc::new(RefCell::new(vec![])),
    );
    let prepared = prepare_confirmation(&mut io, pid, &BTreeSet::new(), &mut budget, None)
        .expect("member request prepares");
    assert!(
        prepared.member.is_some(),
        "the preparation carries its member"
    );
    let before = prepared.before.clone();
    // The survivor dies; the member re-proof now refuses.
    drop(child);
    assert!(
        prepared
            .member
            .as_ref()
            .expect("member")
            .read_exe_identity()
            .is_none(),
        "a dead member has no exe"
    );
    // The TGID exe answers the same identity (a live new leader after
    // de_thread serves the same binary): the fallback must not confirm.
    io.exe = before.clone();
    let confirmation = finish_confirmation(
        &io,
        pid,
        prepared,
        MappedIdentities::new(),
        None,
        &mut budget,
    );
    assert!(
        !matches!(confirmation, Confirmation::Confirmed(_)),
        "a refused member exe never confirms, even when the TGID exe agrees: {confirmation:?}"
    );
}

/// A healthy member still confirms at the finish: the member-only exe
/// authority agrees with the preparation read.
#[test]
fn healthy_member_exe_confirms_at_finish() {
    use super::super::sweep_attribution::{finish_confirmation, prepare_confirmation};
    let child = SleepChild::spawn();
    let pid = child.pid();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let mut io = MemberIo::canned(
        vec![],
        FileIdentity { dev: 1, ino: 2 },
        true,
        Rc::new(RefCell::new(vec![])),
    );
    let prepared = prepare_confirmation(&mut io, pid, &BTreeSet::new(), &mut budget, None)
        .expect("member request prepares");
    assert!(
        prepared.member.is_some(),
        "the preparation carries its member"
    );
    let confirmation = finish_confirmation(
        &io,
        pid,
        prepared,
        MappedIdentities::new(),
        None,
        &mut budget,
    );
    assert!(
        matches!(confirmation, Confirmation::Confirmed(_)),
        "a healthy member confirms: {confirmation:?}"
    );
    drop(child);
}

/// The member's original pidfd is leased on the member owner like every
/// other held FD: a live mint holds two retained leases (the member
/// directory plus the original), not one.
#[test]
fn member_original_pidfd_is_leased_on_the_member_owner() {
    use super::super::sweep_attribution::prepare_confirmation;
    let child = SleepChild::spawn();
    let pid = child.pid();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let mut io = MemberIo::canned(
        vec![],
        FileIdentity { dev: 1, ino: 2 },
        true,
        Rc::new(RefCell::new(vec![])),
    );
    let prepared = prepare_confirmation(&mut io, pid, &BTreeSet::new(), &mut budget, None)
        .expect("member request prepares");
    assert!(
        prepared.member.is_some(),
        "the preparation carries its member"
    );
    assert!(io.minter.is_some(), "mint stashes its original");
    let (used, _, _, _) = io.member_owner.state_for_test();
    assert_eq!(
        used,
        [2, 0, 0, 0],
        "the member directory plus the original pidfd hold retained leases: {used:?}"
    );
    drop(prepared);
    drop(child);
}
