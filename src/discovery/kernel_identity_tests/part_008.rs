
/// The `work.check` refusal right after the member-target write resets
/// the target before refusing: the trailing config write zeroes it, so
/// the following ordinary run executes under no member target. Mirrors
/// the FdHeadroom-arm twin; the hook expires the work deadline
/// deterministically between the eligibility check and this one.
#[test]
fn work_check_member_refusal_resets_target_before_ordinary_run() {
    arm_pre_member_check_expiry();
    let out = member_cell(MemberCellSpec {
        mint: vec![true, false],
        outcomes: vec![MemberOutcome::NoRead, MemberOutcome::Slot],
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
    assert_eq!(out.tids.len(), 1, "the refused run never selected");
    assert!(out.tids[0].is_none(), "the ordinary run selects by scope");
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
        (out.pids[0], out.pids[0]),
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
    assert_eq!(
        out.fallback.first_reason,
        Some(KernelFallbackReason::Deadline),
        "the refusal names its site: {:?}",
        out.fallback.first_reason
    );
}

// ---- Kernel-positive population with active-capture anchor exclusion ----

/// A watched provider is refused as `CaptureWatched` at anchor admission
/// and keeps its userspace edge through the same-pin fallback: zero kernel
/// target runs, userspace range proofs, `AnchorNotInstalled` disclosure.
/// The edge is userspace, never kernel-positive.
#[test]
fn watched_provider_is_capture_watched_plus_userspace_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "watched.so");
    drop(file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("watched.so"),
        None,
        1,
        "watched-population-fixture",
    );
    let id = pins.pinned().next().unwrap().id;
    let target = pins.retain_inventory_target(id).unwrap();
    let exclusions = KernelAnchorExclusions::from_targets([&target]);
    let alias = ObjectKey {
        inode: examined.key.inode + 1,
        ..examined.key
    };
    let pass = AnchorPass::prepare_excluding(
        &pins,
        [(examined.key, id), (alias, id)],
        custody(0, BTreeMap::new()),
        &exclusions,
    );
    assert!(
        pass.arena.is_none(),
        "watched aliases created an observer mmap"
    );
    assert!(pass.candidates.is_empty());
    assert!(pass.expected_matches.is_empty());
    assert_eq!(
        pass.fallback[&examined.key],
        AnchorDeny::CaptureWatched,
        "watched key lacks its CaptureWatched refusal"
    );
    assert_eq!(
        pass.fallback[&alias],
        AnchorDeny::CaptureWatched,
        "watched alias lacks its CaptureWatched refusal"
    );
    assert!(
        pass.only_capture_excluded(),
        "watched-only pass is not only-capture-excluded: {:?}",
        pass.fallback
    );

    // Forced kernel shape (no auto threshold): the same-pin fallback
    // proves the watched ranges in userspace without a target run.
    let observation = adapter_cell(AdapterCell {
        capture_watched: true,
        target: complete_target(),
        ..Default::default()
    });
    assert_eq!(
        observation.target_reads, 0,
        "watched request reached a kernel target run"
    );
    assert_eq!(
        observation.trace.borrow().reads,
        ADAPTER_RANGES.map(|(start, end)| (ADAPTER_PID, start, end)),
        "watched fallback skipped its userspace range proofs"
    );
    assert_eq!(
        observation.out.members.len(),
        1,
        "watched provider lost its userspace edge"
    );
    assert_eq!(
        observation.fallback_reason,
        Some(KernelFallbackReason::AnchorNotInstalled),
        "watched fallback misclassified: {:?}",
        observation.fallback_reason
    );
    assert!(
        observation.target_reads == 0
            && !observation.trace.borrow().reads.is_empty()
            && observation.fallback_reason.is_some(),
        "watched provider counted as kernel-positive"
    );
}

/// An unwatched provider is a kernel positive under the forced backend:
/// its anchor installs, one target run proves every range, no userspace
/// read runs, and no fallback is disclosed.
#[test]
fn unwatched_provider_is_kernel_positive_with_nonzero_target_run() {
    let dir = tempfile::tempdir().unwrap();
    let (file, examined) = opened(dir.path(), "provider.so");
    drop(file);
    let pins = super::super::identity::test_fixture::real_scan_pin(
        &dir.path().join("provider.so"),
        None,
        1,
        "unwatched-population-fixture",
    );
    let id = pins.pinned().next().unwrap().id;
    let pass = AnchorPass::prepare(&pins, [(examined.key, id)], custody(0, BTreeMap::new()));
    assert!(
        pass.arena.is_some(),
        "unwatched provider reserved no anchor"
    );
    assert_eq!(pass.candidates.len(), 1);
    assert!(
        pass.fallback.is_empty(),
        "unwatched provider refused: {:?}",
        pass.fallback
    );
    assert!(
        !pass.only_capture_excluded(),
        "unwatched pass claims capture exclusion"
    );

    let observation = adapter_cell(AdapterCell {
        target: complete_target(),
        ..Default::default()
    });
    assert_eq!(
        observation.target_reads, 1,
        "unwatched provider ran zero kernel targets"
    );
    assert!(
        observation.trace.borrow().reads.is_empty(),
        "kernel positive performed userspace range proofs: {:?}",
        observation.trace.borrow().reads
    );
    assert_eq!(observation.out.members.len(), 1);
    assert!(observation.out.losses.is_empty());
    assert_eq!(
        observation.fallback_reason, None,
        "kernel positive disclosed fallback: {:?}",
        observation.fallback_reason
    );
    assert_adapter_attempt(&observation, false);
}

/// `Unvisited` (attempted, then fell back) and `BelowThreshold` (never
/// attempted, auto cost gate) classify separately from the watched
/// `AnchorNotInstalled` fallback (refused before any run by capture
/// exclusion). Three distinct reasons, three distinct run shapes.
#[test]
fn unvisited_and_below_threshold_classified_separately() {
    let watched = adapter_cell(AdapterCell {
        capture_watched: true,
        target: complete_target(),
        ..Default::default()
    });
    assert_eq!(watched.target_reads, 0);
    assert_eq!(
        watched.fallback_reason,
        Some(KernelFallbackReason::AnchorNotInstalled),
        "watched baseline misclassified: {:?}",
        watched.fallback_reason
    );

    let unvisited = adapter_cell(AdapterCell {
        target: target_stream(&[]),
        ..Default::default()
    });
    assert_eq!(
        unvisited.target_reads, 1,
        "unvisited PID attempted no target run"
    );
    assert_eq!(
        unvisited.out.members.len(),
        1,
        "unvisited PID silently disappeared"
    );
    assert_eq!(
        unvisited.trace.borrow().reads,
        ADAPTER_RANGES.map(|(start, end)| (ADAPTER_PID, start, end)),
        "unvisited fallback skipped its userspace retry"
    );
    assert_eq!(
        unvisited.fallback_reason,
        Some(KernelFallbackReason::Unvisited),
        "unvisited misclassified: {:?}",
        unvisited.fallback_reason
    );

    let below = segment_cell_with_deadline(
        &[(6301, vec![0]), (6302, vec![0]), (6303, vec![0])],
        6,
        vec![
            FixtureTarget::Bytes(segment_target(&[6301], 0)),
            FixtureTarget::Bytes(segment_target(&[6302], 0)),
            FixtureTarget::Bytes(segment_target(&[6303], 0)),
        ],
        None,
        Some(2),
        Some(0x01021994),
    );
    assert_eq!(below.attempts, 0);
    assert!(
        below.runs.lock().unwrap().scopes.is_empty(),
        "a sub-threshold segment attempted a kernel target run"
    );
    assert_eq!(
        below.fallback.first_reason,
        Some(KernelFallbackReason::BelowThreshold),
        "sub-threshold misclassified: {:?}",
        below.fallback
    );

    assert_ne!(
        watched.fallback_reason, unvisited.fallback_reason,
        "watched and unvisited share one fallback name"
    );
    assert_ne!(
        watched.fallback_reason, below.fallback.first_reason,
        "watched and below-threshold share one fallback name"
    );
    assert_ne!(
        unvisited.fallback_reason, below.fallback.first_reason,
        "unvisited and below-threshold share one fallback name"
    );
    assert_eq!(watched.target_reads, 0);
    assert_eq!(unvisited.target_reads, 1);
    assert_eq!(below.attempts, 0);
}

// Cached strict census for examined custody: one strict census per custody
// phase plus a local ledger, instead of one census per offered object. The
// safety rule is unchanged: an anchor is never taken below three
// descriptors of headroom, a failed census closes custody, the cap and the
// rank order are unchanged, replacement still drops the old file before
// the new lease, and every refusal records its AnchorDeny reason.

#[test]
fn custody_many_offers_in_one_scan_take_constant_censuses() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(64, BTreeMap::new());
    let scan = custody.begin_scan();
    let mut accepted = 0usize;
    let ((), calls) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
        for index in 0..25 {
            let (file, examined) = opened(dir.path(), &format!("member-{index}.so"));
            if custody.offer(scan, examined, file) {
                accepted += 1;
            }
        }
    });
    if custody.failed() {
        // Gate-census refusal twin: takes drain and every offer records
        // FdHeadroom; at least the refusing census was attempted.
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the gate refusal names its exact census reason"
        );
        assert!(
            custody.candidates.is_empty(),
            "the gate refusal kept candidates"
        );
        assert_eq!(
            custody.owner.snapshot().examined,
            0,
            "the gate refusal leaked examined leases"
        );
        assert_eq!(
            custody.missing.len(),
            25,
            "the gate refusal lost offer records"
        );
        assert!(
            custody
                .missing
                .values()
                .all(|reason| *reason == AnchorDeny::FdHeadroom),
            "the gate refusal recorded a non-headroom reason"
        );
        assert!(calls >= 1, "no offer took the gate census");
        return;
    }
    assert_eq!(accepted, 25, "test hosts hold ample FD headroom");
    assert!(calls <= 2, "25 offers took {calls} strict censuses");
}

#[test]
fn custody_census_cache_survives_scan_boundaries() {
    // Per-scan rule: completed members keep their provider pins open until
    // bind_collection, so a cached census must not cross a scan boundary —
    // each member's first offer re-takes the strict census and counts all
    // previously completed members' pins. Within one member the ledger
    // still covers every later offer.
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(64, BTreeMap::new());
    let mut accepted = 0usize;
    let ((), calls) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
        for member in 0..5 {
            let scan = custody.begin_scan();
            for index in 0..5 {
                let (file, examined) = opened(dir.path(), &format!("m{member}-{index}.so"));
                if custody.offer(scan, examined, file) {
                    accepted += 1;
                }
            }
        }
    });
    if custody.failed() {
        // Gate-census refusal twin: takes drain and every offer records
        // FdHeadroom; one census per scan ran until the refusing scan.
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the gate refusal names its exact census reason"
        );
        assert!(
            custody.candidates.is_empty(),
            "the gate refusal kept candidates"
        );
        assert_eq!(
            custody.owner.snapshot().examined,
            0,
            "the gate refusal leaked examined leases"
        );
        assert_eq!(
            custody.missing.len(),
            25,
            "the gate refusal lost offer records"
        );
        assert!(
            custody
                .missing
                .values()
                .all(|reason| *reason == AnchorDeny::FdHeadroom),
            "the gate refusal recorded a non-headroom reason"
        );
        assert!(calls >= 1, "no scan took the gate census");
        return;
    }
    assert_eq!(accepted, 25, "test hosts hold ample FD headroom");
    assert_eq!(
        calls, 5,
        "25 offers across 5 scans took {calls} strict censuses instead of one per scan"
    );
}

#[test]
fn custody_high_census_is_trusted_for_later_offers() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(64, BTreeMap::new());
    let scan = custody.begin_scan();
    let calls = Cell::new(0usize);
    for index in 0..61 {
        let (file, examined) = opened(dir.path(), &format!("held-{index}.so"));
        assert!(
            custody.offer_with_census(scan, examined, file, || {
                calls.set(calls.get() + 1);
                Ok(SegmentPolicy::from_headroom(10_000, 0, 0))
            }),
            "offer {index} refused under vast headroom"
        );
    }
    assert_eq!(calls.get(), 1, "every offer re-took the strict census");
    assert_eq!(custody.candidates.len(), 61);
}

#[test]
fn custody_recensus_refuses_fresh_low_headroom() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(64, BTreeMap::new());
    let scan = custody.begin_scan();
    let calls = Cell::new(0usize);
    let mut accepted = 0usize;
    let mut refused_key = None;
    for index in 0..61 {
        let (file, examined) = opened(dir.path(), &format!("growth-{index}.so"));
        if custody.offer_with_census(scan, examined, file, || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Ok(SegmentPolicy::from_headroom(64, 0, 0))
            } else {
                Ok(SegmentPolicy::from_headroom(2, 0, 0))
            }
        }) {
            accepted += 1;
        } else {
            refused_key = Some(examined.key);
            break;
        }
    }
    assert!(
        accepted >= 2,
        "no offer trusted the cached census: {accepted}"
    );
    assert_eq!(calls.get(), 2, "refusal did not come from a fresh census");
    assert!(!custody.failed(), "low headroom closed custody");
    assert_eq!(custody.candidates.len(), accepted);
    let refused = refused_key.expect("offers stopped without a refusal");
    assert_eq!(
        custody.missing.get(&(scan, refused)),
        Some(&AnchorDeny::FdHeadroom)
    );
    let first = &custody.candidates[0].file;
    assert!(first.metadata().is_ok(), "refusal dropped earlier custody");
}

#[test]
fn custody_recensus_failure_still_closes_custody() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(64, BTreeMap::new());
    let owner = custody.owner.clone();
    let scan = custody.begin_scan();
    let (first_file, first_examined) = opened(dir.path(), "first.so");
    let first_fd = FdToken::of(&first_file);
    let calls = Cell::new(0usize);
    assert!(
        custody.offer_with_census(scan, first_examined, first_file, || {
            calls.set(calls.get() + 1);
            Ok(SegmentPolicy::from_headroom(64, 0, 0))
        })
    );
    // Grow the ledger until the cached census no longer covers the next
    // offer; that offer's fresh census then fails.
    let mut failed_key = None;
    for index in 1..61 {
        let (file, examined) = opened(dir.path(), &format!("growth-{index}.so"));
        let took = custody.offer_with_census(scan, examined, file, || {
            calls.set(calls.get() + 1);
            Err(CensusError::Unavailable("injected census failure".into()))
        });
        if !took {
            failed_key = Some(examined.key);
            break;
        }
    }
    let failed_key = failed_key.expect("no offer re-took the census");
    assert_eq!(calls.get(), 2);
    assert!(custody.failed());
    assert!(custody.candidates.is_empty());
    assert_eq!(owner.snapshot().examined, 0);
    assert!(
        !fd_open(first_fd),
        "failed custody leaked its examined file"
    );
    assert_eq!(
        custody.missing.get(&(scan, failed_key)),
        Some(&AnchorDeny::FdHeadroom)
    );
    // Sticky failure: no further census is attempted.
    let (file, examined) = opened(dir.path(), "later.so");
    assert!(!custody.offer_with_census(scan, examined, file, || panic!(
        "census failure was retried"
    )));
    assert_eq!(calls.get(), 2);
}

#[test]
fn custody_cached_census_keeps_rank_replacement_order() {
    let dir = tempfile::tempdir().unwrap();
    let opened: Vec<_> = (0..6)
        .map(|index| opened(dir.path(), &format!("rank-{index}.so")))
        .collect();
    let mut ranks = BTreeMap::new();
    for (index, (_, object)) in opened.iter().enumerate() {
        ranks.insert(object.key, index / 2);
    }
    let mut expected: Vec<_> = ranks.keys().copied().collect();
    expected.sort_by_key(|key| (std::cmp::Reverse(ranks[key]), *key));
    let mut custody = custody(2, ranks);
    let owner = custody.owner.clone();
    let calls = Cell::new(0usize);
    // One shared scan: the per-scan census rule re-takes at every scan
    // boundary, so per-offer scans would never exercise the cached ledger
    // this twin is about. The order assertions below are unchanged.
    let scan = custody.begin_scan();
    for (file, object) in opened {
        custody.offer_with_census(scan, object, file, || {
            calls.set(calls.get() + 1);
            Ok(SegmentPolicy::from_headroom(10_000, 0, 0))
        });
    }
    assert_eq!(calls.get(), 1, "ranked offers re-took the census");
    let mut actual: Vec<_> = custody
        .candidates
        .iter()
        .map(|held| held.examined.key)
        .collect();
    actual.sort_unstable();
    let mut wanted = expected[..2].to_vec();
    wanted.sort_unstable();
    assert_eq!(
        actual, wanted,
        "cached census changed the replacement order"
    );
    assert_eq!(
        (owner.snapshot().examined, owner.snapshot().peak_examined),
        (2, 2)
    );
}

#[test]
fn custody_discarded_scan_returns_ledger_headroom() {
    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(64, BTreeMap::new());
    let owner = custody.owner.clone();
    let scan = custody.begin_scan();
    let calls = Cell::new(0usize);
    for index in 0..45 {
        let (file, examined) = opened(dir.path(), &format!("transient-{index}.so"));
        assert!(
            custody.offer_with_census(scan, examined, file, || {
                calls.set(calls.get() + 1);
                Ok(SegmentPolicy::from_headroom(64, 0, 0))
            }),
            "offer {index} refused under headroom 64"
        );
    }
    assert_eq!(calls.get(), 1);
    // The 45-offer count pins the take line from above (at line 20 the
    // 45th offer, estimate 64 - 44 - 1 = 19, would already re-take). The
    // 46th consecutive offer pins it from below: estimate 64 - 45 - 1 =
    // 18 re-takes, so at line 18 this census would never happen.
    let (file, examined) = opened(dir.path(), "transient-45.so");
    assert!(
        custody.offer_with_census(scan, examined, file, || {
            calls.set(calls.get() + 1);
            Ok(SegmentPolicy::from_headroom(64, 0, 0))
        }),
        "offer 45 refused under headroom 64"
    );
    assert_eq!(calls.get(), 2, "the 46th consecutive offer did not re-take");
    custody.discard_scan(scan);
    assert_eq!(owner.snapshot().examined, 0);
    // Freed anchors return ledger headroom: the saturating growth term
    // only makes the post-discard estimate pessimistic, so an offer in
    // the same scan takes without a census.
    let (file, examined) = opened(dir.path(), "same-scan.so");
    assert!(custody.offer_with_census(scan, examined, file, || {
        calls.set(calls.get() + 1);
        Ok(SegmentPolicy::from_headroom(64, 0, 0))
    }));
    assert_eq!(calls.get(), 2, "discard did not return ledger headroom");
    // The per-scan rule still applies after a discard: a fresh scan
    // re-takes the strict census even though the ledger would cover.
    let fresh = custody.begin_scan();
    let (file, examined) = opened(dir.path(), "after.so");
    assert!(custody.offer_with_census(fresh, examined, file, || {
        calls.set(calls.get() + 1);
        Ok(SegmentPolicy::from_headroom(64, 0, 0))
    }));
    assert_eq!(calls.get(), 3, "fresh scan trusted the discarded census");
    assert_eq!(owner.snapshot().examined, 2);
}

// Per-scan census invalidation, explicit-userspace custody skip, and the
// maintained worst candidate. Completed members keep their provider pins
// open until bind_collection, so a cached census must not cross a scan
// boundary; explicit userspace never attempts the kernel pass, so it
// takes no anchors at all; and at-cap replacement compares against a
// maintained worst instead of re-scanning every candidate's rank.

#[test]
fn custody_scan_boundary_recounts_pins_before_ledger_take() {
    const TEST: &str =
        "discovery::kernel_identity::tests::custody_scan_boundary_recounts_pins_before_ledger_take";
    if !crate::test_support::isolation::enter(TEST, "pin-recensus") {
        return;
    }

    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    let dir = tempfile::tempdir().unwrap();
    let mut custody = custody(64, BTreeMap::new());
    // Phase 1: pin-like FDs retained across a begin_scan boundary force
    // the next offer to re-take the strict census instead of trusting
    // the cross-scan ledger.
    let scan = custody.begin_scan();
    let (took_all, first) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
        let mut took = true;
        for index in 0..5 {
            let (file, examined) = opened(dir.path(), &format!("s1-{index}.so"));
            took &= custody.offer(scan, examined, file);
        }
        took
    });
    if custody.failed() {
        // Phase-1 gate-census refusal twin: takes drain and every
        // offer records FdHeadroom; the refusing census ran.
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the gate refusal names its exact census reason"
        );
        assert!(
            custody.candidates.is_empty(),
            "the gate refusal kept candidates"
        );
        assert_eq!(
            custody.owner.snapshot().examined,
            0,
            "the gate refusal leaked examined leases"
        );
        assert_eq!(
            custody.missing.len(),
            5,
            "the gate refusal lost offer records"
        );
        assert!(
            custody
                .missing
                .values()
                .all(|reason| *reason == AnchorDeny::FdHeadroom),
            "the gate refusal recorded a non-headroom reason"
        );
        assert!(first >= 1, "no offer took the gate census");
        return;
    }
    assert!(took_all, "ample headroom must take phase-1 offers");
    assert_eq!(first, 1);
    let pin_base = tempfile::tempfile().unwrap();
    let mut pins = Vec::new();
    for _ in 0..8 {
        pins.push(pin_base.try_clone().unwrap());
    }
    let scan2 = custody.begin_scan();
    let (took, second) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
        let (file, examined) = opened(dir.path(), "s2-0.so");
        custody.offer(scan2, examined, file)
    });
    if custody.failed() {
        // Boundary gate-census refusal twin: the phase-1 takes drain
        // and every offer records FdHeadroom; the single re-take ran.
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the gate refusal names its exact census reason"
        );
        assert!(
            custody.candidates.is_empty(),
            "the gate refusal kept candidates"
        );
        assert_eq!(
            custody.owner.snapshot().examined,
            0,
            "the gate refusal leaked examined leases"
        );
        assert_eq!(
            custody.missing.len(),
            6,
            "the gate refusal lost offer records"
        );
        assert!(
            custody
                .missing
                .values()
                .all(|reason| *reason == AnchorDeny::FdHeadroom),
            "the gate refusal recorded a non-headroom reason"
        );
        assert_eq!(second, 1, "the boundary offer skipped its re-take census");
        return;
    }
    assert!(took, "ample headroom must still take after a boundary");
    assert_eq!(
        second, 1,
        "the offer past begin_scan trusted a cross-scan census"
    );
    // Phase 2: with true headroom low, the boundary re-census refuses
    // with FdHeadroom instead of taking from the stale ledger. The
    // offered file opens before the ceiling drops so its open cannot
    // fail; the lowered ceiling still leaves 32 descriptors spare.
    let (press_file, press_examined) = opened(dir.path(), "pressured.so");
    let held_before = custody.candidates.len();
    let mut limit =
        crate::test_support::isolation::FdLimitGuard::lower_soft((open_fds() as libc::rlim_t) + 32);
    let scan3 = custody.begin_scan();
    let (took3, third) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
        custody.offer(scan3, press_examined, press_file)
    });
    limit.restore();
    drop(pins);
    if custody.failed() {
        // Pressure-phase gate-census refusal twin: the boundary takes
        // drain and every offer records FdHeadroom; the single
        // boundary census ran before refusing.
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the gate refusal names its exact census reason"
        );
        assert!(
            custody.candidates.is_empty(),
            "the gate refusal kept candidates"
        );
        assert_eq!(
            custody.owner.snapshot().examined,
            0,
            "the gate refusal leaked examined leases"
        );
        assert_eq!(
            custody.missing.len(),
            7,
            "the gate refusal lost offer records"
        );
        assert!(
            custody
                .missing
                .values()
                .all(|reason| *reason == AnchorDeny::FdHeadroom),
            "the gate refusal recorded a non-headroom reason"
        );
        assert_eq!(third, 1, "the pressured offer skipped its boundary census");
        return;
    }
    assert_eq!(
        third, 1,
        "the low-headroom offer skipped its boundary census"
    );
    assert!(!took3, "the ledger took with true headroom below the floor");
    assert!(!custody.failed(), "a headroom refusal closed custody");
    assert_eq!(custody.candidates.len(), held_before);
    assert_eq!(
        custody.missing.get(&(scan3, press_examined.key)),
        Some(&AnchorDeny::FdHeadroom)
    );
    assert!(
        custody
            .candidates
            .iter()
            .all(|held| held.file.metadata().is_ok()),
        "the refusal dropped earlier custody"
    );
}

#[test]
fn identity_takes_anchors_maps_all_three_selections() {
    use crate::cli::IdentityBackendSelection;
    use crate::inspect_system::identity_takes_anchors;
    assert!(!identity_takes_anchors(IdentityBackendSelection::Userspace));
    assert!(identity_takes_anchors(IdentityBackendSelection::Auto));
    assert!(identity_takes_anchors(IdentityBackendSelection::Kernel));
}

#[test]
fn explicit_userspace_custody_holds_no_anchors() {
    // Explicit userspace builds zero-capacity custody: every offer
    // refuses before any census, no file is retained, and each refusal
    // records FdHeadroom without closing custody.
    //
    // Load-exposed second outcome: the creation census can refuse under
    // host load. The zero-capacity shape is identical either way (a
    // failed custody refuses before any census too), so only the final
    // failed-state assertion splits; the refusal still names its reason.
    let dir = tempfile::tempdir().unwrap();
    let mut custody = crate::inspect_system::build_identity_custody(BTreeMap::new(), false);
    let created_failed = custody.failed();
    if created_failed {
        assert_eq!(
            crate::discovery::sweep_attribution::FD_CENSUS_REASON,
            "identity file-descriptor census is unavailable",
            "the creation refusal names its exact census reason"
        );
    }
    assert_eq!(custody.owner.examined_capacity(), 0);
    let owner = custody.owner.clone();
    let scan = custody.begin_scan();
    let mut refused = 0usize;
    let ((), calls) = crate::discovery::sweep_attribution::count_censuses_for_test(|| {
        for index in 0..25 {
            let (file, examined) = opened(dir.path(), &format!("ignored-{index}.so"));
            let key = examined.key;
            assert!(
                !custody.offer(scan, examined, file),
                "offer {index} took an anchor"
            );
            refused += 1;
            assert_eq!(
                custody.missing.get(&(scan, key)),
                Some(&AnchorDeny::FdHeadroom)
            );
        }
    });
    assert_eq!(refused, 25);
    assert_eq!(calls, 0, "refused offers took {calls} strict censuses");
    assert!(custody.candidates.is_empty());
    assert_eq!(
        (owner.snapshot().examined, owner.snapshot().peak_examined),
        (0, 0)
    );
    assert_eq!(
        custody.failed(),
        created_failed,
        "a capacity refusal changed custody"
    );
}
