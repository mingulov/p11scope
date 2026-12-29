
#[test]
fn cgroup_native_owner_refresh_exec_cancels_authority_and_suspends() {
    // Every fresh observation names the changed exec, so the refresh
    // scan veto fires during preparation: the refusal names the
    // changed image, authority cancels to scan-pinned, the owner
    // releases in the same complete pass, and the caller stays a
    // live scan-pinned member for its new image.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
        (6, 41, 2),
        (7, 41, 2),
    ]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(scene.coordinator.owner_of(scene.caller).is_some());

    let pid = scene.child_id();
    let (completion, receipt, reads) = scene.commit_observed_pass(None, pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        acquired.borrow().calls(),
        7,
        "the veto fires at the first refresh scan check"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == REFRESH_REFUSED_SUBJECT
                && gap.caller == Some(scene.caller)
                && gap.pid == Some(pid)
                && gap.reason.contains("refresh scan failed")
                && gap.reason.contains("Changed")
        }),
        "the exec veto refuses by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    assert_suspended_gap(&scene, scene.caller, pid, SUSPENDED_EXEC_REASON);
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the successor image starts scan-pinned"
    );
    assert_eq!(
        scene.coordinator.adapter().live_id(pid),
        Some(scene.caller),
        "the caller stays live under its new image"
    );
    assert_eq!(staged_counts(&scene), (0, 0, 0));
    assert_eq!(reads.post_sample, 0, "no post-sample provider reads");
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "the refusal publishes the dirtied revisions"
    );
    scene.assert_conserved_physical_use();
}

#[test]
fn cgroup_native_owner_refresh_incomplete_transaction_abandons_prepared_state() {
    // A permitted owner's prepared refresh in an incomplete
    // transaction abandons silently: no commit, no suspend, the
    // staged flag and lease fully release (the next complete pass
    // refreshes normally), and the requested epoch stays pending
    // until that landing pass services it.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=20).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("the stable member activates");
    let first_pid = scene.child_id();

    // Admit an unsettled sibling: it has no binder image, so its
    // activation preparation vetoes before any acquisition and the
    // first owner's refresh carries the passes below.
    let second_child = scene.spawn_second_child("ready-b");
    let second_pid = second_child.id();
    scene.extra_children.push(second_child);
    scene.rewrite_membership(&[first_pid, second_pid]);
    let (completion, _, _) = scene.commit_observed_pass(None, second_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(completion.admitted, 1, "the sibling is admitted");
    assert_eq!(
        acquired.borrow().calls(),
        10,
        "the first owner refreshed on the admission pass"
    );
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!((epochs.requested, epochs.serviced), (1, 1));

    // Incomplete pass: the owner keeps its permit while the list becomes
    // unreadable after it during provider retention.
    let (completion, _, _) =
        scene.commit_observed_pass(None, first_pid, PassAction::Damaged(Some(first_pid)));
    assert!(matches!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(_)
    ));
    assert_eq!(scene.coordinator.owner_of(scene.caller), Some(owner));
    assert_eq!(
        acquired.borrow().calls(),
        15,
        "the refresh prepared before the fence refused"
    );
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        (epochs.requested, epochs.serviced),
        (2, 1),
        "the abandoned request stays pending"
    );
    assert_eq!(staged_counts(&scene), (1, 0, 0), "flag and lease released");
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != REFRESH_REFUSED_SUBJECT),
        "the fence abandon is silent"
    );
    assert_no_suspended_gap(&scene);

    // Landing pass over the retained membership: refresh commits.
    scene.rewrite_membership(&[first_pid]);
    let completion = scene.commit_membership_pass_for(None, first_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(acquired.borrow().calls(), 20);
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        (epochs.requested, epochs.serviced),
        (3, 3),
        "the landing pass services the pending refresh"
    );
    assert_eq!(staged_counts(&scene), (1, 0, 0));
}

#[test]
fn cgroup_native_owner_gap_reasons_carry_no_ticket_or_image_values() {
    // Privacy: across the standing, refusal, and suspend
    // disclosures one scene emits, reasons carry no scripted ticket
    // (41), cookie, or image values, and every gap's field shape
    // matches its subject's contract exactly.
    let mut scene = ScopedNativeScene::new();
    let _acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
        (6, 41, 2),
        (7, 41, 2),
    ]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let pid = scene.child_id();
    let (completion, _, _) = scene.commit_observed_pass(None, pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);

    let designed = [
        UNAVAILABLE_SUBJECT,
        REFRESH_REFUSED_SUBJECT,
        SUSPENDED_SUBJECT,
        "native owner activation refused",
        "engine tail revision failed",
    ];
    let gaps = scene.coordinator.registry().gaps();
    for subject in [
        UNAVAILABLE_SUBJECT,
        REFRESH_REFUSED_SUBJECT,
        SUSPENDED_SUBJECT,
    ] {
        assert!(
            gaps.iter().any(|gap| gap.subject == subject),
            "the scene emitted {subject}"
        );
    }
    for gap in gaps
        .iter()
        .filter(|gap| designed.contains(&gap.subject.as_str()))
    {
        assert!(
            !gap.reason.contains("41") && !gap.reason.contains("ticket"),
            "gap reason leaks scripted image values: {} / {}",
            gap.subject,
            gap.reason
        );
        if gap.subject == UNAVAILABLE_SUBJECT || gap.subject == "engine tail revision failed" {
            assert_eq!(
                (gap.caller, gap.module, gap.pid, gap.budget),
                (None, None, None, None),
                "{} names nothing",
                gap.subject
            );
        } else {
            assert!(
                gap.caller.is_some() && gap.pid.is_some(),
                "{} names its caller and pid",
                gap.subject
            );
            assert_eq!(
                (gap.module, gap.budget),
                (None, None),
                "{} names no module or budget",
                gap.subject
            );
        }
    }
}

#[test]
fn cgroup_native_owner_suspends_absent_member_and_keeps_other_owner() {
    // Suspend on absence: both members activate, then a complete
    // pass over membership without the first member cancels its
    // authority back to scan-pinned, releases its owner with the
    // exact suspended gap, and keeps the second owner's facts (the
    // second owner refreshes on that same pass).
    let mut scene = ScopedNativeScene::new();
    let provider = scene.dir.path().join("scoped-provider.so");
    let second_child = scene.spawn_second_child("ready-b");
    let (second_caller, second_pid, _) = scene.admit_and_settle_second_member(second_child, 42, 11);
    let first_pid = scene.child_id();
    let first_caller = scene.caller;
    let (early_ticket, late_ticket) = if first_pid < second_pid {
        (41, 42)
    } else {
        (42, 41)
    };
    let mut script = Vec::new();
    let mut generation = 1u64;
    for ticket in [early_ticket, late_ticket, late_ticket, 42] {
        for _ in 0..5 {
            script.push((generation, ticket, 1));
            generation += 1;
        }
    }
    let acquired = scene.set_scripted_acquisition(&script);
    let (early_caller, early_pid) = if first_pid < second_pid {
        (first_caller, first_pid)
    } else {
        (second_caller, second_pid)
    };
    let (late_caller, late_pid) = if first_pid < second_pid {
        (second_caller, second_pid)
    } else {
        (first_caller, first_pid)
    };
    let (completion, _, _) =
        scene.commit_observed_pass(Some(early_caller), early_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let (completion, _, _) =
        scene.commit_observed_pass(Some(late_caller), late_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let first_owner = scene
        .coordinator
        .owner_of(first_caller)
        .expect("first active");
    let second_owner = scene
        .coordinator
        .owner_of(second_caller)
        .expect("second active");
    assert_eq!(acquired.borrow().calls(), 15);
    assert_eq!(staged_counts(&scene), (2, 0, 0));

    scene.rewrite_membership(&[second_pid]);
    let completion = scene.commit_membership_pass_for(None, second_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        scene.coordinator.owner_of(first_caller),
        None,
        "the absent member's owner releases"
    );
    assert_suspended_gap(&scene, first_caller, first_pid, SUSPENDED_ABSENT_REASON);
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(first_caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the migrated-out caller falls back to scan-pinned"
    );
    assert_eq!(
        scene.coordinator.owner_of(second_caller),
        Some(second_owner),
        "the resident owner is untouched"
    );
    assert_eq!(
        scene.engine_module_views_for(&provider),
        BTreeSet::from([second_owner.get()]),
        "only the resident owner's facts remain"
    );
    assert!(
        scene
            .engine_module_facts()
            .iter()
            .all(|(view, _)| *view != first_owner.get()),
        "the suspended owner retains no facts"
    );
    assert_eq!(staged_counts(&scene), (1, 0, 0), "capacity returns");
    assert_eq!(
        acquired.borrow().calls(),
        20,
        "the resident owner refreshed on the suspend pass"
    );
}

#[test]
fn cgroup_native_owner_suspends_retired_member_and_keeps_history() {
    // Suspend on death: the activated child dies and a successor
    // generation is admitted in a complete pass; the dead caller's
    // owner releases with the retired suspended gap while its
    // settled witness row stays bound for history.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=5).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(scene.coordinator.owner_of(scene.caller).is_some());
    assert_eq!(staged_counts(&scene), (1, 0, 0));

    let dead_pid = scene.kill_child();
    let successor = scene.spawn_second_child("ready-b");
    let successor_pid = successor.id();
    scene.child = Some(successor);
    scene.rewrite_membership(&[successor_pid]);
    let completion = scene.commit_membership_pass_for(None, successor_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(completion.admitted, 1);
    assert!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .retired,
        "the dead generation retires"
    );
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    // A caller that ended has nothing left to be read, so no row.
    assert_no_suspended_gap(&scene);
    assert_eq!(
        scene.coordinator.registry().witness_census().bound,
        1,
        "the settled row stays bound for history"
    );
    assert_eq!(staged_counts(&scene), (0, 0, 0), "capacity returns");
    assert_eq!(acquired.borrow().calls(), 5, "suspend acquires nothing");
    let successor_caller = scene
        .coordinator
        .adapter()
        .live_id(successor_pid)
        .expect("the successor is admitted");
    assert_eq!(scene.coordinator.owner_of(successor_caller), None);
}

#[test]
fn cgroup_native_owner_incomplete_pass_never_suspends() {
    // A failed collection proves no absence: the list cannot be read
    // mid-commit, the transaction is incomplete, and the owner
    // stands unsuspended even though its refresh prepared and was
    // refused for want of a permit.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene.coordinator.owner_of(scene.caller).expect("active");

    let pid = scene.child_id();
    let (completion, _, _) = scene.commit_observed_pass(None, pid, PassAction::Damaged(None));
    assert!(matches!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(_)
    ));
    assert_eq!(
        acquired.borrow().calls(),
        10,
        "the refresh reached the suspend decision point"
    );
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        Some(owner),
        "an incomplete pass retains the owner"
    );
    assert_no_suspended_gap(&scene);
    assert_eq!(staged_counts(&scene), (1, 0, 0));
}

#[test]
fn cgroup_native_owner_deadline_straddle_refuses_refresh_and_retains_facts() {
    // CI run 43309778622, inventory-cgroup v6.6 leg: a pass that
    // starts just before the run deadline stages a refresh of the
    // active owner, then the deadline latches before the commit
    // gate. The transaction is incomplete and the final-sample
    // permit is gone, so the pass refuses the refresh BY NAME with
    // the facts-retained reason, marks nobody, and keeps the owner:
    // work state, not a lost member, and the qualifier oracle
    // knows this exact reason alongside the deadline row. The
    // manual run clock flips past the deadline exactly at
    // GateSampled (staging done, permits not yet polled).
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene.coordinator.owner_of(scene.caller).expect("active");
    assert_eq!(acquired.borrow().calls(), 5);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let flipped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flipped_clock = std::sync::Arc::clone(&flipped);
    let control = CollectionControl::with_clock(Some(deadline), move || {
        if flipped_clock.load(std::sync::atomic::Ordering::Acquire) {
            deadline + std::time::Duration::from_secs(1)
        } else {
            deadline - std::time::Duration::from_secs(60)
        }
    });
    let pid = scene.child_id();
    let flipped_gate = std::sync::Arc::clone(&flipped);
    let completion = scene.commit_gated_pass(pid, control, move |phase| {
        if phase == super::scoped_commit_gate_test::Phase::GateSampled {
            flipped_gate.store(true, std::sync::atomic::Ordering::Release);
        }
    });
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Cancelled(CollectionStop::Deadline),
        "the straddling pass cancels at the run deadline"
    );
    assert_eq!(
        acquired.borrow().calls(),
        10,
        "the refresh fully prepared before the gate"
    );
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        Some(owner),
        "a deadline-cancelled pass retains the owner"
    );
    assert!(
        matches!(
            scene
                .coordinator
                .adapter()
                .record(scene.caller)
                .unwrap()
                .authority,
            ImageAuthority::NativeExact { .. }
        ),
        "retained facts keep native-exact authority"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == REFRESH_REFUSED_SUBJECT
                && gap.caller == Some(scene.caller)
                && gap.pid == Some(pid)
                && gap.module.is_none()
                && gap.budget.is_none()
                && gap.reason
                    == "the final-sample permit was not granted; prior owner facts retained"
        }),
        "the straddled refresh refusal names the caller and the retention: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "cgroup scope transaction incomplete"
                && gap.reason == "cgroup collection deadline reached"
                && gap.caller.is_none()
                && gap.module.is_none()
                && gap.pid.is_none()
        }),
        "the straddling pass also records the deadline row"
    );
    assert_no_suspended_gap(&scene);
    assert_eq!(staged_counts(&scene), (1, 0, 0));
}

#[test]
fn cgroup_native_owner_migration_back_in_reactivates_fresh() {
    // Migration out suspends to scan-pinned; migration back in is
    // an ordinary fresh activation: a new owner id, exact authority
    // re-proved through scripted acquisition, and no reuse of the
    // released owner's state.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let first_owner = scene.coordinator.owner_of(scene.caller).expect("active");
    let pid = scene.child_id();

    scene.rewrite_membership(&[]);
    let completion = scene.commit_rewritten_membership_pass();
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    assert_suspended_gap(&scene, scene.caller, pid, SUSPENDED_ABSENT_REASON);
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned
    );
    assert_eq!(staged_counts(&scene), (0, 0, 0));

    scene.rewrite_membership(&[pid]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let second_owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("migration back in reactivates");
    assert_ne!(
        second_owner, first_owner,
        "reactivation mints a fresh owner id"
    );
    assert!(matches!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::NativeExact { .. }
    ));
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(second_owner)
        .unwrap();
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact
    );
    assert_eq!((epochs.requested, epochs.serviced), (0, 0));
    assert_eq!(acquired.borrow().calls(), 10);
    assert_eq!(staged_counts(&scene), (1, 0, 0));
}

#[test]
fn cgroup_native_owner_suspend_cycles_conserve_capacity() {
    // Repeated activate/suspend cycles return owner, reservation,
    // and lease counts to baseline every cycle, and a fresh
    // activation still succeeds afterwards with live pin claims:
    // suspend leaks no retained capacity.
    let mut scene = ScopedNativeScene::new();
    assert_eq!(staged_counts(&scene), (0, 0, 0), "baseline");
    let script: Vec<_> = (1..=20).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let pid = scene.child_id();

    for cycle in 0..3 {
        let completion = scene.commit_membership_pass(false);
        assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
        assert!(
            scene.coordinator.owner_of(scene.caller).is_some(),
            "cycle {cycle}: activation succeeds"
        );
        assert_eq!(staged_counts(&scene), (1, 0, 0), "cycle {cycle}: one owner");
        scene.rewrite_membership(&[]);
        let completion = scene.commit_rewritten_membership_pass();
        assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
        assert_eq!(
            scene.coordinator.owner_of(scene.caller),
            None,
            "cycle {cycle}: suspend releases"
        );
        assert_eq!(
            staged_counts(&scene),
            (0, 0, 0),
            "cycle {cycle}: counts return to baseline"
        );
        scene.rewrite_membership(&[pid]);
    }

    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("activation still succeeds after the cycles");
    let claims = scene
        .coordinator
        .engine
        .publish.pinned
        .view_claims(owner)
        .expect("the fresh owner retains pin claims");
    assert!(
        !claims.pins.is_empty() || !claims.tables.is_empty() || !claims.targets.is_empty(),
        "claim capacity is conserved"
    );
    assert_eq!(acquired.borrow().calls(), 20);
    assert_eq!(staged_counts(&scene), (1, 0, 0));
}

/// The shared late-loss disposition: the refresh refused by name
/// for `refusal_needle`, then the owner suspended in the same
/// complete pass with the lost-member reason — authority back
/// to scan-pinned, flag/lease/capacity released, the settled
/// witness history kept.
fn assert_late_permit_loss_suspended(scene: &ScopedNativeScene, pid: u32, refusal_needle: &str) {
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == REFRESH_REFUSED_SUBJECT
                && gap.caller == Some(scene.caller)
                && gap.pid == Some(pid)
                && gap.module.is_none()
                && gap.budget.is_none()
                && gap.reason.contains(refusal_needle)
        }),
        "the late refresh refusal names its stage: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        None,
        "the lost member's owner releases in the same pass"
    );
    assert_suspended_gap(scene, scene.caller, pid, SUSPENDED_LOST_REASON);
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "native authority cancels back to scan-pinned"
    );
    assert!(
        !scene.coordinator.engine.scoped_refresh_in_progress(),
        "no refresh candidate flag survives"
    );
    assert_eq!(
        staged_counts(scene),
        (0, 0, 0),
        "owner, reservation and lease capacity return"
    );
    assert_eq!(
        scene.coordinator.registry().witness_census().bound,
        1,
        "the settled row stays bound for history"
    );
}

#[test]
fn cgroup_native_owner_refresh_permit_loss_after_admission_suspends() {
    // The member dies between its admission permit and the staged
    // refresh's later permit poll: the second poll grants nothing
    // while the transaction stays complete, so the pass must
    // withdraw the caller's earlier admission standing and
    // suspend its owner in the same pass — refused and suspended
    // gaps are both honest. The incomplete-transaction controls
    // (migration/incomplete twins above) keep the opposite pin:
    // a failed collection proves no absence and retains the owner.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(
        scene.coordinator.owner_of(scene.caller).is_some(),
        "the stable member activates"
    );
    assert_eq!(acquired.borrow().calls(), 5);

    let pid = scene.child_id();
    let completion = scene.commit_gated_pass(pid, CollectionControl::new(None), move |phase| {
        if phase == super::scoped_commit_gate_test::Phase::GateSampled {
            kill_and_reap_owned_child(pid);
        }
    });
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Complete,
        "the late death alone does not incomplete the transaction"
    );
    assert_eq!(
        acquired.borrow().calls(),
        10,
        "the refresh fully prepared before the gate"
    );
    assert_late_permit_loss_suspended(&scene, pid, "final-sample permit was not granted");
}

#[test]
fn cgroup_native_owner_refresh_proof_loss_after_admission_suspends() {
    // The refresh permit itself is granted, then the member dies
    // before the permit proof re-checks liveness: proof
    // validation refuses after a granted permit, in a still
    // complete transaction, so the owner suspends in the same
    // pass as the refusal.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(
        scene.coordinator.owner_of(scene.caller).is_some(),
        "the stable member activates"
    );
    assert_eq!(acquired.borrow().calls(), 5);

    let pid = scene.child_id();
    let completion = scene.commit_gated_pass(pid, CollectionControl::new(None), move |phase| {
        if phase == super::scoped_commit_gate_test::Phase::RefreshPermitPolled {
            kill_and_reap_owned_child(pid);
        }
    });
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(acquired.borrow().calls(), 10);
    assert_late_permit_loss_suspended(&scene, pid, "does not match the final-sample permit");
}

#[test]
fn cgroup_native_owner_refresh_commit_liveness_loss_suspends() {
    // The proof validates, then the member dies before the
    // engine commit re-checks the retained view's liveness: the
    // commit refuses on liveness in a still complete
    // transaction, so the owner suspends in the same pass —
    // distinguished from unrelated commit failures, which keep
    // the owner, and from a proven image change, which suspends
    // with the exec reason (twins above).
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(
        scene.coordinator.owner_of(scene.caller).is_some(),
        "the stable member activates"
    );
    assert_eq!(acquired.borrow().calls(), 5);

    let pid = scene.child_id();
    let completion = scene.commit_gated_pass(pid, CollectionControl::new(None), move |phase| {
        if phase == super::scoped_commit_gate_test::Phase::RefreshProofValidated {
            kill_and_reap_owned_child(pid);
        }
    });
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(acquired.borrow().calls(), 10);
    assert_late_permit_loss_suspended(&scene, pid, "liveness or pid changed at refresh commit");
}

#[test]
fn cgroup_native_owner_cancellation_after_gate_suspends_nobody() {
    // Cancellation latches after the transaction outcome was
    // sampled complete but before teardown: the suspend decision
    // must poll the current outcome, not the pre-loop sample, so
    // the absent member's owner stands with its native
    // authority, the resident owner stands with its refresh
    // state cleared, and the pass reports the cancellation. The
    // two-owner suspend twin above keeps the successful
    // teardown control on the same scene shape.
    let mut scene = ScopedNativeScene::new();
    let second_child = scene.spawn_second_child("ready-b");
    let (second_caller, second_pid, _) = scene.admit_and_settle_second_member(second_child, 42, 11);
    let first_pid = scene.child_id();
    let first_caller = scene.caller;
    let (early_ticket, late_ticket) = if first_pid < second_pid {
        (41, 42)
    } else {
        (42, 41)
    };
    let mut script = Vec::new();
    let mut generation = 1u64;
    for ticket in [early_ticket, late_ticket, late_ticket, 42] {
        for _ in 0..5 {
            script.push((generation, ticket, 1));
            generation += 1;
        }
    }
    let acquired = scene.set_scripted_acquisition(&script);
    let (early_caller, early_pid) = if first_pid < second_pid {
        (first_caller, first_pid)
    } else {
        (second_caller, second_pid)
    };
    let (late_caller, late_pid) = if first_pid < second_pid {
        (second_caller, second_pid)
    } else {
        (first_caller, first_pid)
    };
    let (completion, _, _) =
        scene.commit_observed_pass(Some(early_caller), early_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let (completion, _, _) =
        scene.commit_observed_pass(Some(late_caller), late_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let first_owner = scene
        .coordinator
        .owner_of(first_caller)
        .expect("first active");
    let second_owner = scene
        .coordinator
        .owner_of(second_caller)
        .expect("second active");
    assert_eq!(acquired.borrow().calls(), 15);
    assert_eq!(staged_counts(&scene), (2, 0, 0));

    scene.rewrite_membership(&[second_pid]);
    let control = CollectionControl::new(None);
    let stop = control.clone();
    let completion = scene.commit_gated_pass(second_pid, control, move |phase| {
        if phase == super::scoped_commit_gate_test::Phase::GateSampled {
            stop.cancel();
        }
    });
    assert_eq!(
        completion.outcome,
        ScopedCollectionOutcome::Cancelled(
            scopekit_cgroup::walk::CollectionStop::OperatorStop
        )
    );
    assert_eq!(
        acquired.borrow().calls(),
        20,
        "the resident refresh prepared before the gate"
    );
    assert_eq!(
        scene.coordinator.owner_of(first_caller),
        Some(first_owner),
        "a cancelled pass suspends nobody: the absent owner stands"
    );
    assert_eq!(
        scene.coordinator.owner_of(second_caller),
        Some(second_owner),
        "the resident owner stands"
    );
    assert!(
        matches!(
            scene
                .coordinator
                .adapter()
                .record(first_caller)
                .unwrap()
                .authority,
            ImageAuthority::NativeExact { .. }
        ),
        "native authority stands unsuspended"
    );
    assert_no_suspended_gap(&scene);
    assert!(
        !scene.coordinator.engine.scoped_refresh_in_progress(),
        "refresh state cleared"
    );
    assert_eq!(
        staged_counts(&scene),
        (2, 0, 0),
        "both owners retain their capacity"
    );
}
