
#[test]
fn cgroup_native_owner_missed_rollback_after_failed_activation_retires_caller() {
    // G9/F-10: activation fails after install AND the rollback misses
    // its installed image (the authority was mutated between: rolled
    // back, then re-installed with a rival domain image). The caller
    // must retire with its evidence, so no live NativeExact caller
    // lacks an activated owner. RED pre-fix: the caller stays live
    // NativeExact with gaps only. The healthy leg (rollback lands)
    // runs first on the same caller; the existing
    // stored-observation-mismatch twin pins the real
    // activation-failure text end to end.
    let mut scene = ScopedNativeScene::new();
    let rival_domain = NativeDomainId::mint();
    scene.settle_alias_domain(rival_domain, 42, 1);
    let pid = scene.child_id();
    let caller = scene.caller;
    let expected = scene
        .coordinator
        .binder
        .expected_owner_image(scene.domain, caller, pid, scene.coordinator.adapter())
        .expect("the scene domain settled the member image");
    let rival = scene
        .coordinator
        .binder
        .expected_owner_image(rival_domain, caller, pid, scene.coordinator.adapter())
        .expect("the alias domain settled its rival image");
    assert_ne!(
        expected, rival,
        "the rival image differs from the installed one"
    );
    let collection = scene.final_sampled_collection(pid);
    let preparation = collection
        .preparation(pid)
        .expect("the live member prepares");
    assert!(preparation.check());
    let permit = collection
        .permit(pid)
        .expect("the live member holds its final-sample permit");
    let proof = ScopedOwnerProof::validate(pid, preparation.generation(), &permit)
        .expect("the proof validates for the live member");
    let now_ns = crate::discovery::caller_registry::now_ns();
    // The real activation-failure text (`inventory.rs`
    // `check_inventory_image`; pinned end to end by the
    // stored-observation-mismatch twin).
    let error =
        anyhow::anyhow!("inventory exact-image authority is Changed; existing claims retained");

    // Healthy leg: install, then the failure handler with the
    // installed image — the rollback lands, the caller stays live
    // scan-pinned, and no retirement stages.
    scene
        .coordinator
        .adapter
        .install_scoped_native_authority(caller, expected, &proof)
        .map_err(|failure| failure.reason)
        .expect("install succeeds for the live member");
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(caller)
            .unwrap()
            .authority,
        ImageAuthority::NativeExact { image: expected },
    );
    scene
        .coordinator
        .rollback_installed_native_authority(caller, pid, expected, &error, now_ns);
    scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the landed rollback restores the scan-pinned fallback"
    );
    assert!(
        !scene.coordinator.adapter().record(caller).unwrap().retired,
        "a landed rollback retires nothing"
    );
    assert!(
        !scene.coordinator.fold.staged_retirements.contains(&caller),
        "a landed rollback stages no retirement"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("staged owner activation failed")
        }),
        "the activation failure reports by name"
    );
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| !gap.reason.contains("rollback missed")),
        "the landed rollback reports no miss"
    );
    // Healthy callers refuse the poisoned-retire seam: live
    // scan-pinned stays, unknown callers stay unknown.
    assert!(
        !scene
            .coordinator
            .adapter
            .retire_native_caller_without_owner(
                caller,
                "probe: a healthy caller must not retire".into(),
                now_ns,
            ),
        "a live scan-pinned caller is healthy and stays"
    );
    assert!(
        !scene
            .coordinator
            .adapter
            .retire_native_caller_without_owner(
                CallerId(u32::MAX),
                "probe: no retained caller".into(),
                now_ns,
            ),
        "an unknown caller retires nothing"
    );
    assert_eq!(
        scene.coordinator.adapter().live_id(pid),
        Some(caller),
        "the probes changed nothing"
    );

    // Failure leg: install, mutate the authority between (roll back,
    // then re-install the rival image), then the failure handler with
    // the stale installed image — the rollback misses.
    scene
        .coordinator
        .adapter
        .install_scoped_native_authority(caller, expected, &proof)
        .map_err(|failure| failure.reason)
        .expect("re-install succeeds for the live member");
    scene
        .coordinator
        .adapter
        .cancel_scoped_native_authority(caller, expected)
        .expect("the intervening rollback lands");
    scene
        .coordinator
        .adapter
        .install_scoped_native_authority(caller, rival, &proof)
        .map_err(|failure| failure.reason)
        .expect("the rival image installs between");
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(caller)
            .unwrap()
            .authority,
        ImageAuthority::NativeExact { image: rival },
        "the authority was mutated between install and rollback"
    );
    scene
        .coordinator
        .rollback_installed_native_authority(caller, pid, expected, &error, now_ns);
    scene.coordinator.commit_batch(false).unwrap();
    let record = scene.coordinator.adapter().record(caller).unwrap();
    assert!(
        record.retired,
        "a missed rollback retires the caller: no live NativeExact caller lacks an activated owner"
    );
    assert_eq!(
        record.authority,
        ImageAuthority::NativeExact { image: rival },
        "the retired record keeps its installed authority as evidence"
    );
    assert_eq!(
        record.lifecycle,
        CallerLifecycle::Unknown,
        "the poisoned retirement claims no proven turnover"
    );
    assert!(
        record
            .lifecycle_reason
            .as_ref()
            .is_some_and(|reason| reason.contains("rollback missed")),
        "the retirement reason names the miss: {:?}",
        record.lifecycle_reason
    );
    assert_eq!(
        scene.coordinator.adapter().live_id(pid),
        None,
        "the retired caller leaves the live map"
    );
    assert_eq!(
        scene.coordinator.owner_of(caller),
        None,
        "no activated owner stands behind the retired caller"
    );
    assert!(
        scene
            .coordinator
            .adapter()
            .shared_semantic_custody(caller)
            .is_none(),
        "the retired caller drops its pin"
    );
    assert!(
        scene.coordinator.fold.staged_retirements.contains(&caller),
        "the retirement stages in the registry"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.caller == Some(caller)
                && gap.pid == Some(pid)
                && gap.reason.contains("rollback missed")
        }),
        "the missed rollback reports by name"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.caller == Some(caller)
                && gap.reason.contains("retired with its evidence")
        }),
        "the poisoned retirement reports by name"
    );
    // An already retired caller refuses a second retirement: the
    // first reason stands, nothing is overwritten.
    let reason_before = scene
        .coordinator
        .adapter()
        .record(caller)
        .unwrap()
        .lifecycle_reason
        .clone();
    assert!(
        !scene
            .coordinator
            .adapter
            .retire_native_caller_without_owner(
                caller,
                "probe: a second retirement must not land".into(),
                now_ns,
            ),
        "an already retired caller retires nothing twice"
    );
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(caller)
            .unwrap()
            .lifecycle_reason,
        reason_before,
        "the first retirement reason is preserved"
    );
}

#[test]
fn cgroup_native_owner_permit_death_between_validate_and_install_refuses_with_fallback() {
    // G9/F-10 death twin: the permit dies after
    // `ScopedOwnerProof::validate`, before install completes —
    // install must refuse without touching the record, and the
    // scan-pinned fallback stands. The live control leg proves the
    // seam installs when alive, so the refusal is the death's doing.
    // Pin: install revalidates custody instead of trusting the proof.
    let mut dying = ScopedNativeScene::new();
    let pid = dying.child_id();
    let caller = dying.caller;
    let expected = dying
        .coordinator
        .binder
        .expected_owner_image(dying.domain, caller, pid, dying.coordinator.adapter())
        .expect("the scene domain settled the member image");
    let collection = dying.final_sampled_collection(pid);
    let preparation = collection
        .preparation(pid)
        .expect("the live member prepares");
    assert!(preparation.check());
    let permit = collection
        .permit(pid)
        .expect("the live member holds its final-sample permit");
    let proof = ScopedOwnerProof::validate(pid, preparation.generation(), &permit)
        .expect("the proof validates for the live member");
    // The permit dies after validation, before install completes.
    assert_eq!(dying.kill_child(), pid);
    let install = dying
        .coordinator
        .adapter
        .install_scoped_native_authority(caller, expected, &proof);
    let Err(failure) = install else {
        panic!("install after the permit's death must refuse");
    };
    assert!(
        failure.reason.contains("custody lapsed"),
        "the refusal names the lapsed custody: {}",
        failure.reason
    );
    assert_eq!(
        dying
            .coordinator
            .adapter()
            .record(caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the scan-pinned fallback stands"
    );
    assert!(
        !dying.coordinator.adapter().record(caller).unwrap().retired,
        "an install refusal retires nothing: reconcile owns exit retirement"
    );
    assert_eq!(
        dying.coordinator.owner_of(caller),
        None,
        "no owner activates on a refused install"
    );

    // Live control: the same seam installs when the member is alive,
    // so the death leg's refusal is the death's doing, not setup.
    let mut live = ScopedNativeScene::new();
    let pid = live.child_id();
    let caller = live.caller;
    let expected = live
        .coordinator
        .binder
        .expected_owner_image(live.domain, caller, pid, live.coordinator.adapter())
        .expect("the scene domain settled the member image");
    let collection = live.final_sampled_collection(pid);
    let preparation = collection
        .preparation(pid)
        .expect("the live member prepares");
    assert!(preparation.check());
    let permit = collection
        .permit(pid)
        .expect("the live member holds its final-sample permit");
    let proof = ScopedOwnerProof::validate(pid, preparation.generation(), &permit)
        .expect("the proof validates for the live member");
    live.coordinator
        .adapter
        .install_scoped_native_authority(caller, expected, &proof)
        .map_err(|failure| failure.reason)
        .expect("install succeeds for the live member");
    assert_eq!(
        live.coordinator.adapter().record(caller).unwrap().authority,
        ImageAuthority::NativeExact { image: expected },
        "the live control installs"
    );
    live.coordinator
        .adapter
        .cancel_scoped_native_authority(caller, expected)
        .expect("the control cleanup rollback lands");
    assert_eq!(
        live.coordinator.adapter().record(caller).unwrap().authority,
        ImageAuthority::ScanPinned,
        "the control cleanup restores the fallback"
    );
    assert!(
        !live.coordinator.adapter().record(caller).unwrap().retired,
        "the control retires nothing"
    );
    assert_eq!(
        live.coordinator.owner_of(caller),
        None,
        "the control binds no owner"
    );
}

// --- Refresh/suspend lifecycle twins -----------------------------------
// An activated owner refreshes through the same in-transaction path
// on later passes, and a member absent from a complete transaction
// (or retired, or proven exec-changed) suspends: native authority
// cancels back to scan-pinned where the caller still stands, the
// engine owner releases, and a named gap reports the event. The
// handle-less pass emits the coordinated unavailable disclosure.

const UNAVAILABLE_SUBJECT: &str = "native owner activation unavailable";
const UNAVAILABLE_REASON: &str =
    "no image acquisition handle is installed; scan-pinned fallback retained";
const REFRESH_REFUSED_SUBJECT: &str = "native owner refresh refused";
const SUSPENDED_SUBJECT: &str = "native owner suspended";
const SUSPENDED_ABSENT_REASON: &str = "the caller was absent from the complete cgroup transaction; its native owner was released and scan-pinned fallback retained";
const SUSPENDED_RETIRED_REASON: &str = "the caller retired; its native owner was released";
const SUSPENDED_EXEC_REASON: &str = "the caller's image changed; native authority was cancelled and its native owner was released; scan-pinned fallback retained";
const SUSPENDED_LOST_REASON: &str = "the caller failed its final permit proof after admission; native authority was cancelled and its native owner was released; scan-pinned fallback retained";

fn staged_counts(scene: &ScopedNativeScene) -> (usize, usize, usize) {
    scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap()
}

fn assert_suspended_gap(scene: &ScopedNativeScene, caller: CallerId, pid: u32, reason: &str) {
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == SUSPENDED_SUBJECT
                && gap.caller == Some(caller)
                && gap.pid == Some(pid)
                && gap.module.is_none()
                && gap.budget.is_none()
                && gap.reason == reason
        }),
        "the suspend reports by name for {caller:?}: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
}

fn assert_no_suspended_gap(scene: &ScopedNativeScene) {
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != SUSPENDED_SUBJECT),
        "no suspend reports: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn cgroup_native_owner_handle_transition_replaces_standing_disclosure() {
    // Handle-less passes emit the coordinated unavailable disclosure
    // every pass and activate nothing; once the scene installs its
    // acquisition, the next pass activates and adds no further
    // standing disclosure.
    let mut scene = ScopedNativeScene::new();
    let gaps = scene.coordinator.registry().gaps();
    let index = gaps
        .iter()
        .position(|gap| gap.subject == UNAVAILABLE_SUBJECT)
        .expect("the unavailable disclosure emits on the handle-less path");
    let gap = &gaps[index];
    assert_eq!(gap.reason, UNAVAILABLE_REASON);
    assert_eq!(
        (gap.caller, gap.module, gap.pid, gap.budget),
        (None, None, None, None),
        "the standing disclosure names no caller, module, pid, or budget"
    );
    assert!(
        gaps.iter()
            .all(|gap| gap.subject != "scoped native owner admission deferred"),
        "the superseded deferral subject never emits"
    );
    let repeats_before = scene.coordinator.registry().gap_repeats()[index];
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    assert_eq!(
        scene.coordinator.registry().gap_repeats()[index],
        repeats_before + 1,
        "each handle-less pass repeats the standing disclosure"
    );

    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert!(
        scene.coordinator.owner_of(scene.caller).is_some(),
        "the handled pass activates"
    );
    assert_eq!(acquired.borrow().calls(), 5);
    assert_eq!(
        scene.coordinator.registry().gap_repeats()[index],
        repeats_before + 1,
        "handled passes add no standing disclosure"
    );
}

#[test]
fn cgroup_native_owner_refresh_commits_in_transaction() {
    // Healthy refresh: the pass after activation re-acquires the
    // member image, rescans under the final bracket, services the
    // requested epoch, and republishes consistent revisions without
    // any refusal. The stopped child cannot change its mappings, so
    // the pins are acquisition count, epoch service, and revisions.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("the stable member activates");
    assert_eq!(acquired.borrow().calls(), 5);
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!((epochs.requested, epochs.serviced), (0, 0));

    let pid = scene.child_id();
    let (completion, receipt, reads) = scene.commit_observed_pass(None, pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        Some(owner),
        "refresh keeps the same owner"
    );
    assert_eq!(
        acquired.borrow().calls(),
        10,
        "refresh re-acquires before the final sample"
    );
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        (epochs.requested, epochs.serviced),
        (1, 1),
        "the requested refresh epoch is serviced, none pending"
    );
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact
    );
    assert!(
        epochs.complete.is_some(),
        "refresh commits a complete receipt"
    );
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != REFRESH_REFUSED_SUBJECT),
        "a healthy refresh refuses nothing"
    );
    assert_no_suspended_gap(&scene);
    assert_eq!(staged_counts(&scene), (1, 0, 0));
    assert_eq!(reads.post_sample, 0, "refresh reads nothing post-sample");
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "refresh revisions publish"
    );
    scene.assert_conserved_physical_use();
}

#[test]
fn cgroup_native_owner_refresh_migration_refuses_without_commit() {
    // Migration-out while the commit runs: refresh preparation ran,
    // but the final sample grants no permit, so nothing commits, the
    // owner and its facts stand, the refusal names the permit, and
    // no provider metadata is read after the sample. The incomplete
    // transaction suspends nobody.
    let mut scene = ScopedNativeScene::new();
    let script: Vec<_> = (1..=10).map(|generation| (generation, 41, 1)).collect();
    let acquired = scene.set_scripted_acquisition(&script);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("the stable member activates");

    let pid = scene.child_id();
    let (completion, _receipt, reads) =
        scene.commit_observed_pass(None, pid, PassAction::MigrateOut);
    assert!(matches!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(_)
    ));
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        Some(owner),
        "the owner stands across a refused refresh"
    );
    assert_eq!(
        acquired.borrow().calls(),
        10,
        "refresh preparation ran before the sample"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == REFRESH_REFUSED_SUBJECT
                && gap.caller == Some(scene.caller)
                && gap.pid == Some(pid)
                && gap.module.is_none()
                && gap.budget.is_none()
                && gap.reason.contains("final-sample permit")
        }),
        "the permitless refresh refuses by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
    assert_no_suspended_gap(&scene);
    assert_eq!(staged_counts(&scene), (1, 0, 0));
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact,
        "prior exact facts are retained"
    );
    assert_eq!(reads.post_sample, 0, "no post-sample provider reads");
    scene.assert_conserved_physical_use();
}

#[test]
fn cgroup_native_owner_refresh_replay_mismatch_refuses_without_publication() {
    // The stored refresh observation names a changed exec while the
    // preparation's fresh checks match, so the commit replay refuses:
    // no new facts publish for the owner, the refusal names the
    // changed image, native authority cancels, and the owner
    // suspends in the same complete pass.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
        (6, 41, 2),
        (7, 41, 1),
        (8, 41, 1),
        (9, 41, 1),
        (10, 41, 1),
    ]);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("the stable member activates");
    let facts_before = scene.engine_module_facts();

    let pid = scene.child_id();
    let (completion, receipt, reads) = scene.commit_observed_pass(None, pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(acquired.borrow().calls(), 10, "refresh fully prepared");
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == REFRESH_REFUSED_SUBJECT
                && gap.caller == Some(scene.caller)
                && gap.pid == Some(pid)
                && gap.reason.contains("refresh commit failed")
                && gap.reason.contains("Changed")
        }),
        "the replay mismatch refuses by name: {:?}",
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
        "the changed image suspends its owner"
    );
    assert_suspended_gap(&scene, scene.caller, pid, SUSPENDED_EXEC_REASON);
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "native authority cancels back to the fallback"
    );
    let facts_after = scene.engine_module_facts();
    assert!(
        facts_after.is_subset(&facts_before),
        "the refused refresh publishes no new facts: {facts_after:?}"
    );
    assert!(
        facts_after.iter().all(|(view, _)| *view != owner.get()),
        "the released owner retains no engine facts"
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
fn cgroup_native_owner_activation_precedes_refresh_in_one_transaction() {
    // One scoped commit per transaction, shared by activation and
    // refresh with activations first: the race pass activates the
    // early member, the follow-up activates the late member while
    // the early owner's refresh waits silently, and only then do
    // refreshes land, stalest owner first, one per pass, with the
    // other owner's facts intact throughout.
    let mut scene = ScopedNativeScene::new();
    let provider_a = scene.dir.path().join("scoped-provider.so");
    let provider_b = scene.build_second_provider();
    scene
        .coordinator
        .engine
        .inputs.module_hints
        .push(provider_b.clone());
    let second_child = scene.spawn_second_child_with_provider("ready-b", &provider_b);
    let (second_caller, second_pid, _) =
        scene.admit_and_settle_distinct_member(second_child, &provider_b, 42, 11);
    let first_pid = scene.child_id();
    let first_caller = scene.caller;
    let first_member_first = first_pid < second_pid;
    let (early_caller, early_pid, early_ticket) = if first_member_first {
        (first_caller, first_pid, 41)
    } else {
        (second_caller, second_pid, 42)
    };
    let (late_caller, late_pid, late_ticket) = if first_member_first {
        (second_caller, second_pid, 42)
    } else {
        (first_caller, first_pid, 41)
    };
    // Preparation order per pass: race (early, late), follow-up
    // (late activation only), refresh pass (early, late), stalest
    // refresh pass (late, early). Five acquisitions each.
    let mut script = Vec::new();
    let mut generation = 1u64;
    for ticket in [
        early_ticket,
        late_ticket,
        late_ticket,
        early_ticket,
        late_ticket,
        late_ticket,
        early_ticket,
    ] {
        for _ in 0..5 {
            script.push((generation, ticket, 1));
            generation += 1;
        }
    }
    let acquired = scene.set_scripted_acquisition(&script);

    let (completion, _, _) =
        scene.commit_observed_pass(Some(early_caller), early_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let early_owner = scene
        .coordinator
        .owner_of(early_caller)
        .expect("the early member activates in the race pass");
    assert_eq!(scene.coordinator.owner_of(late_caller), None);
    assert_eq!(acquired.borrow().calls(), 10);

    let (completion, _, _) =
        scene.commit_observed_pass(Some(late_caller), late_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let late_owner = scene
        .coordinator
        .owner_of(late_caller)
        .expect("the late member activates on the follow-up pass");
    assert_eq!(
        acquired.borrow().calls(),
        15,
        "the activation pass spends no acquisition on the waiting refresh"
    );
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(early_owner)
        .unwrap();
    assert_eq!(
        (epochs.requested, epochs.serviced),
        (0, 0),
        "the deferred refresh was not requested or serviced"
    );
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != REFRESH_REFUSED_SUBJECT),
        "refresh deferral is silent"
    );
    let facts_activated = scene.engine_module_facts();

    // Refresh pass: both prepare, the early owner commits, the late
    // owner's prepared refresh abandons silently with its epoch
    // pending and its staged state fully released.
    let (completion, receipt, _) = scene.commit_observed_pass(None, early_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        acquired.borrow().calls(),
        25,
        "both owners prepared a refresh"
    );
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(early_owner)
        .unwrap();
    assert_eq!((epochs.requested, epochs.serviced), (1, 1));
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(late_owner)
        .unwrap();
    assert_eq!(
        (epochs.requested, epochs.serviced),
        (1, 0),
        "the second prepared refresh stays pending"
    );
    assert_eq!(
        staged_counts(&scene),
        (2, 0, 0),
        "no lease survives deferral"
    );
    assert!(
        facts_activated
            .iter()
            .all(|fact| scene.engine_module_facts().contains(fact)),
        "the refresh commit keeps both owners' facts"
    );
    assert_eq!(receipt.engine_facts, receipt.engine_published);

    // Stalest first: the late owner's pending refresh lands next.
    let (completion, _, _) = scene.commit_observed_pass(None, late_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(acquired.borrow().calls(), 35);
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(late_owner)
        .unwrap();
    assert_eq!(
        epochs.requested, epochs.serviced,
        "the pending refresh landed"
    );
    assert!(epochs.serviced >= 1);
    assert_eq!(staged_counts(&scene), (2, 0, 0));
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != REFRESH_REFUSED_SUBJECT),
        "no refresh refused across the sharing passes"
    );
    assert_no_suspended_gap(&scene);
    let (early_provider, late_provider) = if first_member_first {
        (&provider_a, &provider_b)
    } else {
        (&provider_b, &provider_a)
    };
    assert_eq!(
        scene.engine_module_views_for(early_provider),
        BTreeSet::from([early_owner.get()])
    );
    assert_eq!(
        scene.engine_module_views_for(late_provider),
        BTreeSet::from([late_owner.get()])
    );
}
