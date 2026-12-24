
#[test]
fn cgroup_native_owner_second_prepared_member_defers_with_first_intact() {
    // R2 distinct-provider positive: two members map DIFFERENT
    // provider files with distinct nonempty physical identities. Both
    // prepare against the same committed state; the first (pid order)
    // activates while the second defers with a named refusal and
    // released state, and the first member's engine facts are not
    // overwritten. A follow-up pass activates the deferred member;
    // both owners keep nonempty pin claims and modules on their own
    // providers, their published facts survive, and no pre-existing
    // fact is lost. The shared-provider control lives in the next
    // twin. RED while the members share one provider or a commit
    // replaces the other member's facts.
    let mut scene = ScopedNativeScene::new();
    let provider_a = scene.dir.path().join("scoped-provider.so");
    let provider_b = scene.build_second_provider();
    assert_ne!(provider_a, provider_b, "the twin maps two provider files");
    let bytes_a = std::fs::read(&provider_a).unwrap();
    let bytes_b = std::fs::read(&provider_b).unwrap();
    assert!(
        !bytes_a.is_empty() && !bytes_b.is_empty(),
        "both providers are nonempty"
    );
    assert_ne!(bytes_a, bytes_b, "the two providers have distinct bytes");
    let meta_a = std::fs::metadata(&provider_a).unwrap();
    let meta_b = std::fs::metadata(&provider_b).unwrap();
    assert_ne!(
        (
            std::os::unix::fs::MetadataExt::dev(&meta_a),
            std::os::unix::fs::MetadataExt::ino(&meta_a)
        ),
        (
            std::os::unix::fs::MetadataExt::dev(&meta_b),
            std::os::unix::fs::MetadataExt::ino(&meta_b)
        ),
        "the two providers have distinct file identities"
    );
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
    // Preparation order follows pid order; script in that same order
    // so each member's checks consume its own ticket's observations.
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
    let mut script = Vec::new();
    for (ticket, first_gen) in [(early_ticket, 1), (late_ticket, 6), (late_ticket, 11)] {
        for generation in first_gen..first_gen + 5 {
            script.push((generation, ticket, 1));
        }
    }
    let acquired = scene.set_scripted_acquisition(&script);
    let facts_before = scene.engine_module_facts();

    // Race pass: exactly one member activates.
    let (completion, receipt, _) =
        scene.commit_observed_pass(Some(early_caller), early_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(completion.admitted, 0);
    assert_eq!(completion.scan_callers, 2);
    let early_owner = scene
        .coordinator
        .owner_of(early_caller)
        .expect("the first prepared member activates");
    assert_eq!(
        scene.coordinator.owner_of(late_caller),
        None,
        "the second prepared member defers within one transaction"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.caller == Some(late_caller)
                && gap.pid == Some(late_pid)
                && gap.reason.contains("deferred to a later pass")
        }),
        "the deferred member refuses by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
    let facts_race = scene.engine_module_facts();
    assert!(
        facts_before.iter().all(|fact| facts_race.contains(fact)),
        "no pre-existing fact lost: {facts_before:?} vs {facts_race:?}"
    );
    let (early_provider, late_provider) = if first_member_first {
        (&provider_a, &provider_b)
    } else {
        (&provider_b, &provider_a)
    };
    assert_eq!(
        scene.engine_module_views_for(early_provider),
        BTreeSet::from([early_owner.get()]),
        "only the activated member's provider facts commit"
    );
    assert!(
        scene.engine_module_views_for(late_provider).is_empty(),
        "the deferred member's provider commits no facts"
    );
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!(
        (owners, reservations, leases),
        (1, 0, 0),
        "the deferred member releases its staged state"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "race-pass revisions publish"
    );

    // Follow-up pass: the deferred member activates on fresh
    // preparation; both members' facts survive.
    let (completion, receipt, _) =
        scene.commit_observed_pass(Some(late_caller), late_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let late_owner = scene
        .coordinator
        .owner_of(late_caller)
        .expect("the deferred member activates on the next pass");
    let facts_final = scene.engine_module_facts();
    assert!(
        facts_race.iter().all(|fact| facts_final.contains(fact)),
        "the first member's facts survive the second activation: {facts_race:?} vs {facts_final:?}"
    );
    let (first_owner, second_owner) = if first_member_first {
        (early_owner, late_owner)
    } else {
        (late_owner, early_owner)
    };
    assert_eq!(
        scene.engine_module_views_for(&provider_a),
        BTreeSet::from([first_owner.get()]),
        "the first member's provider facts survive"
    );
    assert_eq!(
        scene.engine_module_views_for(&provider_b),
        BTreeSet::from([second_owner.get()]),
        "the second member's provider facts survive"
    );
    for (owner, provider) in [(first_owner, &provider_a), (second_owner, &provider_b)] {
        let claims = scene
            .coordinator
            .engine
            .publish.pinned
            .view_claims(owner)
            .unwrap_or_else(|| panic!("owner {} retains pin claims", owner.get()));
        assert!(
            !claims.pins.is_empty() || !claims.tables.is_empty() || !claims.targets.is_empty(),
            "owner {} keeps nonempty pin claims",
            owner.get()
        );
        let paths = scene.owner_claim_paths(owner);
        assert!(
            !paths.is_empty(),
            "owner {} claims a nonempty provider identity",
            owner.get()
        );
        assert!(
            paths
                .iter()
                .any(|path| Path::new(path) == provider.as_path()),
            "owner {} claims its own provider: {paths:?}",
            owner.get()
        );
    }
    for owner in [early_owner, late_owner] {
        let epochs = scene
            .coordinator
            .engine
            .inventory_owner_epochs(owner)
            .unwrap();
        assert_eq!(
            epochs.image_state,
            super::super::inventory::ImageCheck::Exact
        );
        assert_eq!(epochs.requested, epochs.serviced);
        // Additions-only, not VerifiedAbsence: each member maps exactly
        // one of the two hints, so its scan records the other hint as
        // verified-absent (`scan.rs` hint skip), which keeps the receipt
        // from closing a complete revision (`inventory.rs` pinning gate).
        // Authority is still exact and the facts still commit; the
        // single-member twins pin the complete case.
        assert_eq!(
            epochs.complete, None,
            "distinct-provider activation commits additions-only"
        );
    }
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!((owners, reservations, leases), (2, 0, 0));
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "follow-up revisions publish"
    );
    assert_eq!(
        acquired.borrow().calls(),
        15,
        "both members prepare in the race pass; the deferred member prepares again"
    );
    let first_edges: Vec<_> = scene
        .coordinator
        .registry()
        .edges_of(first_caller)
        .collect();
    let second_edges: Vec<_> = scene
        .coordinator
        .registry()
        .edges_of(second_caller)
        .collect();
    assert_eq!(first_edges.len(), 1);
    assert_eq!(second_edges.len(), 1);
    assert_ne!(
        first_edges[0].module, second_edges[0].module,
        "the members keep distinct modules"
    );
    assert_eq!(first_edges[0].entry_count, 7, "physical use is conserved");
    assert_eq!(second_edges[0].entry_count, 11, "physical use is conserved");
}

#[test]
fn cgroup_native_owner_shared_provider_members_keep_consistent_claims() {
    // R2 shared-provider case: two members map the same provider
    // file. The race pass activates one and defers the other; the
    // follow-up pass activates the deferred member. Both owners keep
    // their pin claims on the shared object, the attach set gains no
    // duplicate endpoints, and both registry edges share one module.
    // RED while the second commit replaces the first member's facts.
    let mut scene = ScopedNativeScene::new();
    let provider = scene.dir.path().join("scoped-provider.so");
    let second_child = scene.spawn_second_child("ready-b");
    let (second_caller, second_pid, _) = scene.admit_and_settle_second_member(second_child, 42, 11);
    let first_pid = scene.child_id();
    let first_caller = scene.caller;
    let endpoints_admitted = scene.provider_endpoint_count(&provider);
    assert!(
        endpoints_admitted > 0,
        "the shared provider is attached before the race"
    );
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
    let mut script = Vec::new();
    for (ticket, first_gen) in [(early_ticket, 1), (late_ticket, 6), (late_ticket, 11)] {
        for generation in first_gen..first_gen + 5 {
            script.push((generation, ticket, 1));
        }
    }
    let acquired = scene.set_scripted_acquisition(&script);

    let (completion, receipt, _) =
        scene.commit_observed_pass(Some(early_caller), early_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let early_owner = scene
        .coordinator
        .owner_of(early_caller)
        .expect("the first prepared member activates");
    assert_eq!(
        scene.coordinator.owner_of(late_caller),
        None,
        "the second prepared member defers within one transaction"
    );
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.caller == Some(late_caller)
                && gap.pid == Some(late_pid)
                && gap.reason.contains("deferred to a later pass")
        }),
        "the deferred member refuses by name"
    );
    assert_eq!(
        scene.engine_module_views_for(&provider),
        BTreeSet::from([early_owner.get()]),
        "only the activated member's facts commit"
    );
    assert_eq!(
        scene.provider_endpoint_count(&provider),
        endpoints_admitted,
        "the race pass duplicates no shared endpoint"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "race-pass revisions publish"
    );

    let (completion, receipt, _) =
        scene.commit_observed_pass(Some(late_caller), late_pid, PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    let late_owner = scene
        .coordinator
        .owner_of(late_caller)
        .expect("the deferred member activates on the next pass");
    assert_eq!(
        scene.engine_module_views_for(&provider),
        BTreeSet::from([early_owner.get(), late_owner.get()]),
        "both members' facts survive on the shared provider"
    );
    for owner in [early_owner, late_owner] {
        let claims = scene
            .coordinator
            .engine
            .publish.pinned
            .view_claims(owner)
            .expect("each owner retains pin claims on the shared object");
        assert!(
            !claims.pins.is_empty() || !claims.tables.is_empty() || !claims.targets.is_empty(),
            "owner {} keeps shared claims",
            owner.get()
        );
    }
    assert_eq!(
        scene.provider_endpoint_count(&provider),
        endpoints_admitted,
        "the follow-up pass duplicates no shared endpoint"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "follow-up revisions publish"
    );
    assert_eq!(acquired.borrow().calls(), 15);
    for (caller, count) in [(first_caller, 7), (second_caller, 11)] {
        let edges: Vec<_> = scene.coordinator.registry().edges_of(caller).collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].module, scene.module, "one shared module");
        assert_eq!(edges[0].entry_count, count, "physical use is conserved");
    }
}

#[test]
fn cgroup_native_owner_handleless_pass_keeps_standing_deferral_disclosure() {
    // Coordinated replacement: without an acquisition handle, the
    // coordinator emits the precise unavailable disclosure the H6
    // consumer now recognizes under its controlled proof, with its
    // exact reason and caller-less shape, recorded every pass. The
    // superseded deferral subject never emits from current code (old
    // reports keep their own recognition). RED while the producer
    // still emits the superseded subject.
    const OLD_SUBJECT: &str = "native owner activation unavailable";
    const OLD_REASON: &str =
        "no image acquisition handle is installed; scan-pinned fallback retained";
    let mut scene = ScopedNativeScene::new();
    // No acquisition installed: the production handle-less path.
    let gaps = scene.coordinator.registry().gaps();
    let admitted_index = gaps
        .iter()
        .position(|gap| gap.subject == OLD_SUBJECT)
        .expect("the standing deferral disclosure emits on the handle-less path");
    let admitted_gap = &gaps[admitted_index];
    assert_eq!(admitted_gap.reason, OLD_REASON);
    assert_eq!(admitted_gap.caller, None);
    assert_eq!(admitted_gap.module, None);
    assert_eq!(admitted_gap.pid, None);
    assert_eq!(admitted_gap.budget, None);
    let repeats_before = scene.coordinator.registry().gap_repeats()[admitted_index];

    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    let completion = scene.commit_membership_pass(false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);

    let gaps = scene.coordinator.registry().gaps();
    let index = gaps
        .iter()
        .position(|gap| gap.subject == OLD_SUBJECT)
        .expect("the standing disclosure persists across passes");
    assert_eq!(gaps[index].reason, OLD_REASON);
    assert_eq!(
        scene.coordinator.registry().gap_repeats()[index],
        repeats_before + 2,
        "the disclosure carries matching publication records"
    );
    assert!(
        gaps.iter()
            .all(|gap| gap.subject != "scoped native owner admission deferred"),
        "the superseded deferral subject never emits from current code: {:?}",
        gaps.iter()
            .map(|gap| gap.subject.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn cgroup_native_owner_migration_refusal_publishes_engine_revisions() {
    // R4 migration control: preparation dirties engine facts, every
    // activation is refused, and the final receipt still publishes
    // the dirtied revisions with no subsequent batch to repair them.
    // RED while the revision tail runs only after activation.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let (completion, receipt, _) =
        scene.commit_observed_pass(Some(scene.caller), scene.child_id(), PassAction::MigrateOut);
    assert!(matches!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(_)
    ));
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    scene.assert_conserved_physical_use();
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("final-sample permit")
        }),
        "a permitless member refuses by name"
    );
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!((owners, reservations, leases), (0, 0, 0));
    assert_eq!(
        acquired.borrow().calls(),
        5,
        "preparation ran its owner I/O before the refusal"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "the final receipt publishes the revisions dirtied by refused work"
    );
    assert_eq!(
        scene.coordinator.engine.publish.published_facts_revision, scene.coordinator.engine.publish.facts_revision,
        "no refusal revision is left unpublished"
    );
}

#[test]
fn cgroup_native_owner_death_refusal_publishes_engine_revisions() {
    // R4 death control: the member dies after full preparation; the
    // refusal still publishes the dirtied engine revisions with no
    // subsequent batch. RED while the tail runs only after activation.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let caller = scene.caller;
    let pid = scene.child_id();
    let (_, receipt, _) = scene.commit_observed_pass(Some(caller), pid, PassAction::KillChild);
    assert_eq!(scene.coordinator.owner_of(caller), None);
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("final-sample permit")
        }),
        "a dead member refuses by name"
    );
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!((owners, reservations, leases), (0, 0, 0));
    assert_eq!(
        acquired.borrow().calls(),
        5,
        "preparation ran its owner I/O before the death"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "the final receipt publishes the revisions dirtied by refused work"
    );
    assert_eq!(
        scene.coordinator.engine.publish.published_facts_revision, scene.coordinator.engine.publish.facts_revision,
        "no refusal revision is left unpublished"
    );
}

#[test]
fn cgroup_native_owner_permitted_member_of_incomplete_transaction_releases_without_activation() {
    // (Some permit, Incomplete outcome): the retained member keeps
    // its final-sample permit while a migrated sibling makes the
    // transaction incomplete, so the fence releases the permitted
    // member without activation. Authority stays scan-pinned,
    // counts stay conserved, and no staged state survives.
    let mut scene = ScopedNativeScene::new();
    let second_child = scene.spawn_second_child("ready-b");
    let (second_caller, second_pid, _) = scene.admit_and_settle_second_member(second_child, 42, 11);
    let first_pid = scene.child_id();
    let first_caller = scene.caller;
    let first_member_first = first_pid < second_pid;
    let mut script = Vec::new();
    for (ticket, first_gen) in if first_member_first {
        [(41, 1), (42, 6)]
    } else {
        [(42, 1), (41, 6)]
    } {
        for generation in first_gen..first_gen + 5 {
            script.push((generation, ticket, 1));
        }
    }
    let acquired = scene.set_scripted_acquisition(&script);
    let (completion, receipt, reads) = scene.commit_observed_pass(
        Some(first_caller),
        first_pid,
        PassAction::RetainOnly(first_pid),
    );
    assert!(matches!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(_)
    ));
    assert_eq!(
        scene.coordinator.owner_of(first_caller),
        None,
        "the fence releases the permitted member without activation"
    );
    assert_eq!(scene.coordinator.owner_of(second_caller), None);
    for caller in [first_caller, second_caller] {
        assert_eq!(
            scene
                .coordinator
                .adapter()
                .record(caller)
                .unwrap()
                .authority,
            ImageAuthority::ScanPinned,
            "no exact authority without activation"
        );
    }
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.caller == Some(first_caller)
                && gap.pid == Some(first_pid)
                && gap.reason.contains("did not complete")
        }),
        "the permitted member of an incomplete transaction refuses by the fence reason: {:?}",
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
            gap.subject == "native owner activation refused"
                && gap.caller == Some(second_caller)
                && gap.pid == Some(second_pid)
                && gap.reason.contains("final-sample permit")
        }),
        "the migrated member refuses by the permit reason"
    );
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!(
        (owners, reservations, leases),
        (0, 0, 0),
        "no reservation or lease survives the fence"
    );
    assert_eq!(
        acquired.borrow().calls(),
        10,
        "both members prepared before the fence refused"
    );
    for (caller, count) in [(first_caller, 7), (second_caller, 11)] {
        let edges: Vec<_> = scene.coordinator.registry().edges_of(caller).collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].entry_count, count, "physical use is conserved");
    }
    assert!(
        reads.pre_sample > 0,
        "preparation ran its provider validation: {reads:?}"
    );
    assert_eq!(
        reads.post_sample, 0,
        "the fence refusal reads no provider metadata post-sample: {reads:?}"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "the fence refusal publishes the dirtied revisions"
    );
}

#[test]
fn cgroup_native_owner_fresh_observation_mismatch_refuses_with_rollback() {
    // Fresh-observation mismatch after a valid factory result. First,
    // a changed exec at the later scan checkpoint refuses during
    // preparation; then a stored observation mismatch reaches the
    // real activation replay, which refuses, rolls the installed
    // authority back to scan-pinned, publishes nothing for the
    // owner, and releases the staged state. Both publish the
    // revisions their scans dirtied.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[(1, 41, 1), (2, 41, 1), (3, 41, 2)]);
    let (completion, receipt, reads) =
        scene.commit_observed_pass(Some(scene.caller), scene.child_id(), PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        None,
        "a changed exec at the scan checkpoint refuses activation"
    );
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the scan fallback stands"
    );
    scene.assert_conserved_physical_use();
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("staged owner scan failed")
                && gap.reason.contains("Changed")
        }),
        "the scan-checkpoint veto refuses by name: {:?}",
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect::<Vec<_>>()
    );
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!((owners, reservations, leases), (0, 0, 0));
    assert_eq!(
        acquired.borrow().calls(),
        3,
        "the veto fires at the later scan checkpoint"
    );
    assert!(
        reads.pre_sample > 0,
        "preparation ran its provider validation: {reads:?}"
    );
    assert_eq!(
        reads.post_sample, 0,
        "the scan refusal reads no provider metadata post-sample: {reads:?}"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "the scan refusal publishes the dirtied revisions"
    );

    // Stored observation mismatch: preparation's fresh checks all
    // match, but the stored observation names a changed exec, so the
    // activation replay refuses and rolls back.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 2),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let facts_before = scene.engine_module_facts();
    let (completion, receipt, reads) =
        scene.commit_observed_pass(Some(scene.caller), scene.child_id(), PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        scene.coordinator.owner_of(scene.caller),
        None,
        "a stored observation mismatch refuses activation"
    );
    assert_eq!(
        scene
            .coordinator
            .adapter()
            .record(scene.caller)
            .unwrap()
            .authority,
        ImageAuthority::ScanPinned,
        "the installed authority rolls back on replay mismatch"
    );
    scene.assert_conserved_physical_use();
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native owner activation refused"
                && gap.reason.contains("staged owner activation failed")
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
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| !gap.reason.contains("rollback missed")),
        "the rollback lands on its installed image"
    );
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!((owners, reservations, leases), (0, 0, 0));
    assert_eq!(acquired.borrow().calls(), 5);
    assert_eq!(
        scene.engine_module_facts(),
        facts_before,
        "the refused commit publishes no owner facts"
    );
    assert!(
        reads.pre_sample > 0,
        "preparation ran its provider validation: {reads:?}"
    );
    assert_eq!(
        reads.post_sample, 0,
        "the replay refusal reads no provider metadata post-sample: {reads:?}"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "the replay refusal publishes the dirtied revisions"
    );
}

// --- G9/F-10 activation-rollback twins --------------------------------------
// The rollback miss is unreachable through the synchronous commit
// (install, engine-only activation, cancel — no hook runs between),
// so these twins drive the real failure seams directly: a real
// scene, real binder images, a real final-sample permit and proof.

use crate::discovery::caller_registry::CallerLifecycle;

impl ScopedNativeScene {
    /// One final-sampled collection for `pid` without committing: the
    /// same `sample_end` + `permit` seam the commit uses, so the proof
    /// below is a genuine final-sample permit proof.
    fn final_sampled_collection(&mut self, pid: u32) -> CgroupCollection {
        let mut collection = self
            .coordinator
            .cgroup_collector(
                std::mem::take(&mut self.state),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        collection.sample_end(&BTreeSet::from([pid]));
        collection
    }
}
