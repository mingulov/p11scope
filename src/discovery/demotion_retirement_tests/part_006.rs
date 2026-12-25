
#[test]
fn demotion_retirement_fresh_first_finish_skew_revokes_initial_checkpoint() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(ownership.register_pair(scene.caller, object, 0));
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    // The pair's first scan is queued under the current membership
    // revision, but the attach set grows before any classification
    // runs, so the first finish is an unproven revision-skew Unknown.
    // A fresh summary has no proven Sole to retain: the initial
    // checkpoint revokes (fail-closed), and growth fences into exact
    // named gaps at first Sole service instead of resuming ordinary.
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_grow_attach_revision(&mut scene);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(matches!(
        ownership.candidates(scene.caller, object),
        CurrentCandidates::Unknown
    ));
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::MembersFilter,
        "the first finish is the revision-skew leg"
    );
    assert_ne!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "a fresh pair's first unproven finish still revokes the initial checkpoint"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::MembersFilter
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "growth across the first-finish skew fences instead of resuming ordinary"
    );
}

#[test]
fn demotion_retirement_fresh_summary_staging_after_accepted_scan_keeps_checkpoint() {
    let scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    // A catalog scan for this caller is accepted (POST 201) before the
    // pair's first count stages: no summary exists yet, so no completed
    // classification can have revoked continuity. Live joint cells stage
    // the driver's setup count exactly here; taking checkpoint 0 fences
    // all later steady sole growth at the first Sole service.
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(ownership.newest_accepted_post(scene.caller), 201);
    assert!(ownership.register_pair(scene.caller, object, 0));
    let checkpoint = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(150);
    assert_eq!(
        checkpoint, 1,
        "a fresh summary with no completed classification keeps the initial checkpoint"
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_eq!(
        ownership.ordinary_view(scene.caller, object).sequence,
        checkpoint,
        "the returning same-carrier Sole resumes on the fresh checkpoint"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::None
    );
}

#[test]
fn demotion_retirement_fresh_summary_after_replaced_scan_takes_no_checkpoint() {
    let scene = Scene::shared();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    // Probe the premise on a twin slice: both modules target (A,0x1000)
    // in this scene, so [A,B] is truly Shared for endpoints[0]. The
    // replaced pre-registration scan below therefore stages a real
    // transient-Shared window, not a Sole-to-Sole swap.
    let mut probe = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(probe.register_pair(scene.caller, object, 0));
    round4_queue_ownership(
        &mut probe,
        &scene,
        vec![round4_a_key(&scene), round4_b_key(&scene)],
        100,
    );
    round4_settle_ownership(&mut probe, &scene);
    assert_eq!(probe.newest_accepted_post(scene.caller), 101);
    assert!(matches!(
        probe.candidates(scene.caller, object),
        CurrentCandidates::Shared
    ));
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    // Before the pair registers, an accepted scan proving both carriers
    // (Shared for this object, pinned by the probe above) is replaced by
    // an accepted Sole scan. The fresh summary will only ever classify
    // the Sole scan; the replaced Shared scan is gone, so growth whose
    // read predates it crosses a proven-transient Shared window and must
    // fence into exact named gaps, not resume ordinary on the initial
    // checkpoint.
    round4_queue_ownership(
        &mut ownership,
        &scene,
        vec![round4_a_key(&scene), round4_b_key(&scene)],
        100,
    );
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(ownership.newest_accepted_post(scene.caller), 101);
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(ownership.newest_accepted_post(scene.caller), 201);
    assert!(ownership.register_pair(scene.caller, object, 0));
    let view = ownership.ordinary_view(scene.caller, object);
    assert_eq!(
        view.checkpoint(50),
        0,
        "a replaced pre-registration scan cannot be skipped by the fresh-summary bypass"
    );
    assert_eq!(
        view.checkpoint(250),
        view.sequence,
        "a read after the newest accepted POST still keeps the sequence"
    );
    assert_ne!(view.sequence, 0);
}

/// A program is looked at, and then it loads its provider and calls it. The
/// look says nothing about the pair, whether it was replaced before the pair
/// was known or is judged afterwards.
#[test]
fn a_look_from_before_the_first_call_takes_nothing_from_the_pair() {
    let scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let limits = scene.native.scene.coordinator.registry.limits();
    for known_before_second_look in [false, true] {
        // The first look went on from 100 to 101.
        for (first_call, own) in [(150, true), (101, true), (100, false), (0, false)] {
            let mut ownership = CountOwnership::new(limits);
            let register = |ownership: &mut CountOwnership| {
                assert!(ownership.register_pair(scene.caller, object, first_call));
                ownership.ordinary_view(scene.caller, object).checkpoint(160)
            };
            round4_queue_ownership(&mut ownership, &scene, Vec::new(), 100);
            round4_settle_ownership(&mut ownership, &scene);
            let known = known_before_second_look.then(|| {
                let first = register(&mut ownership);
                round4_settle_ownership(&mut ownership, &scene);
                first
            });
            round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
            round4_settle_ownership(&mut ownership, &scene);
            let first = known.unwrap_or_else(|| register(&mut ownership));
            round4_settle_ownership(&mut ownership, &scene);
            assert!(ownership.sole(scene.caller, object).is_some());
            let later = ownership.ordinary_view(scene.caller, object).sequence;
            let goes_on = first != 0 && later == first;
            assert_eq!(goes_on, own, "{first_call} {known_before_second_look}");
        }
    }
}

#[test]
fn demotion_retirement_equal_replacement_before_registration_keeps_fresh_bypass() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 100);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(ownership.newest_accepted_post(scene.caller), 101);
    // A new endpoint on another object bumps the attach count revision,
    // so the second [A] scan arrives under a new membership revision. It
    // carries the same modules and generation, so the equal branch swaps
    // the receipt without replacing ownership evidence or counting.
    let grown = fx::lower_named(
        &[fx::module_with_targets(
            &scene.pins,
            &scene.b,
            &[(&scene.b, 0x1000), (&scene.b, 0x2000)],
        )],
        &scene.pins,
        crate::plan::AdmissionPolicy::Inventory(scene.native.scene.coordinator.attach_set.budget()),
    );
    scene
        .native
        .scene
        .coordinator
        .attach_set
        .absorb(&grown, &scene.pins);
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.newest_accepted_post(scene.caller),
        201,
        "the equal scan is accepted under the new revision"
    );
    assert_eq!(
        ownership
            .supporting_scan(scene.caller)
            .map(|scan| scan.finished_ns()),
        Some(201),
        "the equal branch swaps the active receipt to the new scan"
    );
    assert!(ownership.register_pair(scene.caller, object, 0));
    let view = ownership.ordinary_view(scene.caller, object);
    assert_eq!(
        view.checkpoint(50),
        view.sequence,
        "an equal pre-registration replacement keeps the fresh-summary bypass"
    );
    assert_ne!(view.sequence, 0);
}

#[test]
fn demotion_retirement_finished_summary_old_read_cannot_borrow_current_sequence() {
    let scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(ownership.register_pair(scene.caller, object, 0));
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(ownership.newest_accepted_post(scene.caller), 401);
    let view = ownership.ordinary_view(scene.caller, object);
    assert_eq!(
        view.checkpoint(300),
        0,
        "a finished summary's old read still cannot borrow the current sequence"
    );
    assert_eq!(
        view.checkpoint(500),
        view.sequence,
        "a read after the newest accepted POST keeps the sequence"
    );
    assert_ne!(view.sequence, 0);
}

#[test]
fn demotion_retirement_round4_failed_caller_source_survives_lagging_summary() {
    let scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(ownership.register_pair(scene.caller, object, 0));
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    ownership.begin_catalog_pass();
    assert!(ownership.queue_observation(scene.caller, Vec::new(), None));
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    assert_eq!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "no summary service occurred during the source failure"
    );
    assert_eq!(ownership.ordinary_view(scene.caller, object).sequence, 0);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "returning A must consume the sticky failure before replacing its old provenance"
    );
}

#[test]
fn demotion_retirement_round4_index_refusal_survives_rebuild_before_summary_service() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut limits = scene.native.scene.coordinator.registry.limits();
    limits.max_edges = 12;
    let mut ownership = CountOwnership::new(limits);
    assert!(ownership.register_pair(scene.caller, object, 0));
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);

    let extras = (0..8)
        .map(|index| {
            fx::provider(
                &scene.native.scene._dir,
                &format!("extra-{index}.so"),
                "additional provider",
            )
        })
        .collect::<Vec<_>>();
    let mut inputs = vec![(scene.a.as_path(), "sha-a"), (scene.b.as_path(), "sha-b")];
    inputs.extend(extras.iter().map(|path| (path.as_path(), "sha-extra")));
    let pins = fx::pass_pins(&inputs);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(scene.native.scene.coordinator.attach_set.budget());
    let grown = fx::lower_named(
        &extras
            .iter()
            .map(|path| fx::module_with_targets(&pins, path, &[(&scene.a, 0x1000)]))
            .collect::<Vec<_>>(),
        &pins,
        policy,
    );
    scene
        .native
        .scene
        .coordinator
        .attach_set
        .absorb(&grown, &pins);
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 300);
    // Real bounded page processing can encounter the cap before any summary
    // turn. Four visits are too few to enter summary service, not a cursor edit.
    for _ in 0..128 {
        let mut budget = RecoveryWorkBudget::new();
        budget.limit_visits(4);
        ownership.advance(
            &scene.native.scene.coordinator.attach_set,
            &scene.native.scene.coordinator.registry,
            &mut budget,
        );
        assert!(budget.visited <= 4);
        if ownership.index_failure() != 0 {
            break;
        }
    }
    assert_ne!(
        ownership.index_failure(),
        0,
        "real membership capacity refusal"
    );
    assert_eq!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "the old Sole summary must still be unserviced at the failure"
    );
    let shrunk = fx::lower_named(
        &extras
            .iter()
            .map(|path| fx::module(&pins, path, &[]))
            .collect::<Vec<_>>(),
        &pins,
        policy,
    );
    scene
        .native
        .scene
        .coordinator
        .attach_set
        .absorb(&shrunk, &pins);
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(
        ownership.sole(scene.caller, object).is_some(),
        "a healthy smaller index must recover"
    );
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "the replaced refused index cannot restore the original ordinary checkpoint"
    );
}

#[test]
fn demotion_retirement_round4_rejected_first_placement_retains_bounded_summary() {
    let mut scene = Scene::shared();
    scene.native.scene.source.spawn(8, 508);
    let caller = scene
        .native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 80)
        .unwrap();
    let mut catalog = members_catalog(
        &scene,
        &[(7, scene.caller, 41), (8, caller, 108)],
        true,
        250,
    );
    for process in &mut catalog.processes {
        process.complete_scan = None;
    }
    scene.apply(catalog, 250);
    let before = scene
        .native
        .scene
        .coordinator
        .pairs.count_ownership
        .retained_cells()
        .2;
    scene.native.answer(8, 508, 108);
    let mut row = scene.native.row(108, 1, 8, 300, 0);
    row.entry_count = 5;
    let key = PairKey::of(&row);
    scene.native.witness(vec![row]);
    assert!(
        matches!(
            scene.native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Dropped { base: 5, .. })
        ),
        "the real shared first request must reject"
    );
    assert!(!scene.native.scene.coordinator.recovery.recoveries.contains_key(&key));
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .retained_cells()
            .2,
        before + 1,
        "registration/tombstones count even when the first historical placement rejects"
    );
    for _ in 0..16 {
        scene.horizons();
    }
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .retained_cells()
            .2,
        before + 1
    );
}

#[test]
fn demotion_retirement_round3_three_slot_movement_and_mixed_revocation_are_bounded() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round3_more_members();
    for &(pid, _, _) in &members {
        scene.native.unavailable_answer(pid, 500 + u64::from(pid));
    }
    // pid7's fixture start is500, not507.
    scene.native.unavailable_answer(7, 500);
    scene.apply(members_catalog(&scene, &members, true, 200), 200);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 7))
            .collect(),
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene.apply(members_catalog(&scene, &members, false, 300), 300);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 8))
            .collect(),
    );
    scene.apply(members_catalog(&scene, &members, true, 350), 350);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 9))
            .collect(),
    );
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .any(|recovery| recovery
                .pending_reads()
                .iter()
                .flatten()
                .any(|tag| tag.read.count == 9 && tag.scan.started_ns() == 350)),
        "actual new waiting receipt retains its original read during movement"
    );
    let old_receipts = round3_receipts(&scene);
    round3_assert_slots(&scene);
    receipts.assert_bounded();
    // Replace a genuinely different waiting observation, before pair service
    // can settle every original S300. This is the separately classified mixed
    // interval case, not a rescue rescan of either original isolated RED.
    scene.apply(members_catalog(&scene, &members, false, 400), 400);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 10))
            .collect(),
    );
    for _ in 0..80 {
        scene.horizons();
        round3_assert_slots(&scene);
        receipts.assert_bounded();
    }
    // Dropping an unexamined waiting scan does not prove a competing epoch.
    // Depending on actual bounded comparison order, a retained S300/read8 or
    // the new S400/read10 may qualify; detached9 supplies neither boundary.
    for recovery in scene.native.scene.coordinator.recovery.recoveries.values() {
        let read = recovery
            .fence()
            .expect("actual full source/read survives classification");
        assert!(
            matches!(read.count, 8 | 10),
            "discarded scalar9 cannot supply a fence"
        );
        assert_eq!(
            recovery.scan().unwrap().started_ns(),
            if read.count == 8 { 300 } else { 400 }
        );
        assert!(recovery.sighting().is_none());
    }
    for &(pid, _, ticket) in &members {
        scene.native.answer(
            pid,
            if pid == 7 { 500 } else { 500 + u64::from(pid) },
            ticket,
        );
    }
    for _ in 0..40 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for recovery in scene.native.scene.coordinator.recovery.recoveries.values() {
        assert_eq!(edge_count(&scene.native, recovery.caller(), "a.so"), 5);
        assert_eq!(
            edge_count(&scene.native, recovery.caller(), "b.so"),
            10 - recovery.fence().unwrap().count
        );
    }
    assert!(
        old_receipts
            .iter()
            .any(|reference| reference.upgrade().is_none()),
        "obsolete receipt allocations release"
    );
}

#[test]
fn demotion_retirement_round3_later_obsolete_read_keeps_selected_continuation() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round3_more_members();
    scene.apply(members_catalog(&scene, &members, true, 200), 200);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 7))
            .collect(),
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    scene.apply(members_catalog(&scene, &members, false, 300), 300);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 8))
            .collect(),
    );
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .all(|recovery| recovery.fence().is_some_and(|read| read.count == 8))
    );
    let original: HashMap<_, _> = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .map(|(&key, recovery)| {
            (
                key,
                (
                    recovery.epoch(),
                    recovery.fence().unwrap(),
                    recovery.scan().unwrap().started_ns(),
                ),
            )
        })
        .collect();
    // Keep B-only processing ahead of an unexamined A+B waiting receipt;
    // replace that waiting receipt after its actual9, preserving validated S300.
    scene.apply(members_catalog(&scene, &members, false, 400), 400);
    scene.apply(members_catalog(&scene, &members, true, 450), 450);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 9))
            .collect(),
    );
    let waiting_reads = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .filter(|(_, recovery)| {
            recovery
                .pending_reads()
                .iter()
                .flatten()
                .any(|tag| tag.read.count == 9 && tag.scan.started_ns() == 450)
        })
        .map(|(&key, _)| key)
        .collect::<Vec<_>>();
    assert!(
        !waiting_reads.is_empty(),
        "real unresolved later receipt retains actual9"
    );
    scene.apply(members_catalog(&scene, &members, false, 500), 500);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 10))
            .collect(),
    );
    for _ in 0..80 {
        scene.horizons();
        round3_assert_slots(&scene);
        receipts.assert_bounded();
    }
    let mut preserved = 0;
    for key in waiting_reads {
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
        let (epoch, fence, started) = original[&key];
        if recovery.epoch() != epoch {
            continue;
        } // A actually completed: a genuine new epoch.
        preserved += 1;
        assert_eq!(
            (
                edge_count(&scene.native, recovery.caller(), "a.so"),
                edge_count(&scene.native, recovery.caller(), "b.so")
            ),
            (5, 2)
        );
        assert_eq!(
            (
                recovery.fence().unwrap().count,
                recovery.fence().unwrap().anchor_ns,
                recovery.fence().unwrap().last_ns
            ),
            (8, fence.anchor_ns, fence.last_ns)
        );
        assert_eq!(recovery.scan().unwrap().started_ns(), started);
        assert!(
            !scene
                .native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.caller == Some(recovery.caller()) && gap.reason.contains("(8, 9]")),
            "unexamined obsolete9 cannot consume the surviving valid continuation"
        );
    }
    assert!(
        preserved > 0,
        "an actual dropped waiting receipt must leave a continuing selected epoch"
    );
}

#[test]
fn demotion_retirement_round3_cancellation_preserves_historical_predecessor() {
    for cancellation in 0..3 {
        let receipts = WorkReceipts::begin();
        let mut scene = Scene::placed();
        scene.observe(true, false, 200);
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
        let key = *scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .keys()
            .next()
            .unwrap();
        let history = scene
            .native
            .scene
            .coordinator
            .placement.pending_ids
            .iter()
            .map(|(&id, pending)| (id, (pending.observation.count, pending.generation)))
            .collect::<HashMap<_, _>>();
        let catalog = scene.catalog(false, true, 300);
        round3_apply_unpublished(&mut scene, catalog, 300);
        scene.native.unavailable_answer(7, 500);
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 8)]);
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
        match cancellation {
            0 => {
                scene.native.scene.source.kill(7);
                scene.native.scene.coordinator.observe_empty_pass(
                    &mut crate::discovery::engine::inventory::UnavailableImageGuard,
                    &mut scene.native.cookies,
                    "owned exact caller canceled before proof",
                    350,
                );
            }
            1 => {
                scene.native.stage(NativeBatch::Finish {
                    domain: scene.native.domain,
                });
            }
            _ => {
                let catalog = scene.catalog(false, false, 350);
                round3_apply_unpublished(&mut scene, catalog, 350);
            }
        }
        for (&id, &(count, generation)) in &history {
            let pending = scene
                .native
                .scene
                .coordinator
                .placement.pending_ids
                .get(&id)
                .expect("historical handle survives cancellation");
            assert_eq!(
                (pending.observation.count, pending.generation),
                (count, generation)
            );
        }
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        for _ in 0..20 {
            scene.horizons();
            receipts.assert_bounded();
        }
        assert_eq!(scene.counts(), (5, 0));
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
        assert!(
            recovery.fence().is_none()
                && recovery.sighting().is_none()
                && recovery.pending_reads().iter().all(Option::is_none)
        );
        assert!(!recovery.recovered());
        let gaps = scene.native.scene.coordinator.registry.gaps().len();
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        scene.horizons();
        assert_eq!(
            scene.native.scene.coordinator.registry.gaps().len(),
            gaps,
            "no duplicate historical disclosure"
        );
    }
}

#[test]
fn demotion_retirement_round3_predecessor_decision_order_and_replay_are_immutable() {
    for reverse in [false, true] {
        let receipts = WorkReceipts::begin();
        let mut scene = Scene::placed();
        scene.observe(true, false, 200);
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 6)]);
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
        let key = *scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .keys()
            .next()
            .unwrap();
        let mut old = scene
            .native
            .scene
            .coordinator
            .placement.pending_ids
            .values()
            .map(|pending| pending.observation.count)
            .collect::<Vec<_>>();
        old.sort_unstable();
        assert_eq!(old, vec![6, 7]);
        let catalog = scene.catalog(false, true, 300);
        round3_apply_unpublished(&mut scene, catalog, 300);
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 8)]);
        let eight = scene.native.scene.coordinator.pairs.pair_counts[&key];
        scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
        assert_eq!(scene.native.scene.coordinator.placement.pending_ids.len(), 2);
        scene.native.scene.coordinator.registry.publish();
        let mut decisions = scene
            .native
            .scene
            .coordinator
            .registry
            .take_pending_count_decisions();
        assert_eq!(decisions.len(), 2);
        if reverse {
            decisions.reverse();
        }
        crate::discovery::caller_registry::tests::deliver_pending_decisions(
            &mut scene.native.scene.coordinator.registry,
            &decisions,
        );
        scene.native.scene.coordinator.finalize_pending_counts();
        for _ in 0..20 {
            scene.horizons();
            receipts.assert_bounded();
        }
        assert_eq!(scene.counts(), (5, 2));
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
        assert_eq!(
            (
                recovery.fence().unwrap().count,
                recovery.fence().unwrap().anchor_ns
            ),
            (8, eight.anchor_ns)
        );
        assert_eq!(recovery.watermark(), 10);
        let gaps = scene.native.scene.coordinator.registry.gaps().len();
        // Replay actual historical decisions after placement generation changed.
        crate::discovery::caller_registry::tests::deliver_pending_decisions(
            &mut scene.native.scene.coordinator.registry,
            &decisions,
        );
        scene.native.scene.coordinator.finalize_pending_counts();
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(scene.counts(), (5, 2));
        assert_eq!(
            scene.native.scene.coordinator.recovery.recoveries[&key].watermark(),
            10
        );
        assert_eq!(scene.native.scene.coordinator.registry.gaps().len(), gaps);
    }
}

#[test]
fn demotion_retirement_round3_placed_predecessor_resumes_unchanged_carrier_growth() {
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::placed();
    // Admit the common B endpoint without a B mapping edge. Generic Pending7
    // is real, but its eventual publication has exactly one eligible A edge.
    let mut catalog = members_catalog_paths(&scene, &[(7, scene.caller, 41)], &[&scene.a], 200);
    catalog.processes[0].complete_scan = None;
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &[
                fx::module_with_targets(&scene.pins, &scene.a, &[(&scene.a, 0x1000)]),
                fx::module_with_targets(&scene.pins, &scene.b, &[(&scene.a, 0x1000)]),
            ],
            &scene.pins,
            crate::plan::AdmissionPolicy::Inventory(
                scene.native.scene.coordinator.attach_set.budget(),
            ),
        ),
        pins: fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b")]),
        modules: Vec::new(),
    });
    scene.apply(catalog, 200);
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 7)]);
    assert!(
        scene
            .native
            .scene
            .coordinator
            .placement.pending_ids
            .values()
            .any(|pending| pending.observation.count == 7)
    );
    let before_gaps = scene.native.scene.coordinator.registry.gaps().len();
    let catalog = members_catalog_paths(&scene, &[(7, scene.caller, 41)], &[&scene.a], 300);
    round3_apply_unpublished(&mut scene, catalog, 300);
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 8)]);
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(edge_count(&scene.native, scene.caller, "a.so"), 10);
    assert!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .edges()
            .filter(|edge| edge.caller == scene.caller)
            .all(|edge| edge.entry_count == 0
                || scene
                    .native
                    .scene
                    .coordinator
                    .registry
                    .module(edge.module)
                    .is_some_and(|module| module.paths.iter().any(|path| path.ends_with("a.so"))))
    );
    assert!(
        !scene
            .native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .skip(before_gaps)
            .any(|gap| gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED)
    );
}
