
#[test]
fn demotion_retirement_round3_receipt_allocations_plateau_and_release() {
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::shared();
    scene.native.unavailable_answer(7, 500);
    scene.observe(false, true, 300);
    scene.count(8);
    scene.count(10);
    let mut weak = round3_receipts(&scene);
    let mut max_alive = 0;
    let mut max_path_capacity = 0;
    for at in 400..480 {
        scene.observe(false, true, at);
        weak.extend(round3_receipts(&scene));
        weak.sort_by_key(std::sync::Weak::as_ptr);
        weak.dedup_by_key(|reference| reference.as_ptr());
        let alive = weak
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .collect::<Vec<_>>();
        max_alive = max_alive.max(alive.len());
        for scan in &alive {
            let capacity = scan
                .generation()
                .exe
                .as_ref()
                .and_then(|exe| exe.path.as_ref())
                .map_or(0, String::capacity);
            max_path_capacity = max_path_capacity.max(capacity);
        }
        assert!(alive.len() <= 8, "4R + 3C + P bound for R=C=P=1");
        round3_assert_slots(&scene);
        scene.horizons();
        receipts.assert_bounded();
    }
    println!(
        "round3 PairRecovery offsets caller={} endpoint={} carrier={} epoch={} scan={} sighting={} fence={} tags={} H={} D={} watermark={} blocked={} recovered={} deferred={} refused={} epoch_pending={}",
        std::mem::offset_of!(PairRecovery, caller),
        std::mem::offset_of!(PairRecovery, endpoint),
        std::mem::offset_of!(PairRecovery, carrier),
        std::mem::offset_of!(PairRecovery, epoch),
        std::mem::offset_of!(PairRecovery, scan),
        std::mem::offset_of!(PairRecovery, sighting),
        std::mem::offset_of!(PairRecovery, fence),
        std::mem::offset_of!(PairRecovery, pending_reads),
        std::mem::offset_of!(PairRecovery, withheld_through),
        std::mem::offset_of!(PairRecovery, discarded_through),
        std::mem::offset_of!(PairRecovery, watermark),
        std::mem::offset_of!(PairRecovery, blocked),
        std::mem::offset_of!(PairRecovery, recovered),
        std::mem::offset_of!(PairRecovery, deferred_count),
        std::mem::offset_of!(PairRecovery, receipt_refused),
        std::mem::offset_of!(PairRecovery, epoch_pending)
    );
    println!(
        "round3 actual layouts: PairRecovery={} TaggedCountRead={} OwnershipScan={} CompleteMemberScan={} ArcStrong={} ArcWeak={} retained_receipt_peak={} max_exe_path_capacity={} conservative_allocations=4R+3C+P",
        std::mem::size_of::<PairRecovery>(),
        std::mem::size_of::<TaggedCountRead>(),
        std::mem::size_of::<OwnershipScan>(),
        std::mem::size_of::<crate::inspect_system::CompleteMemberScan>(),
        std::mem::size_of::<std::sync::atomic::AtomicUsize>(),
        std::mem::size_of::<std::sync::atomic::AtomicUsize>(),
        max_alive,
        max_path_capacity
    );
    let catalog = scene.catalog(false, false, 500);
    scene.apply(catalog, 500);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert!(
        weak.iter().all(|reference| reference.upgrade().is_none()),
        "failed source releases caller, pair and stale summary receipt ownership"
    );
    assert_eq!(scene.counts(), (5, 0));
}

#[test]
fn demotion_retirement_round3_old_prefix_finishes_before_unproven_first_read() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round3_more_members();
    for &(pid, _, _) in &members {
        scene
            .native
            .unavailable_answer(pid, if pid == 7 { 500 } else { 500 + u64::from(pid) });
    }
    scene.apply(members_catalog(&scene, &members, true, 200), 200);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 7))
            .collect(),
    );
    let generic_callers = scene
        .native
        .scene
        .coordinator
        .placement.pending_ids
        .values()
        .filter(|pending| pending.observation.count == 7)
        .map(|pending| pending.caller)
        .collect::<std::collections::HashSet<_>>();
    let catalog = members_catalog(&scene, &members, false, 300);
    round3_apply_unpublished(&mut scene, catalog, 300);
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for &(_, caller, _) in &members {
        let recovery = scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .find(|recovery| recovery.caller == caller)
            .unwrap();
        assert_eq!(
            recovery.watermark, 7,
            "old saved7 has independent historical disposition"
        );
        assert!(recovery.fence.is_none() && recovery.sighting.is_none());
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
        if generic_callers.contains(&caller) {
            assert!(
                scene
                    .native
                    .scene
                    .coordinator
                    .registry
                    .gaps()
                    .iter()
                    .any(|gap| gap.subject
                        == crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED
                        && gap.reason.contains("2 unattributed calls")),
                "original generic rejection keeps its inherited module-scoped disclosure"
            );
        } else {
            assert!(
                scene
                    .native
                    .scene
                    .coordinator
                    .registry
                    .gaps()
                    .iter()
                    .any(|gap| gap.caller == Some(caller)
                        && gap.reason.contains("(5, 7]")
                        && gap.reason.contains("2 unattributed calls"))
            );
        }
    }
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 8))
            .collect(),
    );
    let original = scene.native.scene.coordinator.pairs.pair_counts.clone();
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 10))
            .collect(),
    );
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for recovery in scene.native.scene.coordinator.recovery.recoveries.values() {
        assert_eq!(
            recovery.watermark, 7,
            "selection/failing fresh query cannot authenticate8"
        );
        assert!(recovery.fence.is_some_and(|read| read.count == 8));
    }
    for &(pid, _, ticket) in &members {
        scene.native.answer(
            pid,
            if pid == 7 { 500 } else { 500 + u64::from(pid) },
            ticket,
        );
    }
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for (key, recovery) in &scene.native.scene.coordinator.recovery.recoveries {
        assert_eq!(
            (
                edge_count(&scene.native, recovery.caller, "a.so"),
                edge_count(&scene.native, recovery.caller, "b.so")
            ),
            (5, 2)
        );
        assert_eq!(
            (
                recovery.fence.unwrap().count,
                recovery.fence.unwrap().anchor_ns,
                recovery.fence.unwrap().last_ns
            ),
            (8, original[key].anchor_ns, original[key].last_ns)
        );
        assert!(
            scene
                .native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.caller == Some(recovery.caller)
                    && gap.reason.contains("(7, 8]")
                    && gap.reason.contains("1 unattributed calls"))
        );
    }
}

#[test]
fn demotion_retirement_round3_delayed_predecessor_and_later_discard_keep_original_fence() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round3_more_members();
    let mut historical = members_catalog(&scene, &members, true, 200);
    for process in &mut historical.processes {
        process.complete_scan = None;
    }
    scene.apply(historical, 200);
    // Establish the original shared catalog before7, as the real generic
    // predecessor branch requires. No service flush precedes8 in either of the
    // two isolated RED controls; this separate delayed-publication control
    // explicitly tests selected state while that historical decision remains held.
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 7))
            .collect(),
    );
    let history = scene
        .native
        .scene
        .coordinator
        .placement.pending_ids
        .iter()
        .map(|(&id, pending)| (id, (pending.observation.count, pending.generation)))
        .collect::<HashMap<_, _>>();
    assert_eq!(history.len(), members.len());
    for &(pid, _, _) in &members {
        scene
            .native
            .unavailable_answer(pid, if pid == 7 { 500 } else { 500 + u64::from(pid) });
    }
    let catalog = members_catalog(&scene, &members, false, 300);
    round3_apply_unpublished(&mut scene, catalog, 300);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 8))
            .collect(),
    );
    let original = scene.native.scene.coordinator.pairs.pair_counts.clone();
    // Real lifecycle/read service with publication withheld; historical7 keeps
    // its original handle/generation while source ownership selects8.
    for _ in 0..80 {
        scene.native.drain();
        scene.native.read(Vec::new());
        receipts.assert_bounded();
    }
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .all(
                |recovery| recovery.fence.is_some_and(|read| read.count == 8)
                    && recovery.watermark == 5
                    && recovery.sighting.is_none()
            )
    );
    let epochs = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .map(|(&key, recovery)| (key, recovery.epoch))
        .collect::<HashMap<_, _>>();
    for (a_present, at) in [(false, 400), (true, 450)] {
        let catalog = members_catalog(&scene, &members, a_present, at);
        round3_apply_unpublished(&mut scene, catalog, at);
    }
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 9))
            .collect(),
    );
    let waiting = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .filter(|(_, recovery)| {
            recovery
                .pending_reads
                .iter()
                .flatten()
                .any(|tag| tag.read.count == 9 && tag.scan.started_ns() == 450)
        })
        .map(|(&key, _)| key)
        .collect::<Vec<_>>();
    assert!(!waiting.is_empty());
    let catalog = members_catalog(&scene, &members, false, 500);
    round3_apply_unpublished(&mut scene, catalog, 500);
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, 10))
            .collect(),
    );
    for (&id, &(count, generation)) in &history {
        let pending = &scene.native.scene.coordinator.placement.pending_ids[&id];
        assert_eq!(
            (pending.observation.count, pending.generation),
            (count, generation)
        );
    }
    assert_eq!(
        scene.native.scene.coordinator.placement.pending_ids.len(),
        history.len()
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    for &(pid, _, ticket) in &members {
        scene.native.answer(
            pid,
            if pid == 7 { 500 } else { 500 + u64::from(pid) },
            ticket,
        );
    }
    for _ in 0..100 {
        scene.horizons();
        round3_assert_slots(&scene);
        receipts.assert_bounded();
    }
    let mut continued = 0;
    for key in waiting {
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
        if recovery.epoch != epochs[&key] {
            continue;
        }
        continued += 1;
        assert_eq!(
            (
                edge_count(&scene.native, recovery.caller, "a.so"),
                edge_count(&scene.native, recovery.caller, "b.so")
            ),
            (5, 2)
        );
        assert_eq!(
            (
                recovery.fence.unwrap().count,
                recovery.fence.unwrap().anchor_ns
            ),
            (8, original[&key].anchor_ns)
        );
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
        assert!(
            scene
                .native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.caller == Some(recovery.caller) && gap.reason.contains("(7, 8]"))
        );
        assert!(
            !scene
                .native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.caller == Some(recovery.caller) && gap.reason.contains("(8, 9]"))
        );
    }
    assert!(
        continued > 0,
        "the actual dropped waiting9 must preserve at least one settled S300 epoch"
    );
}

fn round3_missing_bindings(scene: &mut Scene, members: &[(u32, CallerId, u64)]) {
    for &(pid, _, _) in members {
        scene
            .native
            .unavailable_answer(pid, if pid == 7 { 500 } else { 500 + u64::from(pid) });
    }
}
fn round3_restore_bindings(scene: &mut Scene, members: &[(u32, CallerId, u64)]) {
    for &(pid, _, ticket) in members {
        scene.native.answer(
            pid,
            if pid == 7 { 500 } else { 500 + u64::from(pid) },
            ticket,
        );
    }
}
fn round3_member_read(scene: &mut Scene, members: &[(u32, CallerId, u64)], count: u64) {
    scene.native.counts_read(
        Vec::new(),
        members
            .iter()
            .map(|&(_, _, ticket)| (ticket, 1, 0, count))
            .collect(),
    );
}

#[test]
fn demotion_retirement_round3_rollover_classifies_new_candidate_before_later_discard() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round3_more_members();
    scene.apply(members_catalog(&scene, &members, true, 200), 200);
    round3_member_read(&mut scene, &members, 7);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    round3_missing_bindings(&mut scene, &members);
    scene.apply(members_catalog(&scene, &members, false, 300), 300);
    round3_member_read(&mut scene, &members, 8);
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let old_epochs = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .map(|(&key, recovery)| (key, recovery.epoch))
        .collect::<HashMap<_, _>>();
    assert!(
        scene
            .native
            .scene
            .coordinator
            .recovery.recoveries
            .values()
            .all(
                |recovery| recovery.fence.is_some_and(|read| read.count == 8)
                    && recovery.sighting.is_none()
            )
    );
    // A-only is positively processed, so the B epoch genuinely ends. Its new
    // full10 must survive later conditional11; matching module names alone
    // are never used to transport the old8 authority.
    let catalog = members_catalog_paths(&scene, &members, &[&scene.a], 400);
    scene.apply(catalog, 400);
    round3_member_read(&mut scene, &members, 10);
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let original = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .map(|(&key, recovery)| {
            assert!(recovery.epoch != old_epochs[&key]);
            assert_eq!(recovery.fence.unwrap().count, 10);
            assert_eq!(
                recovery.watermark, 8,
                "only the actually revoked old8 is unknown history"
            );
            (
                key,
                (
                    recovery.epoch,
                    recovery.fence.unwrap(),
                    recovery.scan.as_ref().unwrap().started_ns(),
                ),
            )
        })
        .collect::<HashMap<_, _>>();
    let catalog = members_catalog_paths(&scene, &members, &[&scene.a], 500);
    scene.apply(catalog, 500);
    scene.apply(members_catalog(&scene, &members, false, 550), 550);
    round3_member_read(&mut scene, &members, 11);
    let waiting = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .filter(|(_, recovery)| {
            recovery
                .pending_reads
                .iter()
                .flatten()
                .any(|tag| tag.read.count == 11 && tag.scan.started_ns() == 550)
        })
        .map(|(&key, _)| key)
        .collect::<Vec<_>>();
    assert!(!waiting.is_empty(), "actual unexamined waiting11 exists");
    let catalog = members_catalog_paths(&scene, &members, &[&scene.a], 600);
    scene.apply(catalog, 600);
    round3_member_read(&mut scene, &members, 12);
    for _ in 0..80 {
        scene.horizons();
        round3_assert_slots(&scene);
        receipts.assert_bounded();
    }
    let continuing = waiting
        .into_iter()
        .filter(|key| scene.native.scene.coordinator.recovery.recoveries[key].epoch == original[key].0)
        .collect::<Vec<_>>();
    assert!(
        !continuing.is_empty(),
        "sampled new-epoch continuation must actually occur"
    );
    for key in &continuing {
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[key];
        let (_, full_read, started) = original[key];
        assert_eq!(
            recovery.watermark, 8,
            "conditional11 cannot account through valid new-epoch10"
        );
        assert_eq!(
            (
                recovery.fence.unwrap().count,
                recovery.fence.unwrap().anchor_ns,
                recovery.fence.unwrap().last_ns
            ),
            (10, full_read.anchor_ns, full_read.last_ns)
        );
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), started);
    }
    round3_restore_bindings(&mut scene, &members);
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    for key in continuing {
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
        assert_eq!(
            (
                edge_count(&scene.native, recovery.caller, "a.so"),
                edge_count(&scene.native, recovery.caller, "b.so")
            ),
            (7, 0)
        );
        assert_eq!(recovery.fence.unwrap().count, 10);
        assert!(
            !scene
                .native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.caller == Some(recovery.caller) && gap.reason.contains("(10, 11]"))
        );
    }
}

#[test]
fn demotion_retirement_round3_failed_authority_invalidates_then_requires_actual_advance() {
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::shared();
    scene.native.unavailable_answer(7, 500);
    scene.observe(false, true, 300);
    scene.count(8);
    scene.count(10);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let key = *scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .next()
        .unwrap();
    assert_eq!(
        scene.native.scene.coordinator.recovery.recoveries[&key]
            .fence
            .unwrap()
            .count,
        8
    );
    assert_eq!(scene.native.scene.coordinator.recovery.recoveries[&key].watermark, 7);
    scene.observe(false, false, 400);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    assert!(recovery.fence.is_none() && recovery.sighting.is_none() && recovery.epoch.is_none());
    assert_eq!(recovery.watermark, 10);
    assert_eq!(scene.counts(), (5, 0));
    scene.observe(false, true, 450);
    scene.count(10);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert!(
        scene.native.scene.coordinator.recovery.recoveries[&key]
            .fence
            .is_none(),
        "equal held maximum is not a new fence"
    );
    scene.count(12);
    let actual = scene.native.scene.coordinator.pairs.pair_counts[&key];
    scene.native.answer(7, 500, 41);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(scene.counts(), (5, 0));
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    assert_eq!(
        (
            recovery.fence.unwrap().count,
            recovery.fence.unwrap().anchor_ns,
            recovery.fence.unwrap().last_ns
        ),
        (12, actual.anchor_ns, actual.last_ns)
    );
    assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 450);
    scene.count(14);
    for _ in 0..20 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(scene.counts(), (5, 2));
}

fn round3_long_unrelated_catalog(
    scene: &Scene,
    members: &[(u32, CallerId, u64)],
    at: u64,
) -> crate::inspect_system::Catalog {
    let mut catalog = members_catalog(scene, members, false, at);
    let offsets = fx::offsets(300);
    let mut targets = vec![(scene.a.as_path(), 0x1000)];
    targets.extend(
        offsets
            .iter()
            .map(|offset| (scene.b.as_path(), offset + 0x2000)),
    );
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &[fx::module_with_targets(&scene.pins, &scene.b, &targets)],
            &scene.pins,
            crate::plan::AdmissionPolicy::Inventory(
                scene.native.scene.coordinator.attach_set.budget(),
            ),
        ),
        pins: fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b")]),
        modules: Vec::new(),
    });
    catalog
}

#[test]
fn demotion_retirement_round3_historical7_selected8_discard9_and_three_live_tags() {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round3_more_members();
    let mut historical = members_catalog(&scene, &members, true, 200);
    for process in &mut historical.processes {
        process.complete_scan = None;
    }
    scene.apply(historical, 200);
    for _ in 0..80 {
        scene.horizons();
        receipts.assert_bounded();
    }
    round3_member_read(&mut scene, &members, 7);
    assert_eq!(
        scene.native.scene.coordinator.placement.pending_ids.len(),
        members.len()
    );
    let history = scene
        .native
        .scene
        .coordinator
        .placement.pending_ids
        .iter()
        .map(|(&id, pending)| (id, (pending.observation.count, pending.generation)))
        .collect::<HashMap<_, _>>();
    round3_missing_bindings(&mut scene, &members);
    let catalog = members_catalog(&scene, &members, false, 300);
    round3_apply_unpublished(&mut scene, catalog, 300);
    round3_member_read(&mut scene, &members, 8);
    for _ in 0..80 {
        scene.native.drain();
        scene.native.read(Vec::new());
        receipts.assert_bounded();
    }
    let original = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .map(|(&key, recovery)| {
            assert_eq!(recovery.fence.unwrap().count, 8);
            assert_eq!(recovery.watermark, 5);
            assert!(recovery.sighting.is_none());
            (key, (recovery.epoch, recovery.fence.unwrap()))
        })
        .collect::<HashMap<_, _>>();
    let catalog = members_catalog(&scene, &members, false, 400);
    round3_apply_unpublished(&mut scene, catalog, 400);
    let catalog = members_catalog(&scene, &members, true, 450);
    round3_apply_unpublished(&mut scene, catalog, 450);
    round3_member_read(&mut scene, &members, 9);
    let obsolete = round3_receipts(&scene);
    let revision = scene.native.scene.coordinator.attach_set.count_revision();
    let catalog = round3_long_unrelated_catalog(&scene, &members, 500);
    round3_apply_unpublished(&mut scene, catalog, 500);
    assert!(scene.native.scene.coordinator.attach_set.count_revision() != revision);
    round3_member_read(&mut scene, &members, 10);
    for _ in 0..80 {
        if members
            .iter()
            .filter(|(_, caller, _)| {
                scene
                    .native
                    .scene
                    .coordinator
                    .pairs.count_ownership
                    .newest_accepted_post(*caller)
                    >= 501
            })
            .count()
            >= members.len() / 2
        {
            break;
        }
        scene.native.drain();
        scene.native.read(Vec::new());
        receipts.assert_bounded();
    }
    assert!(
        members
            .iter()
            .filter(|(_, caller, _)| scene
                .native
                .scene
                .coordinator
                .pairs.count_ownership
                .newest_accepted_post(*caller)
                >= 501)
            .count()
            >= members.len() / 2,
        "bounded comparison must really accept enough scan500 receipts before filling processing/waiting"
    );
    let catalog = round3_long_unrelated_catalog(&scene, &members, 600);
    round3_apply_unpublished(&mut scene, catalog, 600);
    round3_member_read(&mut scene, &members, 11);
    let catalog = round3_long_unrelated_catalog(&scene, &members, 700);
    round3_apply_unpublished(&mut scene, catalog, 700);
    round3_member_read(&mut scene, &members, 12);
    let collisions = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .iter()
        .filter(|(_, recovery)| {
            let mut counts = recovery
                .pending_reads
                .iter()
                .flatten()
                .map(|tag| tag.read.count)
                .collect::<Vec<_>>();
            counts.sort_unstable();
            counts == [10, 11, 12]
        })
        .map(|(&key, _)| key)
        .collect::<Vec<_>>();
    assert!(
        !collisions.is_empty(),
        "actual active/processing/waiting tags10/11/12 exercise the reported collision"
    );
    for key in &collisions {
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[key];
        assert_eq!((recovery.fence.unwrap().count, recovery.watermark), (8, 5));
        assert!(recovery.discarded_through >= 9 && recovery.sighting.is_none());
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
    }
    for (&id, &(count, generation)) in &history {
        let pending = scene.native.scene.coordinator.placement.pending_ids.get(&id).unwrap();
        assert_eq!(
            (pending.observation.count, pending.generation),
            (count, generation)
        );
    }
    assert_eq!(
        scene.native.scene.coordinator.placement.pending_ids.len(),
        history.len()
    );
    round3_assert_slots(&scene);
    assert!(
        obsolete
            .iter()
            .any(|reference| reference.upgrade().is_none()),
        "detached receipt Arc releases before predecessor publication"
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    round3_restore_bindings(&mut scene, &members);
    for _ in 0..180 {
        scene.horizons();
        round3_assert_slots(&scene);
        receipts.assert_bounded();
    }
    let mut preserved = 0;
    for key in collisions {
        let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
        if recovery.epoch != original[&key].0 {
            continue;
        }
        preserved += 1;
        assert_eq!(
            (
                edge_count(&scene.native, recovery.caller, "a.so"),
                edge_count(&scene.native, recovery.caller, "b.so")
            ),
            (5, 4)
        );
        assert_eq!(
            (
                recovery.fence.unwrap().count,
                recovery.fence.unwrap().anchor_ns,
                recovery.fence.unwrap().last_ns
            ),
            (8, original[&key].1.anchor_ns, original[&key].1.last_ns)
        );
        assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
        assert!(
            !scene
                .native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.caller == Some(recovery.caller) && gap.reason.contains("(8, 9]"))
        );
    }
    assert!(
        preserved > 0,
        "unrelated global revision establishes bounded original-epoch continuation"
    );
}
