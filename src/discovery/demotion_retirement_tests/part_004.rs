
fn round4_processed_return_requires_fence(intermediate_read: bool) {
    let receipts = WorkReceipts::begin();
    let (mut scene, members) = round4_many_bound_members();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    scene.apply(
        members_catalog_paths(&scene, &members, &[&scene.a], 200),
        200,
    );
    for _ in 0..512 {
        if members
            .iter()
            .all(|&(_, caller, _)| round4_sole_is(&scene, caller, object, "a.so"))
        {
            break;
        }
        round4_native_service(&mut scene);
    }
    assert!(
        members
            .iter()
            .all(|&(_, caller, _)| round4_sole_is(&scene, caller, object, "a.so"))
    );
    for &(pid, _, _) in &members {
        scene
            .native
            .unavailable_answer(pid, if pid == 7 { 500 } else { 500 + u64::from(pid) });
    }
    scene.apply(members_catalog(&scene, &members, false, 300), 300);
    let mut late_b = Vec::new();
    for _ in 0..512 {
        late_b = round4_late_ordinary_keys(&scene, "b.so");
        if late_b.len() >= members.len() / 2 {
            break;
        }
        round4_native_service(&mut scene);
    }
    assert!(
        late_b.len() >= members.len() / 2,
        "fixture must positively finish B for many still-unserviced Bound A5 pairs"
    );
    if intermediate_read {
        let updates = late_b
            .iter()
            .map(|key| {
                let caller = scene.native.scene.coordinator.recovery.recoveries[key].caller();
                let ticket = members.iter().find(|member| member.1 == caller).unwrap().2;
                (ticket, 1, 0, 7)
            })
            .collect();
        QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
        scene.native.counts_read(Vec::new(), updates);
        let coordinator = &scene.native.scene.coordinator;
        late_b.retain(|key| {
            let recovery = &coordinator.recovery.recoveries[key];
            recovery.epoch().is_none()
                && !recovery.blocked()
                && recovery.deferred_count()
                && recovery
                    .pending_reads()
                    .iter()
                    .flatten()
                    .any(|tag| tag.scan.started_ns() == 300 && tag.read.count == 7)
                && !coordinator
                    .placement.pending_ids
                    .values()
                    .any(|pending| pending.key == *key)
        });
        assert!(
            !late_b.is_empty(),
            "actual B7 was retained before this pair's service turn"
        );
    }
    receipts.assert_bounded();
    scene.apply(
        members_catalog_paths(&scene, &members, &[&scene.a], 400),
        400,
    );
    let mut returning = None;
    for _ in 0..512 {
        returning = late_b.iter().copied().find(|key| {
            let coordinator = &scene.native.scene.coordinator;
            let recovery = &coordinator.recovery.recoveries[key];
            recovery.epoch().is_none()
                && !recovery.blocked()
                && recovery.watermark() == 5
                && matches!(
                    coordinator.pairs.pair_targets.get(key),
                    Some(PairTarget::Bound { staged: 5, .. })
                )
                && round4_sole_is(&scene, recovery.caller(), key.object, "a.so")
                && (!intermediate_read
                    || recovery
                        .pending_reads()
                        .iter()
                        .flatten()
                        .any(|tag| tag.scan.started_ns() == 300 && tag.read.count == 7))
        });
        if returning.is_some() {
            break;
        }
        round4_native_service(&mut scene);
    }
    let key = returning.expect(
        "fixture must finish A while the same positively processed B transition is unserviced",
    );
    let caller = scene.native.scene.coordinator.recovery.recoveries[&key].caller();
    let &(pid, _, ticket) = members.iter().find(|member| member.1 == caller).unwrap();
    assert_eq!(edge_count(&scene.native, caller, "a.so"), 5);
    assert_eq!(edge_count(&scene.native, caller, "b.so"), 0);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene
        .native
        .counts_read(Vec::new(), vec![(ticket, 1, 0, 10)]);
    let actual_ten = scene.native.scene.coordinator.pairs.pair_counts[&key];
    assert!(
        !scene
            .native
            .scene
            .coordinator
            .placement.pending_ids
            .values()
            .any(|pending| pending.key == key && pending.observation.count == 10),
        "returning A's first read10 must enter the recovery interlock before generic staging"
    );
    scene.native.answer(
        pid,
        if pid == 7 { 500 } else { 500 + u64::from(pid) },
        ticket,
    );
    for _ in 0..(members.len() * 2) {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        (
            edge_count(&scene.native, caller, "a.so"),
            edge_count(&scene.native, caller, "b.so")
        ),
        (5, 0),
        "a positively processed B interval must not become full ordinary A growth"
    );
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    let fence = recovery
        .fence()
        .expect("returning A needs its actual first10 as a new fence");
    assert_eq!(
        (fence.count, fence.anchor_ns, fence.last_ns),
        (10, actual_ten.anchor_ns, actual_ten.last_ns)
    );
    assert_eq!(recovery.scan().unwrap().started_ns(), 400);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene
        .native
        .counts_read(Vec::new(), vec![(ticket, 1, 0, 12)]);
    for _ in 0..(members.len() * 2) {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        (
            edge_count(&scene.native, caller, "a.so"),
            edge_count(&scene.native, caller, "b.so")
        ),
        (7, 0),
        "only actual12 after the new10 fence contributes a returned-A segment"
    );
}

#[test]
fn demotion_retirement_round4_processed_b_then_a_before_service_keeps_fence() {
    round4_processed_return_requires_fence(true);
}

#[test]
fn demotion_retirement_round4_processed_b_then_a_without_read_keeps_fence() {
    round4_processed_return_requires_fence(false);
}

fn round4_noncompeting_b_catalog(scene: &Scene, at: u64) -> crate::inspect_system::Catalog {
    let mut catalog =
        members_catalog_paths(scene, &[(7, scene.caller, 41)], &[&scene.a, &scene.b], at);
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &[
                fx::module_with_targets(&scene.pins, &scene.a, &[(&scene.a, 0x1000)]),
                fx::module_with_targets(&scene.pins, &scene.b, &[(&scene.b, 0x1000)]),
            ],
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

fn round4_finish_sole(scene: &mut Scene, name: &str) {
    let object = scene.native.scene.delta.endpoints[0].object.index();
    for _ in 0..128 {
        if round4_sole_is(scene, scene.caller, object, name) {
            break;
        }
        round4_native_service(scene);
    }
    assert!(
        round4_sole_is(scene, scene.caller, object, name),
        "the real bounded summary must positively finish {name}; scan={:?}, deferred={}, cells={:?}",
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .supporting_scan(scene.caller)
            .map(|scan| (scan.started_ns(), scan.finished_ns())),
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .deferred(scene.caller, object),
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .retained_cells()
    );
}

fn round4_placed_with_known_b() -> Scene {
    let (mut native, caller) = NativeScene::new();
    native
        .scene
        .coordinator
        .binder
        .set_current_binding_clock(query_clock);
    let a = native.scene.path.clone();
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let generation = crate::inspect_system::MemberGeneration {
        start_time: Some(500),
        exe: native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .exe
            .clone(),
    };
    let mut scene = Scene {
        native,
        caller,
        a,
        b,
        pins,
        generation,
    };
    // Publish both admissions before the baseline. A single-caller ownership
    // slice can finish before the same pass publishes a new module's admission.
    let mut admission = round4_noncompeting_b_catalog(&scene, 80);
    admission.processes[0].complete_scan = None;
    scene.apply(admission, 80);
    scene.apply(
        members_catalog_paths(&scene, &[(7, caller, 41)], &[&scene.a], 100),
        100,
    );
    scene.native.answer(7, 500, 41);
    let row = scene.native.row(41, 1, 7, 100, 0);
    scene.native.witness(vec![row]);
    scene.count(5);
    scene
}

#[test]
fn demotion_retirement_round4_noncompeting_module_keeps_ordinary_growth() {
    let receipts = WorkReceipts::begin();
    let mut scene = round4_placed_with_known_b();
    scene.apply(
        members_catalog_paths(&scene, &[(7, scene.caller, 41)], &[&scene.a], 200),
        200,
    );
    round4_finish_sole(&mut scene, "a.so");
    let queries = scene.native.cookies.queries;
    scene.apply(round4_noncompeting_b_catalog(&scene, 300), 300);
    round4_finish_sole(&mut scene, "a.so");
    scene.apply(
        members_catalog_paths(&scene, &[(7, scene.caller, 41)], &[&scene.a], 400),
        400,
    );
    round4_finish_sole(&mut scene, "a.so");
    scene.count(8);
    scene.count(10);
    for _ in 0..8 {
        scene.horizons();
    }
    assert_eq!(scene.counts(), (10, 0));
    assert_eq!(
        scene.native.cookies.queries, queries,
        "a positively processed unrelated provider cannot revoke ordinary physical A continuity"
    );
    receipts.assert_bounded();
}

/// Mapping learned late, then a revision churns the epoch scan:
/// the seed places, one flap runs the ownership sequence past the
/// recovery's checkpoint, and growth addressed to the resolving scan
/// must stage instead of gap-flushing. Fenced growth whose proof
/// never completes still discloses (binder-proof domain); unfenced
/// post-scan growth stages at the first same-carrier resolution and
/// later revisions must neither double-stage nor re-gap it. (Live
/// the whole window gaps and the edge freezes: the churned tags
/// never match the resolving scan, so no fence ever sets.)
#[test]
fn demotion_retirement_late_mapping_stages_withheld_growth() {
    let receipts = WorkReceipts::begin();
    let (mut native, caller) = NativeScene::new();
    native.scene.coordinator.attach_set.forget_owners_for_test();
    native
        .scene
        .coordinator
        .binder
        .set_current_binding_clock(query_clock);
    let a = native.scene.path.clone();
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let generation = crate::inspect_system::MemberGeneration {
        start_time: Some(500),
        exe: native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .exe
            .clone(),
    };
    let mut scene = Scene {
        native,
        caller,
        a,
        b,
        pins,
        generation,
    };
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let victim = &[(7, caller, 41)];
    let mut admission = round4_noncompeting_b_catalog(&scene, 80);
    admission.processes[0].complete_scan = None;
    scene.apply(admission, 80);
    scene.apply(members_catalog_paths(&scene, victim, &[&scene.a], 100), 100);
    scene.native.answer(7, 500, 41);
    let row = scene.native.row(41, 1, 7, 100, 0);
    scene.native.witness(vec![row]);
    scene.count(1);
    assert_eq!(edge_count(&scene.native, caller, "a.so"), 1);
    round4_finish_sole(&mut scene, "a.so");
    let checkpoint = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .values()
        .next()
        .map(|recovery| recovery.ordinary_checkpoint())
        .unwrap();
    // First flap stales the checkpoint; incomplete scans keep
    // absences uncertain so the edge survives the Unknown phase.
    let mut unmapped = members_catalog_paths(&scene, victim, &[], 200);
    unmapped.processes[0].complete_scan = None;
    scene.apply(unmapped, 200);
    for _ in 0..128 {
        let coordinator = &scene.native.scene.coordinator;
        if !coordinator.pairs.count_ownership.deferred(caller, object)
            && coordinator.pairs.count_ownership.sole(caller, object).is_none()
        {
            break;
        }
        round4_native_service(&mut scene);
    }
    scene.apply(members_catalog_paths(&scene, victim, &[&scene.a], 250), 250);
    round4_finish_sole(&mut scene, "a.so");
    let sequence = scene
        .native
        .scene
        .coordinator
        .pairs.count_ownership
        .ordinary_view(caller, object)
        .sequence;
    assert_ne!(
        sequence, checkpoint,
        "flapping must stale the checkpoint for the wedge shape"
    );
    // Withheld growth absorbed (not yet reconciled) under the old
    // epoch. Absorb without committing so no reconcile fences the
    // reads against the stale scan first.
    for (absolute, pre, post) in [(7, 500, 501), (12, 3000, 3001)] {
        QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
        let NativeBatch::Witness(mut batch) =
            scene.native.stamps.read(scene.native.domain, Vec::new())
        else {
            unreachable!()
        };
        batch.counts = vec![crate::attach::capture::CallerCountUpdate {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 41,
                exec_id: 1,
            },
            object: scene.native.scene.delta.endpoints[0].object,
            count: absolute,
        }];
        batch.counts_read_ns = pre;
        batch.rows_read_ns = post;
        scene.native.stage(NativeBatch::Witness(batch));
    }
    assert_eq!(edge_count(&scene.native, caller, "a.so"), 1);
    let mut unmapped = members_catalog_paths(&scene, victim, &[], 2400);
    unmapped.processes[0].complete_scan = None;
    scene.apply(unmapped, 2400);
    for _ in 0..128 {
        let coordinator = &scene.native.scene.coordinator;
        if !coordinator.pairs.count_ownership.deferred(caller, object)
            && coordinator.pairs.count_ownership.sole(caller, object).is_none()
        {
            break;
        }
        round4_native_service(&mut scene);
    }
    scene.apply(
        members_catalog_paths(&scene, victim, &[&scene.a], 2000),
        2000,
    );
    round4_finish_sole(&mut scene, "a.so");
    for _ in 0..64 {
        scene.horizons();
    }
    assert_eq!(edge_count(&scene.native, caller, "a.so"), 6);
    let gaps: Vec<String> = scene
        .native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED)
        .map(|gap| gap.reason.clone())
        .collect();
    assert!(
        gaps.iter().any(|reason| reason.contains("(1, 7]")),
        "predating growth discloses, got: {gaps:?}"
    );
    assert!(
        gaps.iter().all(|reason| !reason.contains("(1, 12]")),
        "eligible growth must stage, not gap, got: {gaps:?}"
    );
    receipts.assert_bounded();
}

fn round4_queued_catalog(
    scene: &Scene,
    extras: &[PathBuf],
    observed: &[&std::path::Path],
    at: u64,
    complete: bool,
    b_competes: bool,
) -> crate::inspect_system::Catalog {
    let mut catalog = capture_catalog(&scene.pins, observed, 7, Some(scene.generation.clone()));
    if complete {
        catalog.processes[0].complete_scan =
            Some(crate::inspect_system::CompleteMemberScan::scripted(
                scene.generation.clone(),
                at,
                at + 1,
            ));
    }
    let mut inputs = vec![(scene.a.as_path(), "sha-a"), (scene.b.as_path(), "sha-b")];
    inputs.extend(extras.iter().map(|path| (path.as_path(), "sha-extra")));
    let mut modules = vec![
        fx::module_with_targets(&scene.pins, &scene.a, &[(&scene.a, 0x1000)]),
        fx::module_with_targets(
            &scene.pins,
            &scene.b,
            &[(if b_competes { &scene.a } else { &scene.b }, 0x1000)],
        ),
    ];
    modules.extend(
        extras
            .iter()
            .map(|path| fx::module(&scene.pins, path, &[0x1000])),
    );
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &modules,
            &scene.pins,
            crate::plan::AdmissionPolicy::Inventory(
                scene.native.scene.coordinator.attach_set.budget(),
            ),
        ),
        pins: fx::pass_pins(&inputs),
        modules: Vec::new(),
    });
    catalog
}

fn round4_queued_accepted_interval(shared: bool, noncompeting: bool) {
    let receipts = WorkReceipts::begin();
    let (mut native, caller) = NativeScene::new();
    native
        .scene
        .coordinator
        .binder
        .set_current_binding_clock(query_clock);
    let a = native.scene.path.clone();
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let extras = (0..5)
        .map(|index| fx::provider(&native.scene._dir, &format!("n{index}.so"), "noncompeting"))
        .collect::<Vec<_>>();
    let mut inputs = vec![(a.as_path(), "sha-a"), (b.as_path(), "sha-b")];
    inputs.extend(extras.iter().map(|path| (path.as_path(), "sha-extra")));
    let pins = fx::pass_pins(&inputs);
    let generation = crate::inspect_system::MemberGeneration {
        start_time: Some(500),
        exe: native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .exe
            .clone(),
    };
    let mut scene = Scene {
        native,
        caller,
        a,
        b,
        pins,
        generation,
    };
    let all = std::iter::once(scene.a.as_path())
        .chain(std::iter::once(scene.b.as_path()))
        .chain(extras.iter().map(PathBuf::as_path))
        .collect::<Vec<_>>();
    scene.apply(
        round4_queued_catalog(&scene, &extras, &all, 80, false, false),
        80,
    );
    assert_eq!(scene.native.scene.coordinator.registry.modules().count(), 7);
    assert!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .modules()
            .all(|module| {
                module.admission == crate::discovery::caller_registry::AdmissionState::Admitted
            })
    );
    // Original generic A5 is published before B first shares its endpoint.
    // Neither optional incomplete admission nor this count fabricates a proof.
    scene.native.answer(7, 500, 41);
    let row = scene.native.row(41, 1, 7, 100, 0);
    let key = PairKey::of(&row);
    scene.native.witness(vec![row]);
    scene.count(5);
    assert_eq!(scene.counts(), (5, 0));
    let a_paths = std::iter::once(scene.a.as_path())
        .chain(extras.iter().map(PathBuf::as_path))
        .collect::<Vec<_>>();
    scene.apply(
        round4_queued_catalog(&scene, &extras, &a_paths, 100, true, !noncompeting),
        100,
    );
    let object = scene.native.scene.delta.endpoints[0].object.index();
    for _ in 0..128 {
        if scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .newest_accepted_post(caller)
            == 101
            && !scene
                .native
                .scene
                .coordinator
                .pairs.count_ownership
                .deferred(caller, object)
        {
            break;
        }
        round4_native_service(&mut scene);
    }
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .newest_accepted_post(caller),
        101
    );
    round4_finish_sole(&mut scene, "a.so");
    assert_eq!(scene.counts(), (5, 0));
    let checkpoint = scene.native.scene.coordinator.recovery.recoveries[&key].ordinary_checkpoint();
    assert_ne!(checkpoint, 0);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .ordinary_sequence(caller, object),
        checkpoint
    );
    let queries = scene.native.cookies.queries;

    let mut middle = if noncompeting {
        vec![scene.a.as_path()]
    } else if shared {
        vec![scene.a.as_path(), scene.b.as_path()]
    } else {
        vec![scene.b.as_path()]
    };
    middle.extend(
        extras
            .iter()
            .take(if noncompeting { 4 } else { 5 })
            .map(PathBuf::as_path),
    );
    scene.apply(
        round4_queued_catalog(&scene, &extras, &middle, 300, true, !noncompeting),
        300,
    );
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .newest_accepted_post(caller),
        101,
        "five three-visit comparisons leave the middle receipt processing"
    );
    let a_paths = std::iter::once(scene.a.as_path())
        .chain(extras.iter().map(PathBuf::as_path))
        .collect::<Vec<_>>();
    scene.apply(
        round4_queued_catalog(&scene, &extras, &a_paths, 400, true, !noncompeting),
        400,
    );
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .newest_accepted_post(caller),
        301,
        "the competing/noncompeting middle observation actually completed acceptance"
    );
    assert!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .deferred(caller, object)
    );
    let retained = scene
        .native
        .scene
        .coordinator
        .pairs.count_ownership
        .receipt_view(caller)
        .receipts()
        .map(|scan| scan.started_ns())
        .collect::<Vec<_>>();
    assert_eq!(
        retained,
        vec![300, 400],
        "accepted middle receipt and processing return coexist"
    );
    eprintln!(
        "accepted middle POST301 while return400 is queued: checkpoint={checkpoint}, ordinary_sequence={}",
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .ordinary_sequence(caller, object)
    );
    scene.count(10);
    let actual_ten = scene.native.scene.coordinator.pairs.pair_counts[&key];
    for _ in 0..128 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        scene.counts(),
        (if noncompeting { 10 } else { 5 }, 0),
        "every accepted intervening observation must affect ordinary continuity"
    );
    if noncompeting {
        assert_eq!(
            scene.native.cookies.queries, queries,
            "proved noncompeting queued changes keep ordinary growth without a fresh query"
        );
    } else {
        let fence = scene.native.scene.coordinator.recovery.recoveries[&key]
            .fence()
            .expect("actual returning-A boundary");
        assert_eq!(
            (fence.count, fence.anchor_ns, fence.last_ns),
            (10, actual_ten.anchor_ns, actual_ten.last_ns)
        );
    }
    scene.count(12);
    for _ in 0..16 {
        scene.horizons();
    }
    assert_eq!(scene.counts(), (if noncompeting { 12 } else { 7 }, 0));
    receipts.assert_bounded();
}

#[test]
fn demotion_retirement_round4_accepted_b_return_before_summary_requires_fence() {
    round4_queued_accepted_interval(false, false);
}

#[test]
fn demotion_retirement_round4_accepted_shared_return_before_summary_requires_fence() {
    round4_queued_accepted_interval(true, false);
}

#[test]
fn demotion_retirement_round4_accepted_noncompeting_queue_keeps_ordinary_growth() {
    round4_queued_accepted_interval(false, true);
}
