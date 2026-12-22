
fn round4_late_initial_handle_requires_new_fence(delayed_staging: bool, competing: bool) {
    use crate::attach::capture::ExecCoverage;

    let receipts = WorkReceipts::begin();
    let mut scene = round4_placed_with_known_b();
    scene.apply(
        members_catalog_paths(&scene, &[(7, scene.caller, 41)], &[&scene.a], 200),
        200,
    );
    round4_finish_sole(&mut scene, "a.so");
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .retained_cells()
            .2,
        1,
        "another exact native pair already owns the caller/object summary"
    );

    let first_domain = scene.native.domain;
    let second_domain = NativeDomainId::mint();
    scene.native.scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            activated_roots: true,
            exec_coverage: Some(ExecCoverage::scripted(second_domain, 0)),
            ..ExtendReceipt::default()
        },
        crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
    );
    scene.native.domain = second_domain;
    scene.native.answer(7, 500, 99);
    let row = scene.native.row(99, 1, 7, 100, 0);
    let key = PairKey::of(&row);
    scene.native.read(vec![row]);
    scene.native.counts_read(Vec::new(), vec![(99, 1, 0, 5)]);
    let original = scene.native.scene.coordinator.pairs.pair_counts[&key];
    assert_eq!(original.count, 5);
    assert!(!scene.native.scene.coordinator.recovery.recoveries.contains_key(&key));
    let mut original_decisions = Vec::new();
    if delayed_staging {
        assert!(
            !scene
                .native
                .scene
                .coordinator
                .pairs.pair_targets
                .contains_key(&key),
            "the second domain's real binder must still await its horizons"
        );
    } else {
        scene.native.drain();
        scene.native.read(Vec::new());
        let pending = scene
            .native
            .scene
            .coordinator
            .placement.pending_ids
            .values()
            .find(|pending| pending.key == key)
            .expect("actual original generic5 handle");
        assert_eq!(
            (
                pending.observation.count,
                pending.observation.anchor_ns,
                pending.observation.last_ns
            ),
            (5, original.anchor_ns, original.last_ns)
        );
        scene.native.scene.coordinator.registry.publish();
        original_decisions = scene
            .native
            .scene
            .coordinator
            .registry
            .take_pending_count_decisions();
        assert_eq!(original_decisions.len(), 1);
        assert!(
            matches!(
                &original_decisions[0].outcome,
                PendingCountOutcome::Placed { .. }
            ),
            "hold a real successful historical5 decision, never manufacture one"
        );
        assert!(!scene.native.scene.coordinator.recovery.recoveries.contains_key(&key));
    }

    // Only first-domain services run while the second-domain original5 waits.
    // Scan PRE/POST now truly follow that saved count, not just call order.
    scene.native.domain = first_domain;
    if competing {
        let b_at = scene.native.stamps.tick();
        scene.observe(false, true, b_at);
        round4_finish_sole(&mut scene, "b.so");
    }
    let a_at = scene.native.stamps.tick();
    let returning = if competing {
        round4_noncompeting_b_catalog(&scene, a_at)
    } else {
        members_catalog_paths(&scene, &[(7, scene.caller, 41)], &[&scene.a], a_at)
    };
    scene.apply(returning, a_at);
    round4_finish_sole(&mut scene, "a.so");
    let CurrentCandidates::Sole { scan, .. } = scene
        .native
        .scene
        .coordinator
        .pairs.count_ownership
        .candidates(scene.caller, key.object)
    else {
        unreachable!()
    };
    assert!(
        scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .newest_accepted_post(scene.caller)
            > original.last_ns,
        "first staging/publication happens after a newer accepted return-to-A scan"
    );
    if !competing {
        assert!(
            scan.finished_ns() < original.anchor_ns,
            "the original equivalent receipt remains separate from the newest accepted POST"
        );
    }
    assert!(!scene.native.scene.coordinator.recovery.recoveries.contains_key(&key));

    scene.native.domain = second_domain;
    if delayed_staging {
        scene.native.drain();
        scene.native.read(Vec::new());
        let pending = scene
            .native
            .scene
            .coordinator
            .placement.pending_ids
            .values()
            .find(|pending| pending.key == key)
            .expect("late first stage preserves actual old5");
        assert_eq!(
            (
                pending.observation.count,
                pending.observation.anchor_ns,
                pending.observation.last_ns
            ),
            (5, original.anchor_ns, original.last_ns)
        );
    } else {
        crate::discovery::caller_registry::tests::deliver_pending_decisions(
            &mut scene.native.scene.coordinator.registry,
            &original_decisions,
        );
        scene.native.scene.coordinator.finalize_pending_counts();
    }
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert!(scene.native.scene.coordinator.recovery.recoveries.contains_key(&key));
    assert_eq!(
        scene.counts(),
        (5, 0),
        "generic initial absolutes preserve the original historical five"
    );

    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.counts_read(Vec::new(), vec![(99, 1, 0, 10)]);
    let actual_ten = scene.native.scene.coordinator.pairs.pair_counts[&key];
    for _ in 0..16 {
        scene.horizons();
        receipts.assert_bounded();
    }
    assert_eq!(
        scene.counts(),
        (5, 0),
        "an old first read cannot acquire ordinary authority from current summary state at staging/publication"
    );
    let fence = scene.native.scene.coordinator.recovery.recoveries[&key]
        .fence
        .expect("the second exact pair needs its own new actual10 boundary");
    assert_eq!(
        (fence.count, fence.anchor_ns, fence.last_ns),
        (10, actual_ten.anchor_ns, actual_ten.last_ns)
    );
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.counts_read(Vec::new(), vec![(99, 1, 0, 12)]);
    for _ in 0..8 {
        scene.horizons();
    }
    assert_eq!(scene.counts(), (7, 0));
    if !delayed_staging {
        crate::discovery::caller_registry::tests::deliver_pending_decisions(
            &mut scene.native.scene.coordinator.registry,
            &original_decisions,
        );
        scene.native.scene.coordinator.finalize_pending_counts();
        scene.native.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            scene.counts(),
            (7, 0),
            "old decision replay cannot reset the checkpoint or history"
        );
    }
    receipts.assert_bounded();
}

#[test]
fn demotion_retirement_round4_delayed_first_publication_keeps_original_checkpoint() {
    round4_late_initial_handle_requires_new_fence(false, true);
}

#[test]
fn demotion_retirement_round4_delayed_first_stage_cannot_borrow_other_pair_summary() {
    round4_late_initial_handle_requires_new_fence(true, true);
}

#[test]
fn demotion_retirement_round4_delayed_first_stage_uses_newest_equivalent_post() {
    round4_late_initial_handle_requires_new_fence(true, false);
}

#[test]
fn demotion_retirement_round4_fixed_state_layouts() {
    let (summary, caller, index) = CountOwnership::state_layouts();
    println!(
        "round4 layouts: PairRecovery={} CandidateSummary={summary} CallerObservation={caller} MembershipIndex={index} PendingCountObservation={} PendingCountOrigin={}",
        std::mem::size_of::<PairRecovery>(),
        std::mem::size_of::<PendingCountObservation>(),
        std::mem::size_of::<PendingCountOrigin>()
    );
    // Original R1 payload320, four immutable reads gain16 bytes of refs each,
    // and the fixed diagnostic transition/suppression projection adds104 bytes.
    assert_eq!(std::mem::size_of::<PairRecovery>(), 488);
    assert_eq!(std::mem::size_of::<PendingCountOrigin>(), 16);
}

fn round4_queue_ownership(
    ownership: &mut CountOwnership,
    scene: &Scene,
    mut modules: Vec<ModuleKey>,
    at: u64,
) {
    modules.sort();
    ownership.invalidate_memberships(scene.native.scene.coordinator.attach_set.count_revision());
    ownership.begin_catalog_pass();
    assert!(ownership.queue_observation(
        scene.caller,
        modules,
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            at,
            at + 1
        ))
    ));
}

fn round4_settle_ownership(ownership: &mut CountOwnership, scene: &Scene) {
    for _ in 0..128 {
        let mut budget = RecoveryWorkBudget::new();
        ownership.advance(
            &scene.native.scene.coordinator.attach_set,
            &scene.native.scene.coordinator.registry,
            &mut budget,
        );
        assert!(budget.visited <= 128 && budget.queries <= 4);
    }
}

fn round4_b_key(scene: &Scene) -> ModuleKey {
    scene
        .native
        .scene
        .coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("b.so")))
        .unwrap()
        .key
        .clone()
}

fn round4_a_key(scene: &Scene) -> ModuleKey {
    scene
        .native
        .scene
        .coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("a.so")))
        .unwrap()
        .key
        .clone()
}

#[test]
fn demotion_retirement_round4_first_shared_or_unknown_cannot_keep_initial_checkpoint() {
    for shared in [false, true] {
        let scene = Scene::shared();
        let coordinator = &scene.native.scene.coordinator;
        let object = scene.native.scene.delta.endpoints[0].object.index();
        let mut ownership = CountOwnership::new(coordinator.registry.limits());
        assert!(ownership.register_pair(scene.caller, object));
        let original = ownership
            .ordinary_view(scene.caller, object)
            .checkpoint(1_000);
        assert_ne!(original, 0);
        let modules = if shared {
            coordinator
                .registry
                .modules()
                .map(|module| module.key.clone())
                .collect()
        } else {
            Vec::new()
        };
        round4_queue_ownership(&mut ownership, &scene, modules, 300);
        // Unknown is reconsidered on later summary visits. End at an actual
        // completed intersection instead of at an arbitrary full-budget turn.
        for _ in 0..128 {
            let mut budget = RecoveryWorkBudget::new();
            budget.limit_visits(5);
            ownership.advance(&coordinator.attach_set, &coordinator.registry, &mut budget);
            assert!(budget.visited <= 5 && budget.queries == 0);
            if ownership.newest_accepted_post(scene.caller) == 301
                && !ownership.deferred(scene.caller, object)
            {
                break;
            }
        }
        assert_eq!(ownership.newest_accepted_post(scene.caller), 301);
        assert!(!ownership.deferred(scene.caller, object));
        assert!(if shared {
            matches!(
                ownership.candidates(scene.caller, object),
                CurrentCandidates::Shared
            )
        } else {
            matches!(
                ownership.candidates(scene.caller, object),
                CurrentCandidates::Unknown
            )
        });
        assert_ne!(
            ownership.ordinary_sequence(scene.caller, object),
            original,
            "the first completed non-sole result must revoke startup continuity"
        );
        round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
        round4_settle_ownership(&mut ownership, &scene);
        assert!(ownership.sole(scene.caller, object).is_some());
        assert_ne!(
            ownership.ordinary_view(scene.caller, object).sequence,
            original
        );
    }
}

#[test]
fn demotion_retirement_revision_skew_unknown_keeps_ordinary_checkpoint() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(ownership.register_pair(scene.caller, object));
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    assert_eq!(ownership.ordinary_sequence(scene.caller, object), original);
    // A new endpoint on another object bumps the attach count revision, so
    // the membership index rebuilds under a revision the active scan does
    // not carry: the summary can only finish an unproven Unknown (the
    // revision-skew classification the joint lane hits during attach drain).
    let grown = fx::lower_named(
        &[fx::module_with_targets(
            &scene.pins,
            &scene.b,
            &[(&scene.a, 0x1000), (&scene.b, 0x2000)],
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
    round4_settle_ownership(&mut ownership, &scene);
    assert!(
        matches!(
            ownership.candidates(scene.caller, object),
            CurrentCandidates::Unknown
        ),
        "the stale-revision scan serves no current candidate"
    );
    assert_eq!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "an unproven revision-skew Unknown must not revoke ordinary continuity"
    );
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::MembersFilter,
        "the retained finish still names its leg for diagnostics"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::None,
        "a retained finish records no revocation"
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_eq!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "the returning same-carrier Sole resumes on the original checkpoint"
    );
}

#[test]
fn demotion_retirement_module_change_across_skew_revokes_checkpoint() {
    let mut scene = Scene::shared();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = round4_ownership_with_sole(&scene, object);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    assert_eq!(ownership.ordinary_sequence(scene.caller, object), original);
    // Probe the premise on a twin slice: the [A,B] window below must
    // genuinely share the counted object, or this twin pins a
    // module-set change rather than the sharing window it claims.
    let mut probe = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(probe.register_pair(scene.caller, object));
    round4_queue_ownership(
        &mut probe,
        &scene,
        vec![round4_a_key(&scene), round4_b_key(&scene)],
        100,
    );
    round4_settle_ownership(&mut probe, &scene);
    assert_eq!(probe.newest_accepted_post(scene.caller), 101);
    assert!(
        matches!(
            probe.candidates(scene.caller, object),
            CurrentCandidates::Shared
        ),
        "the [A,B] window must share the counted object"
    );
    // A second module sharing the counted object arrives, but its [A,B]
    // scan is queued under a membership revision the attach set outgrows
    // before classification runs: the [A,B] window is never classified,
    // so the unproven members-filter finish must revoke instead of
    // retaining the proven sole-owner checkpoint across a module-set
    // change it never examined.
    round4_queue_ownership(
        &mut ownership,
        &scene,
        vec![round4_a_key(&scene), round4_b_key(&scene)],
        300,
    );
    round4_grow_attach_revision(&mut scene);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.newest_accepted_post(scene.caller),
        301,
        "the [A,B] observation is accepted and moves the caller epoch"
    );
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::MembersFilter,
        "the [A,B] scan finishes on the revision-skew leg"
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "growth across an unclassified module-set change needs a new fence, not the old checkpoint"
    );
}

#[test]
fn demotion_retirement_module_swap_across_skew_revokes_checkpoint() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = round4_ownership_with_sole(&scene, object);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    assert_eq!(ownership.ordinary_sequence(scene.caller, object), original);
    // A same-length module swap ([A] -> [B]) is a different module
    // list even though the length and the process generation match:
    // the swapped scan moves the caller epoch. Queued under a
    // membership revision the attach set outgrows before
    // classification runs, the [B] window is never classified, so the
    // unproven members-filter finish must revoke instead of retaining
    // the proven sole-owner checkpoint across a module-set change it
    // never examined.
    round4_queue_ownership(&mut ownership, &scene, vec![round4_b_key(&scene)], 300);
    round4_grow_attach_revision(&mut scene);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.newest_accepted_post(scene.caller),
        301,
        "the [B] observation is accepted and moves the caller epoch"
    );
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::MembersFilter,
        "the [B] scan finishes on the revision-skew leg"
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "growth across an unclassified same-length swap needs a new fence, not the old checkpoint"
    );
}

#[test]
fn demotion_retirement_in_place_rewrite_unknown_revokes_checkpoint() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = round4_ownership_with_sole(&scene, object);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    assert_eq!(ownership.ordinary_sequence(scene.caller, object), original);
    // The provider file is rewritten in place: same inode, new bytes and
    // digest. The attach set marks the retained object changed, so its
    // membership entry reads unknown — a proven revocation, never a
    // retained checkpoint.
    std::fs::write(&scene.a, "provider-a-v2-longer").unwrap();
    let repinned = fx::pass_pins(&[(&scene.a, "sha-a2")]);
    let rewritten = fx::lower_named(
        std::slice::from_ref(&fx::module_with_targets(
            &repinned,
            &scene.a,
            &[(&scene.a, 0x1000)],
        )),
        &repinned,
        crate::plan::AdmissionPolicy::Inventory(scene.native.scene.coordinator.attach_set.budget()),
    );
    let outcome = scene
        .native
        .scene
        .coordinator
        .attach_set
        .absorb(&rewritten, &repinned);
    assert!(
        outcome
            .gaps
            .iter()
            .any(|gap| gap.subject == crate::discovery::inventory_attach_set::CHANGED_SUBJECT),
        "the rewritten provider must mark its object changed: {:?}",
        outcome.gaps
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::MembersFilter,
        "the unknown members entry finishes on the members-filter leg"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::MembersFilter,
        "an unknown members entry revokes ordinary continuity"
    );
    assert_ne!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "growth across a changed provider file needs a new fence, not the old checkpoint"
    );
}

#[test]
fn demotion_retirement_proven_absence_revokes_ordinary_checkpoint() {
    let scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(ownership.register_pair(scene.caller, object));
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 200);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    // A complete observation whose modules intersect no member of the
    // object proves the carrier absent: continuity must still revoke.
    round4_queue_ownership(&mut ownership, &scene, Vec::new(), 300);
    round4_settle_ownership(&mut ownership, &scene);
    assert_ne!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "a proven absence must revoke ordinary continuity"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::ProvenAbsence,
        "the revocation names the proven-absence leg for diagnostics"
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "growth across a proven absence needs a new fence, not the old checkpoint"
    );
}

fn round4_queue_ownership_same_pass(
    ownership: &mut CountOwnership,
    scene: &Scene,
    mut modules: Vec<ModuleKey>,
    at: u64,
) {
    modules.sort();
    ownership.invalidate_memberships(scene.native.scene.coordinator.attach_set.count_revision());
    assert!(ownership.queue_observation(
        scene.caller,
        modules,
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            at,
            at + 1
        ))
    ));
}

fn round4_ownership_with_sole(scene: &Scene, object: u32) -> CountOwnership {
    let mut ownership = CountOwnership::new(scene.native.scene.coordinator.registry.limits());
    assert!(ownership.register_pair(scene.caller, object));
    round4_queue_ownership(&mut ownership, scene, vec![round4_a_key(scene)], 200);
    round4_settle_ownership(&mut ownership, scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    ownership
}

#[test]
fn demotion_retirement_missing_pass_unknown_keeps_ordinary_checkpoint() {
    let scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = round4_ownership_with_sole(&scene, object);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    // The caller misses one catalog pass entirely: no observation, no
    // failure recorded. The summary can only finish an unproven Unknown
    // on the invalid-slot leg, which retains ordinary continuity while
    // serving no current candidate.
    ownership.begin_catalog_pass();
    round4_settle_ownership(&mut ownership, &scene);
    assert!(matches!(
        ownership.candidates(scene.caller, object),
        CurrentCandidates::Unknown
    ));
    assert_eq!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "a missing pass with no failure must not revoke ordinary continuity"
    );
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::InvalidSlot,
        "the retained finish still names its leg for diagnostics"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::None,
        "a retained finish records no revocation"
    );
    // Returning in the same pass resumes on the original checkpoint.
    round4_queue_ownership_same_pass(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_eq!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "the returning same-carrier Sole resumes on the original checkpoint"
    );
}

#[test]
fn demotion_retirement_missing_pass_then_proven_absence_revokes_checkpoint() {
    let scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = round4_ownership_with_sole(&scene, object);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    ownership.begin_catalog_pass();
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "the missing pass itself retains ordinary continuity"
    );
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::InvalidSlot
    );
    // A later complete observation without the carrier proves absence:
    // the retained checkpoint must still revoke rather than resume.
    round4_queue_ownership_same_pass(&mut ownership, &scene, Vec::new(), 300);
    round4_settle_ownership(&mut ownership, &scene);
    assert_ne!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "a proven absence after a retained missing pass must revoke continuity"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::ProvenAbsence
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "growth across the proven absence needs a new fence, not the old checkpoint"
    );
}

fn round4_note_a_double_loaded(scene: &mut Scene, double_loaded: bool) {
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    let key = round4_a_key(scene);
    scene.native.scene.coordinator.registry.note_mapping(
        scene.caller,
        7,
        ModuleInfo {
            path: scene.a.to_string_lossy().into_owned(),
            key: key.clone(),
            double_loaded,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        400,
    );
    scene.native.scene.coordinator.registry.publish();
    let id = scene
        .native
        .scene
        .coordinator
        .registry
        .module_id_for(&key)
        .expect("published carrier module");
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .edge(scene.caller, id)
            .expect("carrier edge")
            .double_loaded,
        double_loaded,
        "the mapping note deterministically sets the carrier edge latch"
    );
}

fn round4_grow_attach_revision(scene: &mut Scene) {
    let grown = fx::lower_named(
        &[fx::module_with_targets(
            &scene.pins,
            &scene.b,
            &[(&scene.a, 0x1000), (&scene.b, 0x2000)],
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
}

#[test]
fn demotion_retirement_double_loaded_edge_unknown_keeps_ordinary_checkpoint() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = round4_ownership_with_sole(&scene, object);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    // A new membership revision forces reclassification, and the carrier
    // edge is double-loaded: the summary can only finish an unproven
    // Unknown on the invalid-edge leg, which retains ordinary
    // continuity while serving no current candidate.
    round4_grow_attach_revision(&mut scene);
    round4_note_a_double_loaded(&mut scene, true);
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 300);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(matches!(
        ownership.candidates(scene.caller, object),
        CurrentCandidates::Unknown
    ));
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::InvalidEdge,
        "the retained finish names the invalid-edge leg for diagnostics"
    );
    assert_eq!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "an unproven invalid-edge Unknown must not revoke ordinary continuity"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::None
    );
    // Unlatching the edge resumes the same carrier on the checkpoint.
    round4_note_a_double_loaded(&mut scene, false);
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_eq!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "the returning same-carrier Sole resumes on the original checkpoint"
    );
}

#[test]
fn demotion_retirement_double_loaded_edge_then_proven_absence_revokes_checkpoint() {
    let mut scene = round4_placed_with_known_b();
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let mut ownership = round4_ownership_with_sole(&scene, object);
    let original = ownership
        .ordinary_view(scene.caller, object)
        .checkpoint(1_000);
    assert_ne!(original, 0);
    round4_grow_attach_revision(&mut scene);
    round4_note_a_double_loaded(&mut scene, true);
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 300);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.last_cause(scene.caller, object),
        RevocationCause::InvalidEdge
    );
    assert_eq!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "the invalid-edge finish itself retains ordinary continuity"
    );
    // A later complete observation without the carrier proves absence:
    // the retained checkpoint must still revoke rather than resume.
    round4_note_a_double_loaded(&mut scene, false);
    round4_queue_ownership(&mut ownership, &scene, Vec::new(), 400);
    round4_settle_ownership(&mut ownership, &scene);
    assert_ne!(
        ownership.ordinary_sequence(scene.caller, object),
        original,
        "a proven absence after a retained invalid-edge finish must revoke continuity"
    );
    assert_eq!(
        ownership.revocation_cause(scene.caller, object),
        RevocationCause::ProvenAbsence
    );
    round4_queue_ownership(&mut ownership, &scene, vec![round4_a_key(&scene)], 500);
    round4_settle_ownership(&mut ownership, &scene);
    assert!(ownership.sole(scene.caller, object).is_some());
    assert_ne!(
        ownership.ordinary_view(scene.caller, object).sequence,
        original,
        "growth across the proven absence needs a new fence, not the old checkpoint"
    );
}
