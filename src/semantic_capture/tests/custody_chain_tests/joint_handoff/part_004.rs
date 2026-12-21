
/// Fix2 twin (devin F1): capacity pressure never mints even past a
/// doomed key — the mint waits for a stuck-proof re-offer, never a
/// pressure one. The doomed key keeps its live flag (no retirement)
/// and no quorum row fires.
#[test]
fn joint_wedge_pressure_never_mints_past_doomed() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    let (held, attached) = HeldProviders::with_attachment(1, &["C_SignInit", "C_GenerateKey"]);
    let mut fixture = JointScene::from_held(held, Some(attached));
    let pid = std::process::id();
    let caller = fixture.bind(pid, image, &[0]);
    let attached = audit_handoff::attachment(&mut fixture);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, proof0) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_fenced_doom_for_test(&proof0),
        "the live key fence-doomed"
    );
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_registration_Capacity".to_string(),
        transient_pressure: true,
    };
    let routers = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .current_routers_for(image, 0);
    assert!(!routers.is_empty(), "the observation persists");
    fixture
        .real
        .scene
        .coordinator
        .disclose_birth_reoffer_ttl_exhausted(&reoffer, 4, &routers);
    fixture.real.scene.coordinator.registry_mut().publish();
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .joint_reentry_counts()
            .uses_quorums,
        0,
        "pressure never mints, even past doom"
    );
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.reason.contains("ttl_exhausted")),
        "the pressure episode still rows"
    );
    assert!(
        gaps.iter().all(|gap| !gap.reason.contains("uses_quorum")),
        "no quorum row of any kind"
    );
}

/// A stranded eviction recovers on the next batch: q1 registers the
/// key and reduces a real S1 call before any birth installs (the
/// touched never-Joint row); q2's birth refuses per-key
/// `Registration(Capacity)` and defers with a re-offer; executing
/// that re-offer evicts the stranded row; q3 re-mints a fresh key
/// whose birth installs Joint, while the old row retires with its
/// S1 count intact. The q2 offer is posed (a real offer's capture
/// and cut, re-quantumed: the binding ended its retry with real
/// routed calls); the void doom stands in for the red leg's early
/// joint voids, which fence the pre-cut affecting history so the
/// re-minted birth installs through the novelty-broken reseed
/// fallback (unfenced pre-cut history would refuse, exactly as the
/// shed-then-bind rule requires). Every path under test is shipped
/// code.
#[test]
fn joint_stranded_reoffer_recovery_installs_fresh_birth() {
    use crate::discovery::caller_registry::instance_input::InstanceLifecycle;
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
    // Exec 0: the re-minted birth installs through the exec-marker arm,
    // whose READY marker names this exec.
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    let (held, attached) = HeldProviders::with_attachment(1, &["C_SignInit", "C_GenerateKey"]);
    let mut fixture = JointScene::from_held(held, Some(attached));
    let pid = std::process::id();
    let caller = fixture.bind(pid, image, &[0]);
    let attached = audit_handoff::attachment(&mut fixture);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    // q1 establishes and REGISTERS the key with a real S1 call; the
    // birth stays undecided, so the row is touched never-Joint.
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, proof) = fixture.ingest(raw1);
    let first_offer = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .current_receipts()[0]
        .birth_for_test()
        .expect("the fresh sighting offers a birth");
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(proof.incarnation_for_test(), 0);
    // Publish (not commit): the staged registration and S1 call apply,
    // so the row is registered and really touched, while capture and
    // adapter state stay exactly as the quarantine twin leaves them.
    fixture.real.scene.coordinator.registry_mut().publish();
    {
        let registry = fixture.real.scene.coordinator.registry();
        assert_eq!(
            registry.joint_feeds(),
            0,
            "q1 installs no birth: the row stays S1Only"
        );
        let edges: Vec<_> = registry.instance_semantic_edges().collect();
        assert_eq!(edges.len(), 1, "q1 registers one row");
        assert_eq!(
            edges[0].api_returns,
            Some(1),
            "q1's real S1 call touches the row"
        );
    }
    // q2: the use runs on the registered touched row, so the posed
    // offer refuses per-key capacity and defers with a re-offer.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (mut ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
    let quantum = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admission_at(0)
        .expect("the use stages first")
        .collected_origin()
        .expect("the use has an origin")
        .quantum_for_test();
    fixture
        .real
        .scene
        .coordinator
        .inject_current_birth_for_test(0, (first_offer.0, first_offer.1, quantum));
    let (births2, installed2) = prepare_births!(fixture, &ingested2, &attached);
    assert_eq!(births2.installed, 0, "the capacity-refused birth defers");
    assert!(installed2.is_empty(), "nothing installed while deferred");
    assert_eq!(births2.reoffers.len(), 1, "the deferral re-offers");
    let reoffer = &births2.reoffers[0];
    assert_eq!(reoffer.caller, Some(caller));
    assert_eq!(reoffer.image, image);
    assert_eq!(reoffer.file, 0);
    assert_eq!(
        gap_count(&fixture, "joint_birth_deferred_registration_Capacity"),
        1,
        "the deferral names registration capacity"
    );
    stage_all(&mut fixture, &mut ingested2);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    // A void dooms q1's tracked key after q2's deferral decided, so
    // the Capacity deferral stands and the void fences the pre-cut
    // affecting history q3's re-minted birth is novelty-broken
    // against — the red leg's early joint voids, which let the
    // re-minted birth install through the reseed fallback.
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_capable_doom_for_test(proof),
        "the tracked key dooms"
    );
    // Execute q2's re-offer: the stranded row evicts and re-arms the
    // observation, so q3 re-mints the birth.
    let mut reoffers = births2.reoffers;
    let reoffer = reoffers.pop().expect("q2 re-offered");
    let evicted = {
        let coordinator = &mut fixture.real.scene.coordinator;
        let mut h0 = fixture.real.h0.0.borrow_mut();
        coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
    };
    assert!(evicted, "the stranded re-offer evicts and re-arms");
    // The eviction arms a one-observation cooldown; consuming it stands
    // in for the cooldown-sinking re-observation, so the next scan
    // re-mints.
    assert!(
        fixture
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .take_birth_reoffer_cooldown_for_test(image, 0),
        "the cooldown consumes exactly once"
    );
    fixture
        .real
        .h0
        .0
        .borrow_mut()
        .capture
        .mark_admitted_for(image, 0);
    // q3: the evicted observation re-mints, so this call binds a fresh
    // key whose birth installs.
    fixture.push(pid, 0, "C_SignInit", 3);
    let raw3 = fixture.prepare(1);
    let (mut ingested3, _) = fixture.ingest(raw3);
    claim_all(&mut fixture, &ingested3);
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
            .unwrap()
            .current_receipts()
            .iter()
            .filter(|receipt| receipt.birth_quantum().is_some())
            .count(),
        1,
        "the re-minted birth rides q3's receipt"
    );
    let (births3, installed3) = prepare_births!(fixture, &ingested3, &attached);
    assert_eq!(births3.installed, 1, "the re-minted birth installs");
    assert!(
        births3.reoffers.is_empty(),
        "nothing left to re-offer: {:?}",
        births3.reoffers.len()
    );
    assert_eq!(
        installed3.as_slice(),
        [(image, 0)],
        "the install lands where the re-offer pointed"
    );
    stage_all(&mut fixture, &mut ingested3);
    finish_and_commit(&mut fixture);
    // Recovery census: two rows — the fresh Joint install and the
    // retired old row with its S1 count intact.
    let registry = fixture.real.scene.coordinator.registry();
    assert_eq!(registry.joint_feeds(), 1, "exactly the fresh feed is Joint");
    let edges: Vec<_> = registry.instance_semantic_edges().collect();
    assert_eq!(edges.len(), 2, "old and fresh rows are both retained");
    let (fresh, old): (Vec<_>, Vec<_>) = edges
        .into_iter()
        .partition(|edge| edge.feed.mode() == FeedMode::Joint);
    assert_eq!(fresh.len(), 1, "one fresh Joint row");
    assert!(
        fresh[0].feed.selected_receipt().is_some(),
        "the fresh row carries the installed receipt"
    );
    assert_eq!(old.len(), 1, "one retired old row");
    assert_eq!(
        old[0].api_returns,
        Some(2),
        "the old row keeps q1's and q2's S1 counts"
    );
    assert_eq!(
        registry.instance_lifecycle_for_test(old[0].id),
        Some(InstanceLifecycle::Retired),
        "the evicted old row retired"
    );
}

/// A stranded row under caller-posed global exhaustion declines its
/// re-offer and keeps counting: q1 registers the row with a real S1
/// call; the pose exhausts (negative or identity table); q2's birth
/// refuses per-key capacity and defers with a re-offer that must
/// decline without evicting; q3's routed call still reduces on the
/// live old row. `pose` runs after q2's deferral decides (so the
/// deferral mechanics match the recovery twin) and before the
/// re-offer executes; `lived` is the old row's expected live
/// lifecycle afterwards (exhaustion invalidates, never retires).
fn stranded_decline_keeps_counting(
    pose: impl FnOnce(&mut JointScene),
    lived: crate::discovery::caller_registry::instance_input::InstanceLifecycle,
) {
    use crate::discovery::caller_registry::instance_input::InstanceLifecycle;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    let (held, attached) = HeldProviders::with_attachment(1, &["C_SignInit", "C_GenerateKey"]);
    let mut fixture = JointScene::from_held(held, Some(attached));
    let pid = std::process::id();
    let caller = fixture.bind(pid, image, &[0]);
    let attached = audit_handoff::attachment(&mut fixture);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .install_closure_grant(&SessionClosureGrant::observe(&attached))
    );
    // q1 establishes and registers the key with a real S1 call; the
    // birth stays undecided, so the row is touched never-Joint.
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, proof) = fixture.ingest(raw1);
    let first_offer = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .current_receipts()[0]
        .birth_for_test()
        .expect("the fresh sighting offers a birth");
    audit_handoff::claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(proof.incarnation_for_test(), 0);
    fixture.real.scene.coordinator.registry_mut().publish();
    {
        let registry = fixture.real.scene.coordinator.registry();
        assert_eq!(
            registry.joint_feeds(),
            0,
            "q1 installs no birth: the row stays S1Only"
        );
        let edges: Vec<_> = registry.instance_semantic_edges().collect();
        assert_eq!(edges.len(), 1, "q1 registers one row");
        assert_eq!(
            edges[0].api_returns,
            Some(1),
            "q1's real S1 call touches the row"
        );
    }
    // q2: the use runs on the registered touched row, so the posed
    // offer refuses per-key capacity and defers with a re-offer.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (mut ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
    let quantum = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admission_at(0)
        .expect("the use stages first")
        .collected_origin()
        .expect("the use has an origin")
        .quantum_for_test();
    fixture
        .real
        .scene
        .coordinator
        .inject_current_birth_for_test(0, (first_offer.0, first_offer.1, quantum));
    let (births2, installed2) = prepare_births!(fixture, &ingested2, &attached);
    assert_eq!(births2.installed, 0, "the capacity-refused birth defers");
    assert!(installed2.is_empty(), "nothing installed while deferred");
    assert_eq!(births2.reoffers.len(), 1, "the deferral re-offers");
    let reoffer = &births2.reoffers[0];
    assert_eq!(reoffer.caller, Some(caller));
    assert_eq!(reoffer.image, image);
    assert_eq!(reoffer.file, 0);
    assert_eq!(
        gap_count(&fixture, "joint_birth_deferred_registration_Capacity"),
        1,
        "the deferral names registration capacity"
    );
    // Exhaust globally before the re-offer executes: no fresh
    // registration could be accepted now.
    pose(&mut fixture);
    stage_all(&mut fixture, &mut ingested2);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .finish_prepared_semantic_batch(&fixture.real.lane)
    );
    // Execute q2's re-offer: exhaustion declines it without
    // evicting, so the observation stays for later calls.
    let domain = fixture.real.lane.domain();
    let before = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    assert_eq!(
        before.len(),
        1,
        "the observation is live before the re-offer"
    );
    let mut reoffers = births2.reoffers;
    let reoffer = reoffers.pop().expect("q2 re-offered");
    // Contract pin: exhaustion names a hopeless row, never stranded.
    assert!(
        !fixture
            .real
            .scene
            .coordinator
            .registry()
            .joint_image_router_birth_stranded(
                image,
                &fixture
                    .real
                    .h0
                    .0
                    .borrow()
                    .capture
                    .current_routers_for(image, 0)
            ),
        "an exhausted row is never stranded"
    );
    let evicted = {
        let coordinator = &mut fixture.real.scene.coordinator;
        let mut h0 = fixture.real.h0.0.borrow_mut();
        coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
    };
    assert!(!evicted, "an exhausted registry declines without evicting");
    let after = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        1,
        "the declined re-offer counts as declined"
    );
    // q3: a routed call on the kept observation still reduces on the
    // live old row — exhaustion marks it historical-only, never
    // dropped.
    fixture.push(pid, 0, "C_SignInit", 3);
    let raw3 = fixture.prepare(1);
    let (mut ingested3, _) = fixture.ingest(raw3);
    claim_all(&mut fixture, &ingested3);
    let (births3, _) = prepare_births!(fixture, &ingested3, &attached);
    assert_eq!(births3.installed, 0, "no birth installs on the kept row");
    stage_all(&mut fixture, &mut ingested3);
    finish_and_commit(&mut fixture);
    let registry = fixture.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        0,
        "no birth ever installed: the row stays S1Only"
    );
    let edges: Vec<_> = registry.instance_semantic_edges().collect();
    assert_eq!(edges.len(), 1, "no eviction minted a replacement row");
    assert_eq!(
        edges[0].api_returns,
        Some(3),
        "q1's, q2's and q3's routed calls all count on the kept row"
    );
    assert_eq!(
        edges[0].historical_only_returns, 2,
        "the two calls reduced under exhaustion count historical-only"
    );
    assert_eq!(
        registry.instance_lifecycle_for_test(edges[0].id),
        Some(lived),
        "the kept row stays live, never retired"
    );
    assert!(
        lived != InstanceLifecycle::Retired,
        "the helper only models live outcomes"
    );
    let kept = fixture
        .real
        .h0
        .0
        .borrow()
        .capture
        .router()
        .current_instances(domain, image, 0);
    assert_eq!(kept, before, "the observation is still live after q3");
}

/// Negative-exhaustion twin: the negative table fills through the
/// real loss-retention path, the next loss refuses and latches
/// global exhaustion, and the stranded re-offer declines — the old
/// observation keeps counting instead of evicting into a
/// registration that could never be accepted.
#[test]
fn joint_reoffer_declines_negative_exhausted_row_keeps_counting() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceLifecycle, InstanceReason, Scope, loss, position,
    };
    use p11scope_ebpf_common::ImageIdentity;
    stranded_decline_keeps_counting(
        |fixture| {
            let domain = fixture.real.lane.domain();
            let image = ImageIdentity {
                task_cookie: 7,
                exec_id: 0,
            };
            // No room for one more negative: the next retained loss
            // refuses through the production path, latching global
            // exhaustion and invalidating rows without retiring or
            // flagging any of them.
            let occupied = fixture
                .real
                .scene
                .coordinator
                .registry()
                .reference_negative_occupied();
            let coordinator = &mut fixture.real.scene.coordinator;
            coordinator
                .registry_mut()
                .reference_negative_limit(occupied);
            coordinator.registry_mut().note_instance_semantic_loss(loss(
                Scope::Image(domain, image),
                position(domain, 1),
                InstanceReason::SemanticLoss,
            ));
            coordinator.registry_mut().publish();
        },
        InstanceLifecycle::Uncertain,
    );
}

/// Identity-exhaustion twin: the global identity-exhausted flag is
/// set (the steady state a next-id overflow leaves; the overflow
/// itself is one registration per u32 id space and not drivable),
/// and the stranded re-offer declines — the old observation keeps
/// counting instead of evicting into a registration that could
/// never be accepted.
#[test]
fn joint_reoffer_declines_identity_exhausted_row_keeps_counting() {
    use crate::discovery::caller_registry::instance_input::InstanceLifecycle;
    stranded_decline_keeps_counting(
        |fixture| {
            fixture
                .real
                .scene
                .coordinator
                .registry_mut()
                .pose_identity_exhausted_for_test();
        },
        InstanceLifecycle::Observed,
    );
}

/// Claim every prepared admission of one ingested quantum.
fn claim_all(fixture: &mut JointScene, ingested: &IngestedRaw) {
    while fixture
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&fixture.producers, ingested)
        .unwrap()
        .is_some()
    {}
}

/// Each prepared claim's incarnation in batch order.
fn claim_incarnations(fixture: &JointScene) -> Vec<u32> {
    fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .claims()
        .map(|(_, claim)| {
            claim
                .as_ref()
                .map_or(REFUSED_CLAIM, |proof| proof.incarnation_for_test())
        })
        .collect()
}

/// Stage every prepared admission through the S1-only disposition.
fn stage_all(fixture: &mut JointScene, ingested: &mut IngestedRaw) {
    loop {
        let step = fixture
            .real
            .scene
            .coordinator
            .stage_next_prepared_admission_with_disposition(&fixture.producers, ingested);
        if step != Ok(true) {
            assert_eq!(step, Ok(false), "staging succeeds: {step:?}");
            break;
        }
    }
}

/// Finish the prepared batch and commit it, like one published pass.
fn finish_and_commit(fixture: &mut JointScene) {
    let coordinator = &mut fixture.real.scene.coordinator;
    assert!(coordinator.finish_prepared_semantic_batch(&fixture.real.lane));
    commit_only(fixture);
}

/// Commit the staged batch, like one published pass. The batch must
/// already be finished (taken).
fn commit_only(fixture: &mut JointScene) {
    fixture
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
}

/// Count published plus staged gaps with one reason.
fn gap_count(fixture: &JointScene, reason: &str) -> usize {
    let registry = fixture.real.scene.coordinator.registry();
    let staged = registry.staged_gaps_for_test();
    registry
        .gaps()
        .iter()
        .chain(staged.iter())
        .filter(|gap| gap.reason == reason)
        .count()
}

/// The successor's birth follows stream order too: after the real
/// claim scan, a binding whose first claimed call in the batch is the
/// dead predecessor's (it ran before the batch's new object proof)
/// defers its birth. Live, binding that birth to the dead key, or
/// letting the later successor call govern it (the registry then drops
/// the grant: the key's first staged call is not its origin), left
/// every successor call unconverted until the running re-arm discarded
/// them. Returns, per claimed call in batch order, whether it would
/// defer the birth as its binding's first call.
fn quarantine_end_birth_deferrals(pose: QuarantineEndPose, order: &[&str]) -> Vec<bool> {
    let (fixture, _, _) = quarantine_end_claimed(pose, order);
    let coordinator = &fixture.real.scene.coordinator;
    coordinator
        .prepared_semantic_batch()
        .unwrap()
        .birth_deferrals_for_test(coordinator.joint_capture().adapter())
}

#[test]
fn joint_quarantine_end_birth_defers_on_a_predecessor_call() {
    use QuarantineEndPose::{Doom, Live};
    let cases: [(&str, QuarantineEndPose, &[&str], &[bool]); 5] = [
        (
            "use first",
            Doom,
            &["C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[true, false, false],
        ),
        (
            "uses around the proof",
            Doom,
            &["C_SignInit", "C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[true, true, false, false],
        ),
        (
            "proof first",
            Doom,
            &["C_GenerateKey", "C_SignInit"],
            &[false, false],
        ),
        (
            "uses alone",
            Doom,
            &["C_SignInit", "C_SignInit"],
            &[false, false],
        ),
        (
            "live key",
            Live,
            &["C_SignInit", "C_GenerateKey"],
            &[false, false],
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(case, pose, order, want)| {
            let got = quarantine_end_birth_deferrals(*pose, order);
            (got != *want).then(|| format!("{case}: birth deferrals {got:?}, want {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "birth deferrals: {wrong:#?}");
}

/// Quarantine-end keeps stream order through the real claim scan and
/// staging. After a capable doom, a use (`C_SignInit`) that executed
/// before the batch's new object proof (`C_GenerateKey`) claims the
/// dead predecessor (incarnation 0) and the proof and every later use
/// claim the one fresh successor: a later proof never back-dates an
/// earlier call. Every staging step then succeeds and no claim is left
/// on the dead predecessor: staging accounts each predecessor-claimed
/// call under its own claim as a counted plain-S1 gap, so neither the
/// successor's S1-only subject check (the live `Admission@0` staging
/// abandon) nor its seal (the live audit no-progress abandon) waits on
/// it. An image taint that lands mid-scan, after the batch's first
/// claim, refuses every later claim of the image (`ImageTainted`), so it
/// never mints behind an earlier claim, live key or doomed; staging
/// then reduces the claimed call whose original the taint removed as
/// plain S1 and stages every call instead of abandoning the quantum
/// (`Admission@0`). Negatives: steady uses alone never mint, and a live
/// key never mints.
#[test]
fn joint_quarantine_end_claims_follow_stream_order() {
    use QuarantineEndPose::{Doom, DoomThenTaintAfterFirstClaim, Live, TaintAfterFirstClaim};
    let all_staged = |staged: &[Result<bool, RawQuantumRefusal>], calls: usize| {
        staged.len() == calls + 1
            && staged[..calls].iter().all(|step| *step == Ok(true))
            && staged[calls] == Ok(false)
    };
    let mut wrong = Vec::new();
    let cases: [QuarantineEndCase; 7] = [
        (
            "use first",
            Doom,
            &["C_SignInit", "C_GenerateKey"],
            &[0, 1],
            (1, 1),
        ),
        (
            "uses around the proof",
            Doom,
            &["C_SignInit", "C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[0, 0, 1, 1],
            (1, 1),
        ),
        (
            "proof first",
            Doom,
            &["C_GenerateKey", "C_SignInit"],
            &[1, 1],
            (1, 1),
        ),
        (
            "uses alone",
            Doom,
            &["C_SignInit", "C_SignInit"],
            &[0, 0],
            (0, 0),
        ),
        (
            "live key",
            Live,
            &["C_SignInit", "C_GenerateKey"],
            &[0, 0],
            (0, 0),
        ),
        (
            "taint mid-scan",
            TaintAfterFirstClaim,
            &["C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[0, REFUSED_CLAIM, REFUSED_CLAIM],
            (0, 0),
        ),
        (
            "doom, then taint mid-scan",
            DoomThenTaintAfterFirstClaim,
            &["C_SignInit", "C_GenerateKey", "C_SignInit"],
            &[0, REFUSED_CLAIM, REFUSED_CLAIM],
            (0, 0),
        ),
    ];
    for (case, pose, order, incarnations, counts) in cases {
        let (claims, staged, reentry, left) = quarantine_end_batch(pose, order);
        let minted = counts.0 > 0;
        if claims != incarnations
            || reentry != counts
            || !all_staged(&staged, order.len())
            || (minted && left != 0)
        {
            wrong.push(format!(
                "{case}: claims {claims:?} re-entry {reentry:?} staged {staged:?} \
                 predecessor claims left {left}"
            ));
        }
    }
    assert!(wrong.is_empty(), "quarantine-end batches: {wrong:#?}");
}
