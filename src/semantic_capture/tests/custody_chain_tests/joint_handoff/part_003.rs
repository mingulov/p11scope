
/// v080 joint-wedge (a): predecessor-first deferrals on a protected
/// feed terminate: three consecutive declines evict the row like a
/// stranded one (structurally safe), the observation re-mints, and
/// the fresh birth installs — instead of declining forever with
/// zero installs (B1 soak: predecessor_first x72, predecessor_claim
/// x1397, no install ever). RED before the fix: nothing installs by
/// batch 6 and declines never evict. Twin (green): the quarantine
/// deferred-birth cell above (unprotected evict-and-install) and the
/// stranded-decline cells (exhausted rows decline without evicting).
#[test]
fn joint_wedge_predecessor_declines_evict_then_install() {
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
    // q1: the fresh sighting births and installs; commit and publish
    // register the row (protected from here on).
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (mut ingested1, proof0) = fixture.ingest(raw1);
    let first_offer = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .current_receipts()[0]
        .birth_for_test()
        .expect("the fresh sighting offers a birth");
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    assert!(
        births1.reoffers.is_empty(),
        "nothing to re-offer after an install"
    );
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    // Contract pin: a receipt selects Joint already, never stranded.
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
        "an installed row is never stranded"
    );
    // Doom the installed key: every later batch defers predecessor-first.
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_capable_doom_for_test(proof0),
        "the tracked key dooms"
    );
    // q2..q4: use-first order defers predecessor-first and declines;
    // the third consecutive decline evicts. Re-doom the latest mint
    // after each batch so every batch defers deterministically.
    let mut sequence = 2u64;
    for batch in 2..=4u64 {
        fixture.push(pid, 0, "C_SignInit", sequence);
        fixture.push_object(pid, 0, "C_GenerateKey", sequence + 1);
        sequence += 2;
        let raw = fixture.prepare(2);
        let (mut ingested, _) = fixture.ingest(raw);
        claim_all(&mut fixture, &ingested);
        let lower = batch as u32 - 2;
        assert_eq!(
            claim_incarnations(&fixture),
            [lower, lower + 1],
            "batch {batch}: the use binds dead, the proof mints"
        );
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
            .inject_current_birth_for_test(0, (first_offer.0, first_offer.1.clone(), quantum));
        let (births, installed) = prepare_births!(fixture, &ingested, &attached);
        assert_eq!(
            births.installed, 0,
            "batch {batch}: the deferral installs nothing"
        );
        assert!(installed.is_empty(), "batch {batch}: nothing installed");
        assert_eq!(
            births.reoffers.len(),
            1,
            "batch {batch}: the deferral re-offers"
        );
        let mut reoffers = births.reoffers;
        let reoffer = reoffers.pop().expect("batch re-offered");
        assert_eq!(reoffer.caller, Some(caller));
        assert_eq!(reoffer.image, image);
        assert_eq!(reoffer.file, 0);
        let evicted = {
            let coordinator = &mut fixture.real.scene.coordinator;
            let mut h0 = fixture.real.h0.0.borrow_mut();
            coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
        };
        if batch < 4 {
            assert!(!evicted, "batch {batch}: protected rows decline");
        } else {
            assert!(evicted, "batch {batch}: the third decline evicts");
        }
        stage_all(&mut fixture, &mut ingested);
        // Re-doom the batch's mint (after staging, like production
        // doom landing between batches) so the next batch defers too.
        // No re-doom after the last deferring batch: q5 must install.
        if batch < 4 {
            let latest = latest_claim_proof(&fixture);
            assert!(
                fixture
                    .real
                    .scene
                    .coordinator
                    .joint_capture_mut()
                    .adapter_mut()
                    .pose_capable_doom_for_test(latest),
                "batch {batch}: the mint re-dooms"
            );
        }
        finish_and_commit(&mut fixture);
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        2,
        "two declines, then the capped third evicts"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_armed,
        1,
        "the evicting re-offer arms"
    );
    // q5: the eviction arms a one-observation cooldown; consuming it
    // stands in for the cooldown-sinking re-observation, so the next
    // scan re-mints and its birth installs.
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
    fixture.push(pid, 0, "C_SignInit", sequence);
    sequence += 1;
    let raw5 = fixture.prepare(1);
    let (mut ingested5, _) = fixture.ingest(raw5);
    claim_all(&mut fixture, &ingested5);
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
        "the re-minted birth rides q5's receipt"
    );
    let (births5, installed5) = prepare_births!(fixture, &ingested5, &attached);
    assert_eq!(births5.installed, 1, "the re-minted birth installs");
    assert!(
        births5.reoffers.is_empty(),
        "nothing left to re-offer: {:?}",
        births5.reoffers.len()
    );
    assert_eq!(
        installed5.as_slice(),
        [(image, 0)],
        "the install lands where the re-offer pointed"
    );
    let proof5 = latest_claim_proof(&fixture);
    stage_all(&mut fixture, &mut ingested5);
    finish_and_commit(&mut fixture);
    let registry = fixture.real.scene.coordinator.registry();
    assert_eq!(registry.joint_feeds(), 1, "exactly the fresh feed is Joint");
    let edges: Vec<_> = registry.instance_semantic_edges().collect();
    assert_eq!(edges.len(), 2, "fresh Joint row plus retired S1 row");
    assert!(
        edges.iter().any(|edge| edge.api_returns.unwrap_or(0) > 0),
        "the retired row keeps its S1 count: {edges:?}"
    );
    // The install cleared the streak: a second episode gets a fresh
    // bounded grace (two declines, then evict) instead of evicting
    // immediately. Re-doom q5's live key first.
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_capable_doom_for_test(proof5),
        "q5's key re-dooms"
    );
    for batch in 6..=8u64 {
        fixture.push(pid, 0, "C_SignInit", sequence);
        fixture.push_object(pid, 0, "C_GenerateKey", sequence + 1);
        sequence += 2;
        let raw = fixture.prepare(2);
        let (mut ingested, _) = fixture.ingest(raw);
        claim_all(&mut fixture, &ingested);
        // The re-minted router binds a fresh binding: incarnations
        // restart at zero for the second episode.
        let lower = batch as u32 - 6;
        assert_eq!(
            claim_incarnations(&fixture),
            [lower, lower + 1],
            "batch {batch}: the use binds dead, the proof mints"
        );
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
            .inject_current_birth_for_test(0, (first_offer.0, first_offer.1.clone(), quantum));
        let (births, installed) = prepare_births!(fixture, &ingested, &attached);
        assert_eq!(
            births.installed, 0,
            "batch {batch}: the deferral installs nothing"
        );
        assert!(installed.is_empty(), "batch {batch}: nothing installed");
        assert_eq!(
            births.reoffers.len(),
            1,
            "batch {batch}: the deferral re-offers"
        );
        let mut reoffers = births.reoffers;
        let reoffer = reoffers.pop().expect("batch re-offered");
        assert_eq!(reoffer.caller, Some(caller));
        assert_eq!(reoffer.image, image);
        assert_eq!(reoffer.file, 0);
        let evicted = {
            let coordinator = &mut fixture.real.scene.coordinator;
            let mut h0 = fixture.real.h0.0.borrow_mut();
            coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
        };
        if batch < 8 {
            assert!(!evicted, "batch {batch}: the fresh streak declines first");
        } else {
            assert!(evicted, "batch {batch}: the capped streak evicts again");
        }
        stage_all(&mut fixture, &mut ingested);
        if batch < 8 {
            let latest = latest_claim_proof(&fixture);
            assert!(
                fixture
                    .real
                    .scene
                    .coordinator
                    .joint_capture_mut()
                    .adapter_mut()
                    .pose_capable_doom_for_test(latest),
                "batch {batch}: the mint re-dooms"
            );
        }
        finish_and_commit(&mut fixture);
    }
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        4,
        "two declines per episode across two episodes"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_armed,
        2,
        "one evicting re-offer per episode"
    );
}

/// r17 s4: the wedge survives its evict (stale proof or persistent
/// pressure refuses the re-mint too). Attempts past the cap land
/// final with a FRESH typed row (never coalesced) while still
/// reminting (stopping would block the M1 transfer). Drives
/// `execute_birth_reoffer` directly on q1's installed row:
/// decline, decline, evict, remint+row.
#[test]
fn joint_wedge_surviving_evict_lands_final_ttl_exhausted() {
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
    let (mut ingested1, _) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_predecessor_first".to_string(),
        transient_pressure: false,
    };
    let mut outcomes = Vec::new();
    for _ in 0..4 {
        let evicted = {
            let coordinator = &mut fixture.real.scene.coordinator;
            let mut h0 = fixture.real.h0.0.borrow_mut();
            coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer)
        };
        outcomes.push(evicted);
    }
    assert_eq!(
        outcomes,
        [false, false, true, false],
        "decline, decline, evict, then row (nothing left to remint: converges)"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_declined,
        2,
        "two declines"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_armed,
        1,
        "the evicting re-offer arms"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .reoffer_ttl_exhausted,
        1,
        "the surviving wedge lands final exactly once"
    );
    fixture.real.scene.coordinator.registry_mut().publish();
    let ttl_rows: Vec<_> = fixture
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.reason.contains("ttl_exhausted"))
        .collect();
    assert_eq!(ttl_rows.len(), 1, "one fresh final row: {ttl_rows:?}");
    assert!(
        ttl_rows[0].reason.contains("predecessor_first"),
        "the row keeps its original cause: {}",
        ttl_rows[0].reason
    );
    assert_eq!(ttl_rows[0].caller, Some(caller));
}

/// Fix2 (devin F4/spark F4): the re-offer streak is u32, so a
/// forever wedge rows fresh ttl_exhausted strikes past 255 instead
/// of saturating and coalescing. 260 direct capped re-offers land
/// 257 distinct rows (strikes 4..=260).
#[test]
fn joint_wedge_ttl_strikes_stay_fresh_past_255() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReoffer;
    use crate::semantics_objects::journal::SessionClosureGrant;
    use p11scope_ebpf_common::ImageIdentity;
    use std::collections::BTreeSet;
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
    let (mut ingested1, _) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_deferred_resource_capacity".to_string(),
        transient_pressure: true,
    };
    for _ in 0..260 {
        let coordinator = &mut fixture.real.scene.coordinator;
        let mut h0 = fixture.real.h0.0.borrow_mut();
        let _ = coordinator.execute_birth_reoffer(&mut h0.capture, &reoffer);
    }
    fixture.real.scene.coordinator.registry_mut().publish();
    let strikes: BTreeSet<u32> = fixture
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.reason.contains("ttl_exhausted"))
        .map(|gap| {
            gap.reason
                .rsplit("strikes=")
                .next()
                .expect("strikes ordinal")
                .parse::<u32>()
                .expect("numeric strikes")
        })
        .collect();
    assert_eq!(strikes.len(), 257, "every row fresh, none coalesced");
    assert_eq!(*strikes.iter().max().expect("rows"), 260, "past 255");
    assert_eq!(*strikes.iter().next().expect("rows"), 4, "from the cap");
}

/// r2-s1: the ttl-exhausted disclosure mints a uses-quorum successor
/// when the binding is successorless (genesis dead, no live), so the
/// next pass binds live and attribution resumes — with a recovery
/// row. q1 installs, the key dooms (dead + voided); the direct
/// disclosure call mints and rows both records.
#[test]
fn joint_wedge_ttl_final_mints_quorum_successor() {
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
            .pose_capable_doom_for_test(proof0),
        "the tracked key dooms (dead + voided)"
    );
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_predecessor_first".to_string(),
        transient_pressure: false,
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
            .joint_birth_funnel()
            .reoffer_ttl_exhausted,
        1,
        "one ttl row"
    );
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.reason.contains("ttl_exhausted")),
        "ttl row present"
    );
    assert!(
        gaps.iter()
            .any(|gap| gap.reason.contains("joint_reentry_completed")
                && gap.reason.contains("uses_quorum pass=")),
        "quorum recovery row present with ordinal: {:?}",
        gaps.iter().map(|gap| &gap.reason).collect::<Vec<_>>()
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .joint_reentry_counts()
            .uses_quorums,
        1,
        "one quorum mint fired"
    );
}

/// Fix2 twin (devin F1): a healthy live key under capacity pressure
/// survives — four capacity-caused capped re-offers row their typed
/// ttl rows but mint nothing, retire nothing, and the key keeps
/// converting on the next batch.
#[test]
fn joint_wedge_capacity_pressure_never_mints() {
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
    let (mut ingested1, _) = fixture.ingest(raw1);
    claim_all(&mut fixture, &ingested1);
    let (births1, _) = prepare_births!(fixture, &ingested1, &attached);
    assert_eq!(births1.installed, 1, "q1 installs on the fresh key");
    stage_all(&mut fixture, &mut ingested1);
    finish_and_commit(&mut fixture);
    fixture.real.scene.coordinator.registry_mut().publish();
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_deferred_resource_capacity".to_string(),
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
    for strikes in 4..8u32 {
        fixture
            .real
            .scene
            .coordinator
            .disclose_birth_reoffer_ttl_exhausted(&reoffer, strikes, &routers);
    }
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
        "pressure never mints"
    );
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    assert_eq!(
        gaps.iter()
            .filter(|gap| gap.reason.contains("ttl_exhausted"))
            .count(),
        4,
        "four fresh pressure rows"
    );
    assert!(
        gaps.iter().all(|gap| !gap.reason.contains("uses_quorum")),
        "no quorum row of any kind"
    );
    // The key converts on: q2's call binds the same live genesis
    // (incarnation 0 — no successor minted, nothing retired) and
    // stages cleanly.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (mut ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
    assert_eq!(
        claim_incarnations(&fixture),
        [0],
        "q2 binds the surviving genesis"
    );
    let _ = prepare_births!(fixture, &ingested2, &attached);
    stage_all(&mut fixture, &mut ingested2);
    finish_and_commit(&mut fixture);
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
        "still no mint after q2"
    );
}

/// Fix2 twin (devin F1): a fenced-doomed live key's orphaned call is
/// counted — the stuck-proof disclosure mints past it and the
/// recovery row names the retirement and its orphaned claim.
#[test]
fn joint_wedge_quorum_mint_counts_orphans() {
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
    // q2 files its claim but never converts (stays unconverted).
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let (ingested2, _) = fixture.ingest(raw2);
    claim_all(&mut fixture, &ingested2);
    assert!(
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .pose_fenced_doom_for_test(&proof0),
        "the live key fence-doomed (fallback mark, still live)"
    );
    let reoffer = BirthReoffer {
        caller: Some(caller),
        image,
        file: 0,
        reason: "joint_birth_predecessor_first".to_string(),
        transient_pressure: false,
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
    let gaps = fixture.real.scene.coordinator.registry().gaps();
    let quorum_rows: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.reason.contains("uses_quorum pass="))
        .collect();
    assert_eq!(quorum_rows.len(), 1, "one recovery row: {gaps:?}");
    assert!(
        quorum_rows[0].reason.contains("retired=1"),
        "the row names the retirement: {}",
        quorum_rows[0].reason
    );
    // Both unconverted claims count: q1's call installed its birth
    // but never converted either, so q1's and q2's claims orphan
    // together.
    assert!(
        quorum_rows[0].reason.contains("orphaned=2"),
        "the row counts the orphaned calls: {}",
        quorum_rows[0].reason
    );
}
