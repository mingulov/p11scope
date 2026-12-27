/// A birth batch that meets foreign producers drops its offers at the
/// named foreign gate instead of vanishing: the refusal names
/// ForeignCapture and the funnel counts every birth-bearing receipt.
#[test]
fn joint_birth_funnel_counts_foreign_capture_drops() {
    use crate::attach::capture::NativeDomainId;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "the batch carries birth offers");
    let foreign = crate::attach::SessionDrainProducers::test_pair(
        NativeDomainId::mint(),
        crate::events::EventsDomain::test_standin(0xc011),
    );
    let mut births = RetainedJointBirths::new();
    let refused = scene
        .real
        .scene
        .coordinator
        .prepare_joint_births(&ingested, &foreign, &mut births, |_, _, _, _, _, _| {
            panic!("a foreign batch decides before any consume")
        })
        .err()
        .expect("a foreign batch refuses");
    assert_eq!(
        refused,
        crate::semantics_objects::journal::joint_driver::RawQuantumRefusal::ForeignCapture
    );
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .prepare_owner,
        formed,
        "every formed offer counted at the foreign gate"
    );
}

/// A birth batch whose claims never ran drops its offers at the named
/// cursor gate: the association refuses Admission and the funnel
/// counts every birth-bearing receipt.
#[test]
fn joint_birth_funnel_counts_unclaimed_batch_drops() {
    use crate::inventory_semantics::RetainedJointBirths;

    let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
    let mut scene = JointScene::from_held(held, Some(attached));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    let pid = std::process::id();
    let caller = scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    scene.push(pid, 0, "C_CreateObject", 1);
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, &[0]);
    scene.prepare_batch(batch, 1);
    let raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
    let (ingested, _, _) = scene.ingest_with_grant(raw);
    // No claims run: the cursor gate refuses.
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "the batch carries birth offers");
    let mut births = RetainedJointBirths::new();
    let refused = scene
        .real
        .scene
        .coordinator
        .prepare_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("an unclaimed batch decides before any consume"),
        )
        .err()
        .expect("an unclaimed batch refuses");
    assert_eq!(
        refused,
        crate::semantics_objects::journal::joint_driver::RawQuantumRefusal::Admission,
        "the cursor gate names its variant (retain-vs-terminal keys off it)"
    );
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .prepare_cursor,
        formed,
        "every formed offer counted at the cursor gate"
    );
}

/// A claimed admission that no longer matches its original at birth
/// time fails the entry preamble: the whole batch refuses Admission
/// and the funnel counts every birth-bearing receipt at that gate.
#[test]
fn joint_birth_funnel_counts_entry_preamble_drops() {
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "the batch carries birth offers");
    scene
        .real
        .scene
        .coordinator
        .misalign_next_prepared_ordinal_for_test();
    let mut births = RetainedJointBirths::new();
    let refused = scene
        .real
        .scene
        .coordinator
        .prepare_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a misaligned batch decides before any consume"),
        )
        .err()
        .expect("a misaligned batch refuses");
    assert_eq!(
        refused,
        crate::semantics_objects::journal::joint_driver::RawQuantumRefusal::Admission,
        "the preamble gate names its variant (retain-vs-terminal keys off it)"
    );
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .prepare_entry,
        formed,
        "every formed offer counted at the entry gate"
    );
}

/// Prepared births disposed to S1 count at the disposing cause: the
/// no-grant skip, the empty skip, the storage refusal and the S1
/// finalize each name their drops, and a second disposal never
/// recounts an already-accounted batch.
#[test]
fn joint_birth_funnel_counts_skipped_and_abandoned_births() {
    use crate::discovery::engine::inventory_coordinator::semantics::BirthDisposeCause;

    for cause in [
        BirthDisposeCause::SkippedNoGrant,
        BirthDisposeCause::SkippedEmpty,
        BirthDisposeCause::StorageRefused,
        BirthDisposeCause::S1Finalize,
    ] {
        let (mut scene, _ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
        let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
        assert!(formed > 0, "the batch carries birth offers");
        scene
            .real
            .scene
            .coordinator
            .dispose_prepared_claims_s1_for_cause(cause);
        let funnel = scene.real.scene.coordinator.joint_birth_funnel();
        let counted = match cause {
            BirthDisposeCause::SkippedNoGrant => funnel.skip_no_grant,
            BirthDisposeCause::SkippedEmpty => funnel.skip_empty,
            BirthDisposeCause::StorageRefused => funnel.storage_refused,
            BirthDisposeCause::S1Finalize => funnel.s1_finalize,
            BirthDisposeCause::Abandoned => unreachable!("abandoned disposes through the hold"),
        };
        assert_eq!(
            counted, formed,
            "every formed offer counted at its disposal cause"
        );
        // A second disposal with another cause recounts nothing.
        scene
            .real
            .scene
            .coordinator
            .dispose_prepared_claims_s1_for_cause(BirthDisposeCause::SkippedEmpty);
        let again = scene.real.scene.coordinator.joint_birth_funnel();
        assert_eq!(
            again.total_silent_drops(),
            formed,
            "an accounted batch recounts nothing"
        );
    }
    // The hold's abandon counts prepared births as abandoned.
    let (mut scene, _ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    scene
        .real
        .scene
        .coordinator
        .abandon_stranded_semantic_batches(&mut scene.real.lane);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .abandoned_prepared,
        formed,
        "every formed offer counted at the abandon"
    );
    // The hold's abandon counts collected births as dropped.
    let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
    let mut scene = JointScene::from_held(held, Some(attached));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    let pid = std::process::id();
    let caller = scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    scene.push(pid, 0, "C_CreateObject", 1);
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, &[0]);
    let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(formed > 0, "the batch carries birth offers");
    scene.real.scene.coordinator.stage_semantic_batch(batch);
    scene
        .real
        .scene
        .coordinator
        .abandon_stranded_semantic_batches(&mut scene.real.lane);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .dropped_abandoned,
        formed,
        "every formed offer counted at the collected abandon"
    );
}

/// Collected batches dropped before preparation count their
/// birth-bearing receipts at the dropping gate: backpressure,
/// no-lane finalization and foreign-Session staging.
#[test]
fn joint_birth_funnel_counts_collected_drops() {
    fn staged_scene() -> (JointScene, u64) {
        let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
        let mut scene = JointScene::from_held(held, Some(attached));
        scene.real.h0.0.borrow_mut().io.script.local = 1;
        let pid = std::process::id();
        let caller = scene.real.bind(
            pid,
            ImageIdentity {
                task_cookie: 71,
                exec_id: 0,
            },
            0,
        );
        scene.push(pid, 0, "C_CreateObject", 1);
        let raw = scene.collect_with_fault(&BirthFault);
        scene.real.h0.0.borrow_mut().collected = Some(raw);
        let batch = scene.real.tick();
        scene.admit_providers(pid, caller, &[0]);
        let formed = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
        assert!(formed > 0, "the batch carries birth offers");
        scene.real.scene.coordinator.stage_semantic_batch(batch);
        (scene, formed)
    }
    // Backpressure: a second batch staged while one is pending drops.
    // The first batch prepares and ingests (advancing the adapter past
    // its cut) so the second collect resolves; the pending prepared
    // batch keeps backpressure armed.
    let (mut scene, formed_first) = staged_scene();
    scene
        .real
        .scene
        .coordinator
        .prepare_staged_semantic_batch(&mut scene.real.lane, None)
        .unwrap();
    let raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
    let _ = scene.ingest_with_grant(raw);
    let pid = std::process::id();
    scene
        .real
        .h0
        .0
        .borrow_mut()
        .capture
        .rearm_image_for_reseed(ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        });
    scene.push(pid, 0, "C_CreateObject", 2);
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    let formed_both = scene.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(
        formed_both > formed_first,
        "the second tick formed its own offers"
    );
    scene.real.scene.coordinator.stage_semantic_batch(batch);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .dropped_backpressure,
        formed_both - formed_first,
        "backpressure counts the dropped batch's offers"
    );
    // No-lane finalization drops the staged batch.
    let (mut scene, formed) = staged_scene();
    scene.real.scene.coordinator.finalize_semantic_batches(None);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .dropped_no_lane,
        formed,
        "a laned batch dropped without authority counts its offers"
    );
    // A foreign Session's batch never stages.
    let (mut scene, _) = staged_scene();
    let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
    let mut foreign = JointScene::from_held(held, Some(attached));
    foreign.real.h0.0.borrow_mut().io.script.local = 1;
    let pid = std::process::id();
    let caller = foreign.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    foreign.push(pid, 0, "C_CreateObject", 1);
    let raw = foreign.collect_with_fault(&BirthFault);
    foreign.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = foreign.real.tick();
    foreign.admit_providers(pid, caller, &[0]);
    let foreign_formed = foreign.real.h0.0.borrow().capture.birth_offer_counts().0;
    assert!(foreign_formed > 0, "the foreign batch carries birth offers");
    scene.real.scene.coordinator.stage_semantic_batch(batch);
    assert_eq!(
        scene
            .real
            .scene
            .coordinator
            .joint_birth_funnel()
            .dropped_foreign_session,
        foreign_formed,
        "a foreign batch counts its offers at staging"
    );
}

/// Scripted filler receipt without a birth, for merge-cap tests. Real
/// birth-bearing receipts come from actual ticks below.
fn scripted_filler_receipt(
    domain: crate::attach::capture::NativeDomainId,
    cookie: u64,
    watched: &crate::discovery::identity::RetainedInventoryTarget,
) -> crate::semantic_capture::CurrentPartitionReceipt {
    use crate::attach::image_query::CompleteEpochs;
    use crate::discovery::identity::PinnedObjectId;
    use crate::semantic_capture::{CurrentPartitionReceipt, Endpoint};
    CurrentPartitionReceipt::scripted(
        domain,
        ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        },
        std::sync::Arc::new(crate::process::PidPin::test_proc_only(4321)),
        Endpoint {
            object: PinnedObjectId(0),
            file_slot: 0,
            offset: 0x1200,
        },
        0,
        watched.share(),
        CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        0,
        Vec::new(),
    )
}

/// Refresh receipts shed past the stash cap count their births on
/// the stash: overflow sheds oldest-first, and a birth-bearing shed
/// receipt increments the stash shed the stop line reads. (Merge
/// truncation itself is defensive-only: fresh plus stashed receipts
/// can never reach the batch cap, so it counts nothing.)
#[test]
fn joint_birth_funnel_counts_stash_overflow_birth_shed() {
    use crate::discovery::identity::PinnedObjectId;
    use crate::discovery::identity::test_fixture;
    use crate::discovery::instances::MAX_PENDING;
    use crate::inventory_semantics::RefreshReceiptStash;

    // Real birth-bearing receipts from an actual tick.
    let (mut scene, _ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let real: Vec<_> = scene
        .real
        .scene
        .coordinator
        .take_prepared_current_for_birth_test()
        .expect("the prepared batch owns its receipts")
        .into_iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .take(1)
        .collect();
    assert_eq!(real.len(), 1);
    let domain = scene.real.lane.domain();
    let pins = test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
    let mut receipts = real;
    receipts.extend(
        (0..MAX_PENDING as u64)
            .map(|cookie| scripted_filler_receipt(domain, 10_000 + cookie, &watched)),
    );
    let mut stash = RefreshReceiptStash::new();
    assert_eq!(
        stash.push_all(receipts, Vec::new()),
        1,
        "one receipt sheds past the stash cap"
    );
    assert_eq!(
        stash.birth_shed_for_test(),
        1,
        "the stash counts the shed receipt's birth"
    );
}

/// Without a collected birth cut no sighting offers: an uncollected
/// tick mints receipts without births and the formed counter stays
/// put. The unlinked funnel bucket exists for this invariant: cuts
/// never reach lanes that cannot birth.
#[test]
fn joint_birth_funnel_forms_no_offers_without_a_cut() {
    let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
    let mut scene = JointScene::from_held(held, Some(attached));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    let pid = std::process::id();
    let caller = scene.real.bind(
        pid,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        },
        0,
    );
    // No collection: the tick runs without a birth cut.
    scene
        .real
        .h0
        .0
        .borrow_mut()
        .io
        .enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    scene.real.h0.0.borrow_mut().collected = None;
    let bindings = scene
        .real
        .scene
        .coordinator
        .semantic_bindings_mut()
        .bindings_for_tick();
    let batch = scene.real.lane.tick(bindings).unwrap();
    scene.admit_providers(pid, caller, &[0]);
    assert!(
        batch
            .current_receipts()
            .iter()
            .all(|receipt| receipt.birth_quantum().is_none()),
        "no cut means no birth on any receipt"
    );
    assert_eq!(
        scene.real.h0.0.borrow().capture.birth_offer_counts().0,
        0,
        "no cut means no formed offers"
    );
}

/// A retained-birth reservation names which arm refused it: ledger
/// exhaustion (no room for the receipt's bytes) or table growth (no
/// room for the next witness capacity). The association counts each
/// arm beside its Resource gap.
#[test]
fn joint_birth_funnel_splits_resource_refusal_arms() {
    use crate::discovery::caller_registry::{CallerRegistry, RegistryLimits};
    use crate::discovery::engine::inventory_coordinator::semantics::BirthReserveArms;
    use crate::discovery::identity::PinnedObjectId;
    use crate::discovery::identity::test_fixture;
    use crate::inventory_semantics::RetainedJointBirths;

    let domain = crate::attach::capture::NativeDomainId::mint();
    let pins = test_fixture::real_scan_pin(
        &std::env::current_exe().unwrap(),
        None,
        1,
        "held-test-image",
    );
    let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
    let receipt = scripted_filler_receipt(domain, 7, &watched);
    let nested = receipt.owned_storage_bytes().expect("measurable receipt");
    // No room at all: the ledger arm refuses.
    let registry = CallerRegistry::new(RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("limits"));
    registry.clamp_semantic_resource_room_for_test(0);
    let reserve = registry.semantic_storage_reserver();
    let mut births = RetainedJointBirths::new();
    let mut arms = BirthReserveArms::default();
    assert!(
        births
            .reserve_for_current(&reserve, &receipt, &mut arms)
            .is_err()
    );
    assert_eq!(
        (arms.ledger, arms.table),
        (1, 0),
        "ledger exhaustion names its arm"
    );
    // Room for the receipt's bytes but not for the witness-table
    // growth: the table arm refuses.
    let registry = CallerRegistry::new(RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("limits"));
    registry.clamp_semantic_resource_room_for_test(nested + 1);
    let reserve = registry.semantic_storage_reserver();
    let mut births = RetainedJointBirths::new();
    let mut arms = BirthReserveArms::default();
    assert!(
        births
            .reserve_for_current(&reserve, &receipt, &mut arms)
            .is_err()
    );
    assert_eq!(
        (arms.ledger, arms.table),
        (0, 1),
        "table growth names its arm"
    );
}

/// A re-offer eviction's one-observation cooldown withholds the fresh
/// sighting's birth despite a present cut: the funnel counts the
/// withheld birth as cooled, and the receipt carries no birth.
#[test]
fn joint_birth_funnel_counts_cooled_withheld_births() {
    let image = ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    };
    let (held, attached) = HeldProviders::with_attachment(1, &["C_CreateObject", "C_SignInit"]);
    let mut scene = JointScene::from_held(held, Some(attached));
    scene.real.h0.0.borrow_mut().io.script.local = 1;
    let pid = std::process::id();
    let caller = scene.real.bind(pid, image, 0);
    scene.push(pid, 0, "C_CreateObject", 1);
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    scene.admit_providers(pid, caller, &[0]);
    scene.prepare_batch(batch, 1);
    let raw = scene.real.h0.0.borrow_mut().collected.take().unwrap();
    let _ = scene.ingest_with_grant(raw);
    assert_eq!(
        scene.real.h0.0.borrow().capture.birth_offer_counts(),
        (1, 0),
        "the first sighting forms one offer"
    );
    // Evict the observation (a re-offer) and tick again with a cut:
    // the fresh sighting's birth is withheld by the cooldown.
    assert!(
        scene
            .real
            .h0
            .0
            .borrow_mut()
            .capture
            .reoffer_birth_for(image, 0),
        "the re-offer evicts"
    );
    scene.push(pid, 0, "C_CreateObject", 2);
    let raw = scene.collect_with_fault(&BirthFault);
    scene.real.h0.0.borrow_mut().collected = Some(raw);
    let batch = scene.real.tick();
    assert!(
        batch
            .current_receipts()
            .iter()
            .all(|receipt| receipt.birth_quantum().is_none()),
        "the cooled sighting carries no birth"
    );
    assert_eq!(
        scene.real.h0.0.borrow().capture.birth_offer_counts(),
        (1, 1),
        "the withheld birth counts as cooled, not formed"
    );
}

/// The shared end of the decline cells: a clamped store defers the
/// prepared birth to a per-key re-offer, which must decline. It leaves the
/// observed instances as they were, counts the decline and lands the
/// original refusal final once.
fn assert_clamped_reoffer_declines(
    scene: &mut JointScene,
    ingested: &IngestedRaw,
    never_evicted: &str,
) {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let image = disposition.reoffers[0].image;
    let before = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert!(
        !before.is_empty(),
        "the observed key has instances before the re-offer"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        !coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "{never_evicted}"
    );
    drop(capture);
    let after = scene.real.h0.0.borrow().capture.router().current_instances(
        scene.real.lane.domain(),
        image,
        disposition.reoffers[0].file,
    );
    assert_eq!(
        after, before,
        "the observation stays exactly as it was: no eviction, no re-mint"
    );
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (0, 1, 0),
        "the declined re-offer counts as declined, beside its final gap"
    );
    let finals: Vec<_> = scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .into_iter()
        .filter(|gap| gap.subject == JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .collect();
    assert_eq!(
        finals.len(),
        1,
        "the original refusal lands final exactly once"
    );
}

/// A deferred re-offer for an untouched or receipted registered key
/// never evicts: the observation stays, no cooldown arms, the
/// original refusal lands final with a declined count, and nothing
/// re-mints. Evicting would orphan the key's feed (its reseedable
/// segment, receipt and cooldown) while the fresh instance inherits
/// the same structural refusal — the post-void strand. The key waits
/// on its own re-arm retries instead.
#[test]
fn joint_reoffer_declines_registered_key_without_evicting() {
    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    // Apply the staged registration first (unclamped): the key is now
    // registered when the clamped birth below re-offers it.
    scene.real.scene.coordinator.registry_mut().publish();
    assert_clamped_reoffer_declines(
        &mut scene,
        &ingested,
        "an untouched or receipted registered key is never evicted",
    );
}

/// Second twin: a deferred re-offer for a TOUCHED never-Joint
/// registered key still evicts and re-mints. The row can never
/// birth (no upgrade path past its S1 calls, no receipt for re-arm
/// retries), so declining would strand it S1Only for the run: the
/// v0.7.2 keysize lane's 0-key bootstrap_unavailable red (first
/// birth missed, S1 staging touched the row, every later birth
/// refused Capacity and every re-offer declined). The eviction
/// re-arms a fresh instance whose pristine registration carries
/// the birth; the touched row itself never selects Joint late.
#[test]
fn joint_reoffer_evicts_touched_never_joint_registered_key() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    let key = scene
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .expect("prepared batch")
        .admissions()
        .next()
        .expect("one prepared admission")
        .instance_key_for_test();
    // Apply the staged registration first (unclamped): the key is now
    // registered when the clamped birth below re-offers it.
    scene.real.scene.coordinator.registry_mut().publish();
    // Touch the row exactly as a staged S1 call would, before any
    // birth installs: the trap needs S1 history on a never-Joint row.
    scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .pose_s1_touched_for_test(&key, 1);
    // Clamp storage so the association defers with per-key re-offers.
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.installed, 0);
    assert_eq!(
        disposition.reoffers.len(),
        1,
        "the clamped birth re-offers its key"
    );
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "a touched never-Joint row evicts for re-offer instead of stranding"
    );
    drop(capture);
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (1, 0, 0),
        "the armed re-offer counts as armed"
    );
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_gaps_for_test()
            .iter()
            .all(|gap| gap.subject != JOINT_BIRTH_UNAVAILABLE_SUBJECT),
        "an armed re-offer lands no final gap"
    );
}

/// Twin: a deferred re-offer for a key with no applied registry
/// record still evicts and re-mints (nothing to orphan), counting
/// armed with no final gap.
#[test]
fn joint_reoffer_evicts_unregistered_key() {
    use crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    use crate::inventory_semantics::RetainedJointBirths;

    let (mut scene, ingested, _attached, _grant) = prepared_birth_originals(1, false, false);
    scene
        .real
        .scene
        .coordinator
        .registry()
        .clamp_semantic_resource_room_for_test(0);
    let mut births = RetainedJointBirths::new();
    let disposition = scene
        .real
        .scene
        .coordinator
        .decide_joint_births(
            &ingested,
            &scene.producers,
            &mut births,
            |_, _, _, _, _, _| panic!("a clamped batch decides before any consume"),
        )
        .unwrap();
    assert_eq!(disposition.reoffers.len(), 1);
    // No publish: nothing is applied, so the key is unregistered.
    let coordinator = &mut scene.real.scene.coordinator;
    let mut capture = scene.real.h0.0.borrow_mut();
    assert!(
        coordinator.execute_birth_reoffer(&mut capture.capture, &disposition.reoffers[0]),
        "an unregistered key still evicts for re-offer"
    );
    drop(capture);
    let funnel = scene.real.scene.coordinator.joint_birth_funnel();
    assert_eq!(
        (
            funnel.reoffer_armed,
            funnel.reoffer_declined,
            funnel.reoffer_exhausted
        ),
        (1, 0, 0),
        "the armed re-offer counts as armed"
    );
    assert!(
        scene
            .real
            .scene
            .coordinator
            .registry()
            .staged_gaps_for_test()
            .iter()
            .all(|gap| gap.subject != JOINT_BIRTH_UNAVAILABLE_SUBJECT),
        "an armed re-offer lands no final gap"
    );
}
