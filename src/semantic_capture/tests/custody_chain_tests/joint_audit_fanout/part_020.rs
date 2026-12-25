/// Keyrows F1 failure twin: a prepared admission collected in a newer
/// quantum than the caller-supplied ingest is a stale ingest. It cannot
/// name a consistent original here, so the claim scan must retain it as
/// plain S1 under the cause-neutral unclaimable cause and keep scanning:
/// the one remaining claim-time lane stop is gone.
#[test]
fn joint_claim_retains_a_newer_admission_against_a_stale_ingest_as_s1() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    // Quantum 1 is claimed and settled normally.
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, _proof, _grant) = fixture.ingest_with_grant(raw1);
    let claimed = claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(claimed.len(), 1, "the first call claims");
    fixture
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    // A newer quantum is prepared but not ingested, so the retained
    // ingest is stale for its admissions while still passing the
    // owner/frontier check.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let newer = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    assert!(
        !ingested1.matches_admission(&newer),
        "the prepared admission belongs to a newer quantum"
    );
    assert_eq!(
        ingested1.frontier(),
        fixture
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .consumed_frontier(),
        "the older ingest still passes the owner/frontier check"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested1)
            .expect("a stale ingest degrades its newer admissions instead of refusing"),
        None,
        "the claim scan reaches the batch end after retaining the call"
    );
    let prepared = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    let retained = prepared
        .admissions()
        .next()
        .expect("the retained admission stays prepared");
    assert!(retained.plain_s1(), "the observed call is kept as plain S1");
    assert_eq!(
        retained.plain_s1_cause(),
        Some(crate::discovery::caller_registry::instance_input::PlainS1Cause::Unclaimable),
        "a stale ingest cannot name a consistent original"
    );
    assert_eq!(
        retained.plain_s1_cause().map(|cause| cause.reason()),
        Some("joint_unclaimable_claim_history_loss"),
        "the retained call carries the named counted gap reason"
    );
    // M1: nothing is counted at the claim. The one gap is recorded only
    // when the call actually reduces as S1.
    let registry = fixture.real.scene.coordinator.registry();
    assert!(
        !registry
            .gaps()
            .iter()
            .chain(registry.staged_gaps_for_test().iter())
            .any(|gap| gap.reason.contains("claim_history_loss")),
        "a claim decision alone records no retained-S1 gap"
    );
    // M2: a rescan retries the same marked admission without refusing,
    // re-marking or counting it again. Rewind the claim cursor first so
    // the rescan reaches the retained-as-plain-S1 guard instead of
    // returning at the already-complete cursor.
    fixture
        .real
        .scene
        .coordinator
        .rewind_prepared_claims_for_test();
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .prepared_staging_progress(&fixture.real.lane)
            .map(|progress| progress.0),
        Some(0),
        "the rescan starts at the retained admission"
    );
    assert_eq!(
        fixture
            .real
            .scene
            .coordinator
            .claim_next_prepared_admission(&fixture.producers, &ingested1)
            .expect("a rescan of a retained admission degrades, never refuses"),
        None,
        "the marked admission is scanned again without a new claim"
    );
    let progress = fixture
        .real
        .scene
        .coordinator
        .prepared_staging_progress(&fixture.real.lane)
        .expect("the prepared batch stays pending");
    assert_eq!(
        (progress.0, progress.2),
        (progress.2, progress.2),
        "the rescan walked the retained admission to the batch end"
    );
    let prepared = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    assert_eq!(
        prepared
            .admissions()
            .next()
            .expect("the retained admission stays prepared")
            .plain_s1_cause(),
        Some(crate::discovery::caller_registry::instance_input::PlainS1Cause::Unclaimable),
        "a rescan keeps the one retained cause"
    );
    drop(raw2);
}

/// Keyrows F1 healthy twin: the same newer admission claimed against its
/// own ingest never takes the stale-ingest route. It claims normally and
/// is not marked plain S1, so the degradation above is specific to a
/// caller-supplied stale ingest.
#[test]
fn joint_claim_claims_a_newer_admission_against_its_own_ingest() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, _proof, _grant) = fixture.ingest_with_grant(raw1);
    let claimed = claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(claimed.len(), 1, "the first call claims");
    fixture
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let newer = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let (ingested2, _proof2, _grant2) = fixture.ingest_with_grant(raw2);
    assert!(
        ingested2.matches_admission(&newer),
        "the current ingest owns the prepared admission"
    );
    let claim = fixture
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested2)
        .expect("the current ingest claims its own admission")
        .expect("a matching admission claims");
    assert_eq!(
        claim.0,
        newer.h0_ordinal(),
        "the claim names the prepared call"
    );
    let prepared = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    assert!(
        !prepared
            .admissions()
            .next()
            .expect("the claimed admission stays prepared")
            .plain_s1(),
        "a current-quantum admission is never degraded to plain S1"
    );
}

/// Keyrows F1 no-origin twin: an admission that carries no collected
/// origin cannot name any original at this ingest. It degrades under
/// the same cause-neutral unclaimable cause rather than refusing, so
/// both formerly refusing classification branches are pinned.
#[test]
fn joint_claim_retains_an_admission_without_a_collected_origin_as_s1() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    let caller = fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let admission = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let (ingested1, _proof, _grant) = fixture.ingest_with_grant(raw1);
    let originless =
        crate::discovery::caller_registry::instance_input::AdmittedInstanceCall::scripted(
            admission.instance_key_for_test(),
            caller,
            admission.h0_ordinal(),
            admission.s1_facts().clone(),
        );
    assert!(
        originless.collected_origin().is_none(),
        "the scripted admission carries no collected origin"
    );
    assert!(
        !ingested1.matches_admission(&originless),
        "an originless admission never matches the current quantum"
    );
    let adapter = fixture.real.scene.coordinator.joint_capture().adapter();
    assert_eq!(
        ingested1.claim_refusal_cause(&originless, adapter),
        crate::discovery::caller_registry::instance_input::PlainS1Cause::Unclaimable,
        "an admission with no collected origin degrades instead of refusing"
    );
}

/// Keyrows F4/I1b exactness control: a self-inconsistent admission whose
/// collected-origin position disagrees with its own H0 ordinal is not an
/// exactly voided claim, even after a real void and with its invocation
/// gone. The retained-original predicate requires those positions to
/// agree, so the void-wipe predicate must not accept what that predicate
/// rejects; the call degrades under the unclaimable cause, never the
/// void one.
#[test]
fn joint_voided_admission_with_a_misaligned_origin_is_not_voided() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let mut older = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let (ingested1, _proof, _grant) = fixture.ingest_with_grant(raw1);
    {
        let owner = fixture.real.scene.coordinator.joint_capture_mut();
        owner.adapter_mut().break_stream_for_test();
        assert!(
            owner
                .void_ingest_break()
                .expect("the test void fits its ledger"),
            "the broken stream raises one void fence"
        );
    }
    {
        let adapter = fixture.real.scene.coordinator.joint_capture().adapter();
        assert!(
            ingested1.admission_voided(&older, adapter),
            "the voided original left `open` under a real fence"
        );
        older.misalign_h0_ordinal_for_test();
        assert!(
            !ingested1.admission_voided(&older, adapter),
            "an origin position that disagrees with the admission's H0 ordinal is not a voided claim"
        );
    }
}

/// Keyrows F4/I1b probe (Opus keyrows-n1-fix I1, as a real test): an
/// older-quantum admission whose retained original an image taint
/// removed after an unrelated earlier void is not a voided claim. The
/// exact void-wipe record does not name its invocation, so the call
/// degrades as plain S1 under the cause-neutral unretained reason; the
/// old predicate would have named a void that never touched it.
#[test]
fn joint_tainted_stashed_original_after_an_unrelated_void_is_unretained_s1() {
    let mut fixture = JointScene::new(1);
    let pid = std::process::id();
    fixture.bind(pid, image(7), &[0]);
    // One fully consumed call, then a real unrelated void: the fence is
    // raised while no later admission exists yet.
    fixture.push(pid, 0, "C_SignInit", 1);
    let raw1 = fixture.prepare(1);
    let (ingested1, _proof, grant) = fixture.ingest_with_grant(raw1);
    let claimed = claim_and_finish(&mut fixture, &ingested1);
    assert_eq!(claimed.len(), 1, "the first call claims");
    fixture
        .real
        .scene
        .coordinator
        .commit_batch_with_semantics(false, Some(&mut fixture.real.lane))
        .unwrap();
    {
        let owner = fixture.real.scene.coordinator.joint_capture_mut();
        owner.adapter_mut().break_stream_for_test();
        assert!(
            owner
                .void_ingest_break()
                .expect("the test void fits its ledger"),
            "the broken stream raises one void fence"
        );
    }
    // A post-void admission owns a fresh retained original.
    fixture.push(pid, 0, "C_SignInit", 2);
    let raw2 = fixture.prepare(1);
    let older = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap()
        .admissions()
        .next()
        .expect("one prepared admission")
        .clone();
    let (ingested2, _proof, _grant2) = fixture.ingest_with_grant(raw2);
    assert!(
        ingested2.matches_admission(&older),
        "the fresh quantum owns the prepared admission"
    );
    // The production taint removes that original after ingestion. It
    // does not raise or record a void wipe for this invocation.
    {
        let (_, image, _, _) = older.journal_binding();
        fixture
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .adapter_mut()
            .taint_image_for_test((image.task_cookie, image.exec_id));
    }
    // A later quantum makes the admission older than the current one.
    fixture.push(pid, 0, "C_SignInit", 3);
    let raw3 = fixture.collect_with_fault(&BirthFault);
    fixture.real.h0.0.borrow_mut().collected = Some(raw3);
    let _batch3 = fixture.real.tick();
    let raw3 = fixture
        .real
        .h0
        .0
        .borrow_mut()
        .collected
        .take()
        .expect("the third tick returns the collected raw");
    let ingested3 = raw3
        .ingest(
            fixture
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut(),
            &fixture.producers,
            &grant,
        )
        .unwrap_or_else(|(_, reason)| panic!("the later quantum ingests: {reason:?}"));
    {
        let adapter = fixture.real.scene.coordinator.joint_capture().adapter();
        assert!(
            !ingested3.matches_admission(&older),
            "the older admission belongs to the earlier quantum"
        );
        assert!(
            !ingested3.matches_retained_admission(&older, adapter),
            "the tainted original is gone"
        );
        assert!(
            !ingested3.admission_voided(&older, adapter),
            "an unrelated earlier void did not wipe this invocation"
        );
    }
    let persisted = fixture
        .real
        .scene
        .coordinator
        .claim_next_prepared_admission(&fixture.producers, &ingested3)
        .expect("a taint-removed stashed original degrades instead of refusing");
    assert_eq!(
        persisted, None,
        "the claim scan reaches the batch end after retaining the call"
    );
    let prepared = fixture
        .real
        .scene
        .coordinator
        .prepared_semantic_batch()
        .unwrap();
    let retained = prepared
        .admissions()
        .next()
        .expect("the retained admission stays prepared");
    assert!(retained.plain_s1(), "the observed call is kept as plain S1");
    assert_eq!(
        retained.plain_s1_cause(),
        Some(crate::discovery::caller_registry::instance_input::PlainS1Cause::Unretained),
        "the gap names the removal it can observe, never the unrelated void"
    );
}

/// Keyrows T1 fix4 B1 twin: a Joint feed's seal waits (BoundNotReady)
/// behind a long call from the same process that is still running, so
/// the frame's completed call stays staged while its consumer goes
/// Future and the frame finishes normally — no failure, no floor. When
/// that frame's ingest broke the stream, the idle void wipes the held
/// call's H8 and claims; the idle drop disposes it as counted history
/// (its closed, unfinished operation kept in the last unknown bucket) so the next
/// frame publishes instead of tripping the recovery's fallback
/// verification ("Joint delivery refused"). Pins the held call counted
/// lost with its row kept, the post-void call replayed, and the void
/// fence recorded. See the idle-site comment.
#[test]
fn joint_machine_idle_void_drops_call_held_behind_running_call() {
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let reduced_before = fixture.reduced();
    let pid = std::process::id();
    // A (file 0) stays running: only its BEGIN lands. B (file 1) is a
    // complete call from the same process.
    let (begin_a, _end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
    for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.reach_phase("Audited");
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .seal_stage_diagnosis();
    let rows = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    let (polls, progress) = drive_machine_seal_polls(
        &mut fixture,
        rows,
        1,
        "held-behind-running Future advance",
        |fixture| fixture.machine.retained_consumer_progress_for_test() == Some((1, 1, 1)),
    );
    assert_eq!(
        polls, 1,
        "one 64-unit credit decides the small scene's seal in one poll"
    );
    assert_eq!(
        fixture.machine.retained_consumer_progress_for_test(),
        Some((1, 1, 1)),
        "the seal waits behind the running call: one consumer Future, one Pending"
    );
    assert_eq!(progress, Ok(JointServiceProgress::Pending));
    fixture.published_labeled("held-behind-running-call", None);
    assert_eq!(
        fixture.reduced(),
        reduced_before,
        "nothing reduces while the seal waits behind the running call"
    );
    let feed_state = |fixture: &MachineScene, file: usize| {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let module = registry
            .modules()
            .find(|module| module.key == fixture.scene.real.modules[file].0)
            .unwrap()
            .id;
        let edges: Vec<_> = registry
            .instance_semantic_edges()
            .filter(|record| record.module == module)
            .collect();
        assert_eq!(edges.len(), 1, "one incarnation per provider");
        let feed = &edges[0].feed;
        (
            feed.mode(),
            feed.staged_len(),
            feed.reduced(),
            feed.fallback_replayed(),
            feed.fell_back(),
            feed.degraded_loss(),
            feed.history_disposed(),
            feed.segment_fence_for_test(),
        )
    };
    let premise = feed_state(&fixture, 1);
    assert_eq!(
        premise.0,
        FeedMode::Joint,
        "the completed call stays on a Joint feed"
    );
    assert_eq!(
        premise.1, 1,
        "the completed call stays staged while the seal waits"
    );
    assert_eq!(premise.3, 0, "nothing replayed yet");
    assert!(!premise.4, "no fallback ending yet");
    assert!(!premise.5, "no loss ending yet");
    assert_eq!(premise.6, 0, "nothing disposed yet");
    assert_eq!(premise.7, None, "no fence yet");
    let held_reduced_before = premise.2;
    assert_eq!(
        feed_state(&fixture, 0).1,
        0,
        "the running call stages nothing: it never completed"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
    let join_lost_before = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .keyuse_for_test()
        .evidence()
        .join_lost;
    let unknown_before = fixture.unknown_terminals();
    let disposed_before = fixture.disposed_total();
    // The idle break: the machine's own idle tick voids the lane,
    // then the post-void quantum carries one fresh call.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .break_stream_for_test();
    fixture.scene.push(pid, 1, "C_SignInit", 5);
    let mut published = false;
    let mut latched = None;
    for _ in 0..512 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(_) => {}
            Err(reason) => {
                latched = Some(reason);
                break;
            }
        }
    }
    assert!(
        published,
        "the post-void frame publishes instead of tripping fallback verification: latched={latched:?} phase={:?} snapshot={:?}",
        fixture.machine.latched_phase_label(),
        fixture.machine.diagnostic_snapshot_for_test(),
    );
    assert_eq!(
        fixture.disposed_total(),
        disposed_before + 1,
        "the idle drop counts the held call as disposed history"
    );
    let join_lost_after = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .keyuse_for_test()
        .evidence()
        .join_lost;
    assert_eq!(
        join_lost_after, join_lost_before,
        "no open joins to lose: nothing reduced before the void"
    );
    assert_eq!(
        fixture.unknown_terminals(),
        [
            unknown_before[0],
            unknown_before[1],
            unknown_before[2],
            unknown_before[3] + 1
        ],
        "the held call's truncated open stands as an unknown-key row"
    );
    let held = feed_state(&fixture, 1);
    assert_eq!(
        held.0,
        FeedMode::S1Only,
        "the void ended the held feed's Joint segment"
    );
    assert_eq!(held.1, 0, "the held feed stages nothing after the void");
    assert_eq!(
        held.2,
        held_reduced_before + 1,
        "the post-void call replays instead of disposing"
    );
    assert_eq!(held.3, 1, "the post-void call replays once");
    assert!(held.4, "the fenced void ends as fallback");
    assert!(!held.5, "replay is not loss");
    assert!(
        held.7.is_some(),
        "the fallback ending records the void fence: {:?}",
        held.7
    );
    let running = feed_state(&fixture, 0);
    assert_eq!(
        running.0,
        FeedMode::S1Only,
        "the void ended the running feed's Joint segment too"
    );
    assert!(
        running.7.is_some(),
        "the running feed records the void fence too: {:?}",
        running.7
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .pending_void_for_test()
            .is_none(),
        "the post-void audit frame took the void"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
}

/// Machine-level seal-yield twin: with past one 64-unit credit of
/// staged rows the first service cannot finish the barrier scan, so
/// the seal yields and resumes across polls (per-poll progress is
/// proved inside the driver) until the same (1, 1, 1) lands.
#[test]
fn joint_machine_seal_scan_yields_past_one_credit_and_resumes() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let pid = std::process::id();
    // A (file 0) stays running: only its BEGIN lands. B (file 1) is a
    // complete call from the same process.
    let (begin_a, _end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
    for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.reach_phase("Audited");
    // 97 retained rows on another image (above every cut, barring
    // nothing): the scan must visit every one before deciding.
    fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
    let diagnosis = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .seal_stage_diagnosis();
    let rows = diagnosis.open_staged as usize + diagnosis.refused_staged as usize;
    assert!(
        rows > 64,
        "the staging table holds past one credit of rows: {rows}"
    );
    let (polls, progress) = drive_machine_seal_polls(
        &mut fixture,
        rows,
        1,
        "over-credit Future advance",
        |fixture| fixture.machine.retained_consumer_progress_for_test() == Some((1, 1, 1)),
    );
    assert!(
        polls > 1,
        "the over-credit scan yields instead of deciding in one poll"
    );
    assert_eq!(
        fixture.machine.retained_consumer_progress_for_test(),
        Some((1, 1, 1)),
        "the resumed seal waits behind the running call"
    );
    assert_eq!(progress, Ok(JointServiceProgress::Pending));
}

/// A poll with actions and time left finishes the scan itself, and reads the
/// process of the seal as often as for a scan of one slice. A slice costs no
/// action, so one slice per poll made a seal over many staged rows take as
/// many paced polls, and as many reads of the process, as it has slices, and
/// a stop ran out of its time with the work still going on.
#[test]
fn joint_machine_seal_scan_finishes_within_one_poll_that_has_time() {
    use crate::inventory_semantics::JointServiceProgress;
    let reads: Vec<_> = [0, 16]
        .into_iter()
        .map(|slices| {
            let mut fixture = MachineScene::new(2);
            fixture.prime(2);
            let pid = std::process::id();
            let (begin_a, _end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
            let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
            for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
                fixture.scene.drain.source_mut().push_record(bytes);
            }
            fixture.reach_phase("Audited");
            fixture
                .scene
                .real
                .scene
                .coordinator
                .joint_capture_mut()
                .adapter_mut()
                .populate_foreign_open_rows_for_test(
                    slices * crate::semantics_objects::journal::SEAL_CREDIT_UNITS,
                );
            let before = fixture.native.reads.get().0;
            assert_eq!(
                fixture.service(1024),
                Ok(JointServiceProgress::Published),
                "one poll looks through {slices} slices and publishes"
            );
            fixture.native.reads.get().0 - before
        })
        .collect();
    assert!(reads[0] > 0, "the seal reads its process");
    assert_eq!(reads[0], reads[1], "reads without and with many slices");
}

/// The journal lost the beginning of a call, and complete calls follow it. The
/// seal knows nothing of that call and never will: it is counted without its
/// key, and the calls behind it keep theirs. Waiting for it held the batch
/// until the watchdog gave all of them up.
#[test]
fn a_call_the_seal_does_not_know_does_not_hold_the_calls_behind_it() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    let (_, unknown) = fixture.scene.encoded(pid, 0, "C_SignInit", 2);
    let (begin, end) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let reduced = watchdog_feed_states(&fixture, 0)[0].1.2;
    let source = fixture.scene.drain.source_mut();
    source.push_record(unknown[24..392].to_vec());
    source.push_record(begin.to_vec());
    source.push_record(end.to_vec());
    fixture.machine.begin_commit(true).unwrap();
    let mut polls = 0;
    while fixture.service(1024) != Ok(JointServiceProgress::Published) {
        polls += 1;
        assert!(
            polls < 32,
            "held in {:?}: {:?}",
            fixture.machine.diagnostic_snapshot_for_test(),
            watchdog_feed_states(&fixture, 0)
        );
    }
    let feed = watchdog_feed_states(&fixture, 0)[0].1;
    assert_eq!(
        feed.0,
        crate::semantics_key_use::FeedMode::Joint,
        "key tracking goes on"
    );
    assert_eq!((feed.1, feed.2 - reduced), (0, 2), "both calls are counted");
    assert_eq!(
        watchdog_named_losses(&fixture),
        [(1, "the proof of their key history failed")]
    );
}

/// A key use, then a call the seal does not know, then a use of the same
/// handle. The unknown call may have given the handle to another key, so
/// nothing behind it may be named after the key that held the handle before.
fn assert_unknown_call_ends_the_key_history(name: &str, rv: u64) {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::with_initial_files_and_functions(
        1,
        &[0],
        &["C_CreateObject", "C_SignInit", "C_DestroyObject"],
        false,
    );
    fixture.prime(1);
    let pid = std::process::id();
    let named_uses = |fixture: &MachineScene| -> u64 {
        let registry = fixture.scene.real.scene.coordinator.registry();
        let rows = registry.keyuse_for_test().aggregates().values();
        rows.map(|row| row.started).sum()
    };
    let reduced = watchdog_feed_states(&fixture, 0)[0].1.2;
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    let (_, unknown) = fixture.scene.encoded_with_rv(pid, 0, name, 3, rv);
    let source = fixture.scene.drain.source_mut();
    source.push_record(unknown[24..392].to_vec());
    fixture.scene.push(pid, 0, "C_SignInit", 4);
    fixture.machine.begin_commit(true).unwrap();
    let mut polls = 0;
    while fixture.service(1024) != Ok(JointServiceProgress::Published) {
        polls += 1;
        assert!(
            polls < 32,
            "{name}: held in {:?}",
            fixture.machine.diagnostic_snapshot_for_test()
        );
    }
    assert_eq!(
        named_uses(&fixture),
        1,
        "{name}: only the use before the unknown call has the key"
    );
    let feed = watchdog_feed_states(&fixture, 0)[0].1;
    assert_eq!(
        feed.0,
        crate::semantics_key_use::FeedMode::S1Only,
        "{name}: the history ends"
    );
    assert_eq!(
        (feed.1, feed.2 - reduced),
        (0, 3),
        "{name}: every call is counted"
    );
    assert_eq!(
        watchdog_named_losses(&fixture),
        [(2, "the proof of their key history failed")],
        "{name}"
    );
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator
            .joint_capture()
            .adapter()
            .fallback_fence_count_for_test(),
        1,
        "{name}: the next history begins without the old handles"
    );
    // The old history does not come back with the next use, and a new one is
    // asked for.
    fixture.scene.push(pid, 0, "C_SignInit", 5);
    fixture.published_labeled("after the end", None);
    assert_eq!(named_uses(&fixture), 1, "{name}: the old key stays closed");
    assert!(
        !fixture
            .scene
            .real
            .lane
            .reseed_rearm_calls_for_test()
            .is_empty(),
        "{name}: key tracking starts again"
    );
}

#[test]
fn a_handle_used_again_after_an_unknown_destroy_has_no_old_key() {
    assert_unknown_call_ends_the_key_history("C_DestroyObject", 0);
}

#[test]
fn a_handle_used_again_after_an_unknown_invalid_handle_has_no_old_key() {
    assert_unknown_call_ends_the_key_history(
        "C_SignInit",
        pkcs11_types::CkRv::KEY_HANDLE_INVALID.0,
    );
}
