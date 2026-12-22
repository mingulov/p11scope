
/// A Finish publication that exhausts its slice defers its loss
/// polls the same way: zero lookups on the publish slice,
/// exactly-once disclosure on the budgeted resume, one receipt and
/// no republish (codex fix3 residual).
#[test]
fn joint_machine_finish_budgets_loss_polls_on_the_resume() {
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let h0 = scene.scene.real.h0.clone();
    let ring_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let stash_insert_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let stash_mismatch_polls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    scene
        .scene
        .real
        .lane
        .install_test_io(Box::new(PublishCountedLossStub {
            inner: h0,
            ring_loss: std::collections::VecDeque::from([9, 9, 9, 9, 9, 9, 9, 9]),
            stash_insert_loss: std::collections::VecDeque::from([3, 3, 3, 3, 3, 3, 3, 3]),
            stash_mismatch_loss: std::collections::VecDeque::from([1, 1, 1, 1, 1, 1, 1, 1]),
            ring_polls: std::rc::Rc::clone(&ring_polls),
            stash_insert_polls: std::rc::Rc::clone(&stash_insert_polls),
            stash_mismatch_polls: std::rc::Rc::clone(&stash_mismatch_polls),
        }));
    let pid = std::process::id();
    for (seq, name) in (1u64..).zip([
        "C_CreateObject",
        "C_SignInit",
        "C_SignUpdate",
        "C_SignFinal",
    ]) {
        scene.scene.push(pid, 0, name, seq);
    }
    scene.enable_finish_fixture(Vec::new());
    scene.begin_finish().unwrap();
    let lookups = || ring_polls.get() + stash_insert_polls.get() + stash_mismatch_polls.get();
    let mut publish_calls = 0;
    let mut published = 0;
    for _ in 0..512 {
        let before = lookups();
        let phase_before = phase_of(&scene);
        let progress = scene
            .poll_finish(1)
            .expect("one-action finish slices serve until publish");
        let after = lookups();
        assert!(
            after - before <= 1,
            "one action buys at most one loss lookup"
        );
        if phase_before != "PublishedLossPoll" && phase_of(&scene) == "PublishedLossPoll" {
            publish_calls += 1;
            assert_eq!(
                after, before,
                "zero loss lookups on the exhausted publish slice"
            );
        }
        if matches!(progress, JointCommitProgress::Published(_)) {
            published += 1;
            assert!(
                scene.scene.real.lane.is_finished(),
                "the finish receipt finishes the lane"
            );
            break;
        }
    }
    assert_eq!(published, 1, "the finish publishes one receipt");
    assert!(
        publish_calls >= 1,
        "the finish commit publishes through the post-publish phase"
    );
    assert_eq!(
        (ring_polls.get(), stash_insert_polls.get()),
        (stash_mismatch_polls.get(), stash_mismatch_polls.get()),
        "every publish polls all counters exactly once"
    );
    assert!(ring_polls.get() >= 1, "the resume polls the loss counters");
    let lane = &scene.scene.real.lane;
    let summary = lane.semantic_summary();
    assert_eq!(
        (
            lane.shed_calls_disclosed(),
            lane.events_ring_loss_disclosed(),
            summary.unrouted_returns,
            summary.events_lost
        ),
        (0, 9, 0, 9),
        "the disclosed ring delta counts exactly once on the resume"
    );
    assert_eq!(
        (
            lane.length_stash_loss_disclosed(),
            summary.length_insert_failures,
            summary.length_stash_mismatches
        ),
        ((3, 1), 3, 1),
        "the disclosed stash delta counts exactly once on the resume"
    );
    // Each rise stages one named gap on the resume; the finish's own
    // later publications publish the staged rows, so each surfaces
    // exactly once, never stuck staged and never doubled.
    let coordinator = &scene.scene.real.scene.coordinator;
    for (subject, reason) in [
        (
            "native capture events lost",
            "the EVENTS ring was full; the kernel refused records \
             before the drain could read them \
             (kernel reserve failures; exact count in events_lost)",
        ),
        (
            "key sizes lost some lengths",
            "the length stash dropped retention (a full map or a \
             stale row; exact counts in the semantic capture summary)",
        ),
    ] {
        let gaps: Vec<_> = coordinator
            .registry()
            .gaps()
            .iter()
            .zip(coordinator.registry().gap_repeats().iter())
            .filter(|(gap, _)| gap.subject == subject)
            .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
            .collect();
        assert_eq!(gaps.len(), 1, "one {subject} gap surfaces: {gaps:?}");
        assert_eq!(
            gaps[0],
            (reason.to_string(), 1),
            "a single {subject} rise surfaces once"
        );
    }
    let staged: Vec<_> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| {
            subject == "native capture events lost" || subject == "key sizes lost some lengths"
        })
        .collect();
    assert_eq!(staged.len(), 0, "no loss gap is stuck staged: {staged:?}");
    // A finished lane refuses further polls: no second receipt, no
    // further lookups, no repeated gaps.
    for _ in 0..3 {
        assert!(
            scene.poll_finish(1).is_err(),
            "no second publication past the finish receipt"
        );
    }
    assert_eq!(
        (ring_polls.get(), stash_insert_polls.get()),
        (stash_mismatch_polls.get(), stash_mismatch_polls.get()),
        "no lookup repeats past completion"
    );
    let coordinator = &scene.scene.real.scene.coordinator;
    let gaps: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| {
            gap.subject == "native capture events lost"
                || gap.subject == "key sizes lost some lengths"
        })
        .collect();
    assert_eq!(gaps.len(), 2, "no gap repeats past completion: {gaps:?}");
}

/// Plain and machine polls share one ring-loss baseline on one
/// lane: a rise on either side discloses exactly once, and a flat
/// read on either side discloses nothing, in either order.
#[test]
fn plain_and_machine_polls_share_one_ring_loss_baseline() {
    let mut scene = MachineScene::new(1);
    scene.native.fail_births = true;
    let h0 = scene.scene.real.h0.clone();
    scene
        .scene
        .real
        .lane
        .install_test_io(Box::new(PublishRingLossStub {
            inner: h0,
            ring_loss: std::collections::VecDeque::from([4, 10, 10, 10]),
        }));
    let pid = std::process::id();
    for (seq, name) in (1u64..).zip([
        "C_CreateObject",
        "C_SignInit",
        "C_SignUpdate",
        "C_SignFinal",
    ]) {
        scene.scene.push(pid, 0, name, seq);
    }
    // The machine publish discloses the first rise (4).
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("interleave-machine-first", None);
    // A plain production commit discloses the second rise (4 -> 10).
    {
        let real = &mut scene.scene.real;
        let (lane, scene) = (&mut real.lane, &mut real.scene);
        scene
            .coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .expect("the interleaved plain commit publishes");
    }
    // A second machine publish finds the counter flat (autonomous:
    // the first demand is consumed, like the absence twins).
    for (seq, name) in (5u64..).zip([
        "C_CreateObject",
        "C_SignInit",
        "C_SignUpdate",
        "C_SignFinal",
    ]) {
        scene.scene.push(pid, 0, name, seq);
    }
    scene.published_labeled("interleave-machine-second", None);
    // One more plain commit publishes the coalesced gap row.
    {
        let real = &mut scene.scene.real;
        let (lane, scene) = (&mut real.lane, &mut real.scene);
        scene
            .coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .expect("the trailing plain commit publishes");
    }
    let lane = &scene.scene.real.lane;
    let summary = lane.semantic_summary();
    assert_eq!(
        (
            lane.shed_calls_disclosed(),
            lane.events_ring_loss_disclosed(),
            summary.unrouted_returns,
            summary.events_lost
        ),
        (0, 10, 0, 10),
        "interleaved rises disclose exactly once across poll sites"
    );
    let coordinator = &scene.scene.real.scene.coordinator;
    let gaps: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .zip(coordinator.registry().gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == "native capture events lost")
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect();
    assert_eq!(gaps.len(), 1, "rises coalesce onto one gap row: {gaps:?}");
    assert_eq!(gaps[0].1, 2, "two rises surface twice: {gaps:?}");
}

// Pre-grant linked-quantum extension: on a linked lane with no grant
// yet, a quantum stays open while a journaled START is in flight or
// its H0 records are only count-only setup calls, within wall-time,
// table and capacity bounds. Stop, failure and unlinked lanes close
// exactly as before.

/// One provider with a setup call and a modeled lifecycle call.
fn pregrant_scene() -> MachineScene {
    MachineScene::with_initial_files_and_functions(
        1,
        &[0],
        &["C_GetFunctionList", "C_Initialize"],
        true,
    )
}

/// Stage one completed call as a bare H0 record, with no journal row.
fn push_ordinary_payload(scene: &mut MachineScene, pid: u32, name: &str, sequence: u64) {
    use crate::events::record_bytes;
    use p11scope_ebpf_common::object_journal::{JournalRecord, decode_journal_record};
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let rows = publish_object_descriptors();
    let (_, end) = scene.scene.encoded(pid, 0, name, sequence);
    let payload = match decode_journal_record(&end, &rows) {
        Some(JournalRecord::End(end)) => end.payload_base(),
        other => panic!("{name} END decodes, got {other:?}"),
    };
    scene
        .scene
        .drain
        .source_mut()
        .push_record(record_bytes(&payload));
}

/// Stage one journaled START now; the caller holds the END bytes for
/// a later poll.
fn push_begin(scene: &mut MachineScene, pid: u32, name: &str, sequence: u64) -> [u8; 632] {
    let (begin, end) = scene.scene.encoded(pid, 0, name, sequence);
    scene.scene.drain.source_mut().push_record(begin.to_vec());
    end
}

/// Publish one empty requested quantum, leaving the demand
/// published: later quanta collect unrequested, like live traffic
/// quanta after the commit's first.
fn publish_empty_first_quantum(scene: &mut MachineScene) {
    scene.machine.begin_commit(true).unwrap();
    scene.published();
}

/// Drive until the machine leaves Collecting or 64 polls pass.
/// The first poll runs even from Idle, so a fresh quantum starts.
fn drive_collecting_quiescent(scene: &mut MachineScene) -> &'static str {
    for _ in 0..64 {
        scene.service(1).expect("quiescent service succeeds");
        if phase_of(scene) != "Collecting" {
            break;
        }
    }
    phase_of(scene)
}

/// Drive until the machine leaves Collecting; true when it closes
/// within the bound. The first poll runs even from Idle.
fn drive_until_closed(scene: &mut MachineScene, polls: usize) -> bool {
    for _ in 0..polls {
        scene.service(1).expect("close poll succeeds");
        if phase_of(scene) != "Collecting" {
            return true;
        }
    }
    false
}

/// The one staged admission, cloned before the machine consumes it.
fn cloned_only_admission(
    scene: &mut MachineScene,
) -> crate::discovery::caller_registry::instance_input::AdmittedInstanceCall {
    let coordinator = &mut scene.scene.real.scene.coordinator;
    let (prepared, _) = coordinator
        .prepared_joint_parts()
        .expect("a prepared batch stages");
    assert_eq!(
        prepared.admissions().count(),
        1,
        "exactly the modeled call admits"
    );
    prepared.admissions().next().expect("modeled call").clone()
}

/// Re-run the admission's key bind read-only in effect: success is a
/// no-op on an already-bound key, and refusal mutates nothing.
fn bind_probe_outcome(
    scene: &mut MachineScene,
    input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
) -> Result<
    crate::semantics_objects::journal::JournalDomainProof,
    crate::semantics_objects::journal::AttestationRefusal,
> {
    scene
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .bind_admitted_key(input)
}

/// A skewed END joins the quantum its START opened: the in-flight
/// START holds the pre-grant quantum, one quantum holds both rows,
/// the bind mints the grant, Births runs, the lane latches, and the
/// image stays untainted.
#[test]
fn joint_pregrant_skewed_end_joins_one_quantum() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    // Model the pre-birth unlatched world (production starts
    // unlatched; test registries default latched), so the later
    // latch assertion proves the birth path latched.
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_journal_linked(false);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "the in-flight START holds the pre-grant quantum open"
    );
    let held = raw_identity_of(&scene).expect("a held raw");
    scene
        .scene
        .drain
        .source_mut()
        .push_record(init_end.to_vec());
    assert_eq!(reach_any(&mut scene, &["BindingKeys"]), "BindingKeys");
    let input = cloned_only_admission(&mut scene);
    assert!(
        raw_identity_of(&scene) == Some(held),
        "one quantum holds both rows"
    );
    assert_eq!(reach_any(&mut scene, &["Births"]), "Births");
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the bind mints the grant"
    );
    scene.published();
    assert!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .journal_linked(),
        "the birth path latches the linked lane"
    );
    assert!(
        bind_probe_outcome(&mut scene, &input).is_ok(),
        "the image stays untainted"
    );
}

/// The linked grant path (grant minted, the pre-grant flag off)
/// stages no D1 row: staging discloses nothing, the modeled call
/// reduces S1 exactly, and the grant mints. Linked producers; the
/// real unlinked ordinary capture is pinned separately below.
#[test]
fn joint_pregrant_linked_grant_path_stages_without_disclosure() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_journal_linked(false);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "the in-flight START holds the pre-grant quantum open"
    );
    scene
        .scene
        .drain
        .source_mut()
        .push_record(init_end.to_vec());
    assert_eq!(reach_any(&mut scene, &["BindingKeys"]), "BindingKeys");
    assert_eq!(reach_any(&mut scene, &["Births"]), "Births");
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the bind mints the grant, so staging runs with the flag off"
    );
    scene.published();
    let coordinator = &scene.scene.real.scene.coordinator;
    let disclosed: Vec<String> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
        .map(|gap| gap.reason.clone())
        .collect();
    assert!(
        disclosed.is_empty(),
        "the birth path discloses nothing: {disclosed:?}"
    );
    let api_total: u64 = crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(
        &scene.scene.real.scene,
    )
    .iter()
    .filter_map(|row| row.0)
    .sum();
    assert_eq!(api_total, 1, "the modeled call still reduces S1");
}

/// Count-only setup records hold the pre-grant quantum across idle
/// polls until modeled work arrives, then one quantum binds it.
#[test]
fn joint_pregrant_count_only_prefix_holds_for_late_begin() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "count-only setup records hold the pre-grant quantum open"
    );
    let held = raw_identity_of(&scene).expect("a held raw");
    for _ in 0..8 {
        scene.service(1).expect("idle poll succeeds");
    }
    assert_eq!(
        phase_of(&scene),
        "Collecting",
        "the pause extends, never closes"
    );
    assert!(
        raw_identity_of(&scene) == Some(held),
        "the pause keeps one quantum"
    );
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    scene
        .scene
        .drain
        .source_mut()
        .push_record(init_end.to_vec());
    assert_eq!(reach_any(&mut scene, &["BindingKeys"]), "BindingKeys");
    let input = cloned_only_admission(&mut scene);
    assert!(
        raw_identity_of(&scene) == Some(held),
        "one quantum holds the late call"
    );
    assert_eq!(reach_any(&mut scene, &["Births"]), "Births");
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the late bind mints the grant"
    );
    scene.published();
    assert!(
        bind_probe_outcome(&mut scene, &input).is_ok(),
        "the image stays untainted"
    );
}

/// The wall-time bound closes an extended quantum. Ruling O6-2b
/// (superseding the O6-2 permanence): the open START is counted, named
/// loss (`joint_pregrant_nonadmission_history_loss calls=1`), no D1
/// refusal stages, S1 still reduces, and the next bind mints the
/// grant: the image re-enters Joint above the disposal's fence.
#[test]
fn joint_pregrant_timeout_closes_and_discloses_tainted_birth() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "the START holds first"
    );
    scene.machine.pose_pregrant_close_timeout_for_test(true);
    assert!(
        drive_until_closed(&mut scene, 64),
        "the expired bound closes the extended quantum"
    );
    scene.published();
    scene
        .scene
        .drain
        .source_mut()
        .push_record(init_end.to_vec());
    assert_eq!(reach_any(&mut scene, &["BindingKeys"]), "BindingKeys");
    let _input = cloned_only_admission(&mut scene);
    scene.published();
    // Ruling O6-2b: the disposal quarantined the image only up to its
    // fence, so the next admission binds and mints the grant.
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the image recovers: the next bind mints the grant"
    );
    assert_pregrant_loss_disclosed(&scene.scene.real.scene, 1);
    // The init-time latch with the producers' value. The machine twin
    // cannot run the live init path, so it replicates the latch input
    // exactly; the privileged twin pins the production call site.
    let linked = scene.scene.producers.journal_linked();
    assert!(linked, "the twin runs linked producers");
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_journal_linked(linked);
    let registry = scene.scene.real.scene.coordinator.registry();
    let observations = registry.joint_observations(registry.published_revision());
    assert_eq!(observations.reason, "bootstrap_unavailable");
    let api_total: u64 = crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(
        &scene.scene.real.scene,
    )
    .iter()
    .filter_map(|row| row.0)
    .sum();
    assert_eq!(api_total, 1, "the modeled call still reduces S1");
}

/// The real 2 s timeout, without the pose seam: an open START holds
/// the quantum, then a backdated first-poll stamp trips the actual
/// wall-time comparison — the quantum closes, its open START is
/// counted, named loss (ruling O6-2b), S1 still reduces, and the next
/// bind mints the grant. Kills a clock-comparison mutant the posed
/// twin cannot see.
#[test]
fn joint_pregrant_real_timeout_closes_and_taints() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "the START holds first"
    );
    // Exactly the bound (PREGRANT_CLOSE_TIMEOUT): the comparison is
    // `elapsed >= bound`, so the backdated stamp trips it on the
    // next poll through the real clock.
    scene.machine.set_pregrant_first_poll_for_test(Some(
        std::time::Instant::now() - std::time::Duration::from_secs(2),
    ));
    assert!(
        drive_until_closed(&mut scene, 64),
        "the expired bound closes the extended quantum"
    );
    scene.published();
    scene
        .scene
        .drain
        .source_mut()
        .push_record(init_end.to_vec());
    assert_eq!(reach_any(&mut scene, &["BindingKeys"]), "BindingKeys");
    let _input = cloned_only_admission(&mut scene);
    scene.published();
    // Ruling O6-2b: the disposal quarantined the image only up to its
    // fence, so the next admission binds and mints the grant.
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the image recovers: the next bind mints the grant"
    );
    assert_pregrant_loss_disclosed(&scene.scene.real.scene, 1);
    let linked = scene.scene.producers.journal_linked();
    assert!(linked, "the twin runs linked producers");
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_journal_linked(linked);
    let registry = scene.scene.real.scene.coordinator.registry();
    let observations = registry.joint_observations(registry.published_revision());
    assert_eq!(observations.reason, "bootstrap_unavailable");
    let api_total: u64 = crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(
        &scene.scene.real.scene,
    )
    .iter()
    .filter_map(|row| row.0)
    .sum();
    assert_eq!(api_total, 1, "the modeled call still reduces S1");
}

/// Close-reason counter (F4): it names each pre-grant linked
/// close. The timeout flow closes twice: the empty first quantum by
/// request, the held quantum by timeout; nothing else counts, and
/// the counts change no decision.
#[test]
fn joint_pregrant_close_reasons_counted() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let _init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "the START holds first"
    );
    scene.machine.pose_pregrant_close_timeout_for_test(true);
    assert!(
        drive_until_closed(&mut scene, 64),
        "the expired bound closes the extended quantum"
    );
    let counts = scene.machine.pregrant_close_counts_for_test();
    assert_eq!(
        counts.request, 1,
        "the empty first quantum closes by request"
    );
    assert_eq!(counts.timeout, 1, "the held quantum closes by timeout");
    assert_eq!(counts.raw_capacity, 0, "no RAW close");
    assert_eq!(counts.max_pending, 0, "no MAX_PENDING close");
    assert_eq!(counts.q, 0, "no Q close");
    assert_eq!(counts.custody, 0, "no custody close");
    assert_eq!(counts.begin_table, 0, "no table close");
    assert_eq!(counts.no_hold, 0, "no idle close");
}

/// One running hook drains a saturated count-only cursor past its
/// H0 close: with the production running-hook budget the 1,100-row
/// backlog leaves Collecting in a single service call instead of
/// fragmenting cycles across hooks (each fragment leaves the EVENTS
/// ring undrained; a ring-full dirties the birth marker and ends key
/// attribution for the run). The count-only rows hold the pre-grant
/// quantum open without BEGIN-table pressure; the H0 bound closes it.
#[test]
fn running_hook_budget_drains_saturated_quantum_in_one_hook() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    for seq in 1..=1100u64 {
        push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", seq);
    }
    let outcome = scene.service(crate::inventory::RUNNING_HOOK_ACTIONS);
    assert_eq!(
        outcome,
        Ok(crate::inventory_semantics::JointServiceProgress::Published),
        "one running hook completes the saturated quantum cycle"
    );
    assert_ne!(
        phase_of(&scene),
        "Collecting",
        "one running hook advances the saturated quantum past collection"
    );
}

/// F4: a pre-grant admission whose caller has a pending exit stages
/// no D1 gap — the custody conversion wins, so the input stages
/// exactly the custody refusal and reduces no S1. Same timeout setup
/// as the timeout twin; under ruling O6-2b its open START is counted
/// loss whose fenced quarantine would lift, so the refused probe is
/// posed with a permanent taint from another cause.
#[test]
fn joint_pregrant_custody_refused_input_stages_no_d1_gap() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "the START holds first"
    );
    scene.machine.pose_pregrant_close_timeout_for_test(true);
    assert!(
        drive_until_closed(&mut scene, 64),
        "the expired bound closes the extended quantum"
    );
    scene.published();
    scene
        .scene
        .drain
        .source_mut()
        .push_record(init_end.to_vec());
    assert_eq!(reach_any(&mut scene, &["BindingKeys"]), "BindingKeys");
    let input = cloned_only_admission(&mut scene);
    // Ruling O6-2b: the timeout disposal's quarantine is fenced and
    // would lift for this bind, so the F4 premise (a refused probe the
    // peek would disclose) is posed with a permanent taint from another
    // cause, through the production taint route.
    let (_, image, _, _) = input.journal_binding();
    assert!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .taint_lifts_at_fence_for_test((image.task_cookie, image.exec_id)),
        "the pre-grant disposal alone never refuses the bind"
    );
    scene
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .adapter_mut()
        .taint_image_for_test((image.task_cookie, image.exec_id));
    assert!(
        bind_probe_outcome(&mut scene, &input).is_err(),
        "the permanently tainted image's peek would disclose"
    );
    // The exit lands after admission but before staging — the F4
    // conjunction: the staged input is Ok, the probe refuses, and the
    // staging conversion turns custody at the same time.
    let caller = scene
        .scene
        .real
        .scene
        .coordinator
        .adapter()
        .live_id(pid)
        .expect("an admitted caller");
    scene
        .scene
        .real
        .scene
        .coordinator
        .adapter_mut()
        .mark_leader_exit_pending(caller, Some(0));
    scene.published();
    assert!(
        scene.machine.retained_drain_grant_for_test().is_none(),
        "the tainted bind mints no grant"
    );
    let coordinator = &scene.scene.real.scene.coordinator;
    let d1: Vec<&str> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
        .map(|gap| gap.reason.as_str())
        .collect();
    assert!(
        d1.is_empty(),
        "a custody-refused input stages no D1 gap: {d1:?}"
    );
    // The quantum-1 setup staging also refuses with Slot (pre-existing,
    // unasserted in the timeout twin too); the F4 shape is the custody
    // reason appearing exactly once, with no D1 companion.
    let custody: Vec<&str> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "semantic input refused" && gap.reason == "custody")
        .map(|gap| gap.reason.as_str())
        .collect();
    assert_eq!(
        custody,
        vec!["custody"],
        "exactly one custody refusal stages"
    );
    let api_total: u64 = crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(
        &scene.scene.real.scene,
    )
    .iter()
    .filter_map(|row| row.0)
    .sum();
    assert_eq!(api_total, 0, "the refused call reduces no S1");
}

/// The H0 pending cap closes an extending quantum at the bound: the
/// open START holds below it, and the close lands exactly on it.
#[test]
fn joint_pregrant_pending_capacity_closes_during_extension() {
    use crate::discovery::instances::MAX_PENDING;
    use crate::events::record_bytes;
    use p11scope_ebpf_common::object_journal::{JournalRecord, decode_journal_record};
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let mut scene = pregrant_scene();
    let pid = std::process::id();
    let rows = publish_object_descriptors();
    let (_, end) = scene.scene.encoded(pid, 0, "C_GetFunctionList", 1);
    let payload = match decode_journal_record(&end, &rows) {
        Some(JournalRecord::End(end)) => end.payload_base(),
        other => panic!("setup END decodes, got {other:?}"),
    };
    let bytes = record_bytes(&payload);
    publish_empty_first_quantum(&mut scene);
    scene.scene.drain.source_mut().bound = 4_096;
    let _init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    for chunk in 0..5 {
        for _ in 0..200 {
            scene.scene.drain.source_mut().push_record(bytes.clone());
        }
        scene.service(100_000).expect("chunk collects");
        assert_eq!(
            phase_of(&scene),
            "Collecting",
            "chunk {chunk} extends below the bound"
        );
    }
    for _ in 0..24 {
        scene.scene.drain.source_mut().push_record(bytes.clone());
    }
    assert!(
        drive_until_closed(&mut scene, 256),
        "the pending cap closes the extended quantum"
    );
    let raw = scene
        .machine
        .retained_raw_for_test()
        .expect("a retained raw");
    assert_eq!(
        raw.pending_h0_records(),
        MAX_PENDING,
        "the close lands exactly on the bound"
    );
    assert!(
        raw.has_open_affecting_start(),
        "the START was open: the bound closed, not idleness"
    );
}
