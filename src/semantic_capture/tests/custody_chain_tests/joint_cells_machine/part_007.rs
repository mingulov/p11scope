
/// A 4,096-row quantum closes with four thousand open STARTs: the setup
/// record keeps the no-H0 hold out of the way, so only a capacity
/// bound can close it. The wire bound (4,096 rows) coincides with the
/// BEGIN table (4,096) and the setup row consumes the wire budget
/// first, so the wire closes the quantum with 4,095 invocations while
/// the table stays one short of full — the close reason and the short
/// table pin that binding order.
#[test]
fn joint_pregrant_wire_capacity_closes_during_extension() {
    use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    scene.scene.drain.source_mut().bound = 8_192;
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    for (chunk, threads) in [
        1..=400,
        401..=800,
        801..=1200,
        1201..=1600,
        1601..=2000,
        2001..=2400,
        2401..=2800,
        2801..=3200,
    ]
    .into_iter()
    .enumerate()
    {
        for thread in threads {
            let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
            scene.scene.drain.source_mut().push_record(begin.to_vec());
        }
        scene.service(100_000).expect("chunk collects");
        assert_eq!(
            phase_of(&scene),
            "Collecting",
            "chunk {chunk} extends below the wire bound"
        );
        hold_pregrant_wall_time(&mut scene);
    }
    // The drain pulls incrementally, like production ring polls: two
    // more 400-wide chunks extend below the bound, then the final 96
    // push past it — the wire bound closes the quantum.
    for (chunk, threads) in [3201..=3600, 3601..=4000].into_iter().enumerate() {
        for thread in threads {
            let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
            scene.scene.drain.source_mut().push_record(begin.to_vec());
        }
        scene.service(100_000).expect("chunk collects");
        assert_eq!(
            phase_of(&scene),
            "Collecting",
            "chunk {} extends below the wire bound",
            chunk + 8
        );
        hold_pregrant_wall_time(&mut scene);
    }
    for thread in 4001..=4_096 {
        let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
        scene.scene.drain.source_mut().push_record(begin.to_vec());
    }
    for _ in 0..512 {
        hold_pregrant_wall_time(&mut scene);
        scene.service(1).expect("close poll succeeds");
        if phase_of(&scene) != "Collecting" {
            break;
        }
    }
    assert_ne!(
        phase_of(&scene),
        "Collecting",
        "the full wire budget closes despite open STARTs"
    );
    let raw = scene
        .machine
        .retained_raw_for_test()
        .expect("a retained raw");
    assert!(
        !raw.resource_refused_for_test(),
        "no START was refused: the wire stopped the pulls"
    );
    assert_eq!(
        raw.invocations_for_test(),
        4_095,
        "the setup row plus 4,095 STARTs fill the 4,096 wire budget"
    );
    assert!(
        !raw.begin_table_full_or_refused(),
        "the table stays one short: the wire bound first"
    );
    assert!(
        raw.has_open_affecting_start(),
        "STARTs were open: the bound closed, not idleness"
    );
    assert_eq!(
        scene.scene.drain.source_mut().pending_records(),
        1,
        "the last START waits on the wire for the next quantum"
    );
    let counts = scene.machine.pregrant_close_counts_for_test();
    assert_eq!(
        counts.request, 1,
        "the empty first quantum closes by request"
    );
    assert_eq!(
        counts.raw_capacity, 1,
        "the full quantum closes on the wire bound"
    );
    assert_eq!(counts.timeout, 0, "no timeout close");
    assert_eq!(counts.max_pending, 0, "no MAX_PENDING close");
    assert_eq!(counts.q, 0, "no Q close");
    assert_eq!(counts.custody, 0, "no custody close");
    assert_eq!(counts.begin_table, 0, "no table close");
    assert_eq!(counts.no_hold, 0, "no idle close");
}

/// One reservation the ledger already holds outside the quantum (a
/// live key association) leaves room for 1,023 STARTs. A
/// thousand-START backlog then closes the quantum at that room: the
/// last START waits on the wire for the next quantum instead of being
/// refused for want of a reservation.
#[test]
fn joint_pregrant_ledger_room_closes_before_refusing_a_begin() {
    use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    scene
        .scene
        .real
        .scene
        .coordinator
        .joint_capture_mut()
        .ledger_mut()
        .mint_keyassoc(0)
        .expect("one held association");
    scene.scene.drain.source_mut().bound = 8_192;
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    for (chunk, threads) in [
        1..=400,
        401..=800,
        801..=1200,
        1201..=1600,
        1601..=2000,
        2001..=2400,
        2401..=2800,
        2801..=3200,
    ]
    .into_iter()
    .enumerate()
    {
        for thread in threads {
            let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
            scene.scene.drain.source_mut().push_record(begin.to_vec());
        }
        scene.service(100_000).expect("chunk collects");
        assert_eq!(
            phase_of(&scene),
            "Collecting",
            "chunk {chunk} extends below the ledger's room"
        );
        hold_pregrant_wall_time(&mut scene);
    }
    // The drain pulls incrementally, like production ring polls: two
    // more 400-wide chunks extend below the room, then the final 96
    // fill it — the room closes the quantum before refusing a begin.
    for (chunk, threads) in [3201..=3600, 3601..=4000].into_iter().enumerate() {
        for thread in threads {
            let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
            scene.scene.drain.source_mut().push_record(begin.to_vec());
        }
        scene.service(100_000).expect("chunk collects");
        assert_eq!(
            phase_of(&scene),
            "Collecting",
            "chunk {} extends below the ledger's room",
            chunk + 9
        );
        hold_pregrant_wall_time(&mut scene);
    }
    for thread in 4001..=4_096 {
        let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
        scene.scene.drain.source_mut().push_record(begin.to_vec());
    }
    for _ in 0..512 {
        hold_pregrant_wall_time(&mut scene);
        scene.service(1).expect("close poll succeeds");
        if phase_of(&scene) != "Collecting" {
            break;
        }
    }
    assert_ne!(
        phase_of(&scene),
        "Collecting",
        "the ledger's room closes the quantum"
    );
    let raw = scene
        .machine
        .retained_raw_for_test()
        .expect("a retained raw");
    assert!(
        !raw.resource_refused_for_test(),
        "no START was refused for want of a reservation"
    );
    assert_eq!(
        raw.invocations_for_test(),
        4_095,
        "the quantum took exactly the ledger's room"
    );
    assert_eq!(
        scene.scene.drain.source_mut().pending_records(),
        1,
        "the last START waits on the wire for the next quantum"
    );
}

/// Hold ledger reservations outside any quantum (live key
/// associations) until exactly `room` entries stay free.
fn fill_ledger_to_room(scene: &mut MachineScene, room: usize) {
    loop {
        let free = scene
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .reservation_room();
        if free <= room {
            assert_eq!(free, room, "the ledger leaves exactly the wanted room");
            return;
        }
        scene
            .scene
            .real
            .scene
            .coordinator
            .joint_capture_mut()
            .ledger_mut()
            .mint_keyassoc(0)
            .expect("a held association");
    }
}

fn ledger_gaps(scene: &MachineScene) -> Vec<(String, String)> {
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

/// After the grant, reservations carried from earlier quanta leave room
/// for five STARTs. The quantum's first slice reads exactly that room,
/// so no START is refused for want of a reservation (no history loss is
/// disclosed); the rest wait on the wire for a later quantum.
#[test]
fn joint_postgrant_carried_reservations_bound_the_first_slice() {
    use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
    let mut scene = primed_scene(1);
    fill_ledger_to_room(&mut scene, 5);
    scene.scene.drain.source_mut().bound = 4_096;
    for thread in 1..=10 {
        let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
        scene.scene.drain.source_mut().push_record(begin.to_vec());
    }
    scene.service(100_000).expect("the first quantum collects");
    assert_eq!(
        scene.scene.drain.source_mut().pending_records(),
        5,
        "the first slice took exactly the ledger's room"
    );
    let gaps = ledger_gaps(&scene);
    assert!(
        !gaps
            .iter()
            .any(|(_, reason)| reason == "joint_seal_resource_unavailable_history_loss"),
        "no START was refused for want of a reservation: {gaps:?}"
    );
}

/// A ledger already full at quantum start still reads one record, so a
/// requested poll stays real; that START is refused and its loss is
/// disclosed under the named history-loss gap.
#[test]
fn joint_postgrant_full_ledger_at_quantum_start_discloses_history_loss() {
    use crate::semantics_objects::journal::tests::{begin_bytes, function_id};
    let mut scene = primed_scene(1);
    fill_ledger_to_room(&mut scene, 0);
    scene.scene.drain.source_mut().bound = 4_096;
    for thread in 1..=2 {
        let begin = begin_bytes(thread, 1, function_id("C_SignInit"), 0);
        scene.scene.drain.source_mut().push_record(begin.to_vec());
    }
    scene.service(100_000).expect("the first quantum collects");
    assert_eq!(
        scene.scene.drain.source_mut().pending_records(),
        1,
        "a full ledger still reads exactly one record"
    );
    let named = (
        "Joint key operations unavailable; retained S1".to_string(),
        "joint_seal_resource_unavailable_history_loss".to_string(),
    );
    for _ in 0..64 {
        if ledger_gaps(&scene).contains(&named) {
            break;
        }
        let _ = scene.service(1);
    }
    let gaps = ledger_gaps(&scene);
    assert!(
        gaps.contains(&named),
        "the refused START is a named history loss: {gaps:?}"
    );
}

/// A refused record closes an extending quantum: the open START and
/// the count-only record would hold, but the refusal wins.
#[test]
fn joint_pregrant_refused_record_closes_during_extension() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let _init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    let (dup_begin, _) = scene.scene.encoded(pid, 0, "C_GetFunctionList", 3);
    scene
        .scene
        .drain
        .source_mut()
        .push_record(dup_begin.to_vec());
    scene
        .scene
        .drain
        .source_mut()
        .push_record(dup_begin.to_vec());
    assert!(
        drive_until_closed(&mut scene, 64),
        "the refused record closes despite the open START"
    );
    let raw = scene
        .machine
        .retained_raw_for_test()
        .expect("a retained raw");
    assert!(raw.begin_table_full_or_refused(), "the refusal latched");
    assert!(
        raw.has_open_affecting_start(),
        "the START was open: the bound closed it"
    );
}

/// A failed collection never extends: the quantum closes on
/// today's unlocalized path — published S1-only with the adapter
/// invalidated, never tainted.
#[test]
fn joint_pregrant_failed_collection_closes_without_extension() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let _init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    scene.scene.drain.source_mut().push_record(vec![0x5A; 100]);
    assert!(
        drive_until_closed(&mut scene, 64),
        "a failed collection never extends"
    );
    scene.published();
    assert!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invalidated_for_test(),
        "the failed quantum takes today's unlocalized path: invalidated, never tainted"
    );
}

/// Stop overrides the extension at once, and the finish still
/// publishes within its bound.
#[test]
fn joint_pregrant_stop_closes_and_finishes_bounded() {
    let mut scene = pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    let _init_end = push_begin(&mut scene, pid, "C_Initialize", 1);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "the open START extends first"
    );
    scene.enable_finish_fixture(Vec::new());
    scene.begin_finish().expect("stop begins the finish");
    for _ in 0..8 {
        scene.poll_finish(1).expect("stop poll succeeds");
    }
    assert_ne!(
        phase_of(&scene),
        "Collecting",
        "stop overrides the extension at once"
    );
    for _ in 0..512 {
        if matches!(scene.poll_finish(1), Ok(JointCommitProgress::Published(_))) {
            return;
        }
    }
    panic!("the finish publishes within its bound");
}

/// An unlinked pre-grant scene with the O0 init replicated:
/// production `initialize_joint` latches the producers' linkage and,
/// unlinked, discloses the one lane row (the privileged T9 pins that
/// call site). The machine twin cannot run the live init path, so it
/// replicates both calls exactly.
fn unlinked_pregrant_scene() -> MachineScene {
    let mut scene = MachineScene::with_initial_files_and_functions(
        1,
        &[0],
        &["C_GetFunctionList", "C_Initialize"],
        true,
    );
    {
        let events = scene
            .scene
            .drain
            .consumption_cut()
            .unwrap()
            .events()
            .clone();
        scene.scene.producers = crate::attach::SessionDrainProducers::test_pair_unlinked(
            scene.scene.real.lane.domain(),
            events,
        );
        let reserve = scene
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        scene.machine =
            crate::inventory_semantics::LiveJointMachine::new(&scene.scene.producers, &reserve)
                .unwrap();
    }
    assert!(
        !scene.scene.producers.journal_linked(),
        "the twin runs unlinked producers"
    );
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .note_journal_linked(false);
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .disclose_joint_journal_unavailable_once();
    scene
}

/// An unlinked lane never extends: the skewed quantum closes at
/// once with the same boundary, mints no grant, and keeps the
/// unlinked label.
#[test]
fn joint_pregrant_unlinked_lane_closes_without_extension() {
    let mut scene = unlinked_pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let _init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert!(
        drive_until_closed(&mut scene, 64),
        "an unlinked lane never extends"
    );
    assert_eq!(
        scene.machine.diagnostic_snapshot_for_test().2,
        Some((2, 1)),
        "the boundary is unchanged: two wire rows, one H0 record"
    );
    scene.published();
    assert!(
        scene.machine.retained_drain_grant_for_test().is_none(),
        "no grant mints"
    );
}

/// T8 (O6-6 F1), skewed order: an unlinked lane discloses once at
/// the lane, never per birth. The skewed quantum closes at once (no
/// extension) and its open START is counted loss (ruling O6-2b); the
/// recovered bind stages no D1 row — the lane keeps its single O0
/// `joint_journal_unavailable` row, S1 still reduces exactly, the
/// label reads unlinked, and the grant mints with no feed.
#[test]
fn joint_pregrant_unlinked_lane_discloses_with_s1_exact() {
    let mut scene = unlinked_pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 2);
    assert!(
        drive_until_closed(&mut scene, 64),
        "an unlinked lane never extends"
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
    // Ruling O6-2b: the open START is counted loss and the fenced
    // quarantine lifts, so the bind mints the grant exactly as on the
    // ordinary-capture twin; the Births guard installs no feed.
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the recovered bind mints the drain grant"
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        0,
        "the Births guard installs no feed on an unlinked lane"
    );
    assert_pregrant_loss_disclosed(&scene.scene.real.scene, 1);
    assert_unlinked_lane_disclosure(&scene.scene.real.scene);
}

/// T8, unskewed order: the BEGIN arrives before the setup CALL in
/// the first quantum, the END still later. Same unlinked shape: one
/// lane disclosure, no D1 row, S1 exact, unlinked label, no grant.
#[test]
fn joint_pregrant_unlinked_begin_first_discloses_once_with_s1_exact() {
    let mut scene = unlinked_pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    let init_end = push_begin(&mut scene, pid, "C_Initialize", 1);
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 2);
    assert!(
        drive_until_closed(&mut scene, 64),
        "an unlinked lane never extends"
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
    // Ruling O6-2b: the open START is counted loss and the fenced
    // quarantine lifts, so the bind mints the grant exactly as on the
    // ordinary-capture twin; the Births guard installs no feed.
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the recovered bind mints the drain grant"
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        0,
        "the Births guard installs no feed on an unlinked lane"
    );
    assert_pregrant_loss_disclosed(&scene.scene.real.scene, 1);
    assert_unlinked_lane_disclosure(&scene.scene.real.scene);
}

/// The real no-flag ordinary capture: unlinked producers with bare
/// CALL rows only (no journal BEGIN/END at all). The bind succeeds
/// on the untainted image so a drain grant mints, but the Births
/// guard installs no feed; the lane keeps one disclosure, stages no
/// D1 row, reduces S1 exactly, and reads the unlinked label.
#[test]
fn joint_pregrant_unlinked_ordinary_capture_discloses_once_with_s1_exact() {
    let mut scene = unlinked_pregrant_scene();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    push_ordinary_payload(&mut scene, pid, "C_Initialize", 2);
    assert!(
        drive_until_closed(&mut scene, 64),
        "an unlinked lane never extends"
    );
    scene.published();
    assert!(
        scene.machine.retained_drain_grant_for_test().is_some(),
        "the untainted bind mints the drain grant"
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        0,
        "the Births guard installs no feed on an unlinked lane"
    );
    assert_unlinked_lane_disclosure(&scene.scene.real.scene);
}

/// Ruling O6-2b: exactly one typed pre-grant loss row per disposed
/// image, with the exact open-call count. A birth that carries a
/// pre-fence call may additionally refuse its stale claim as
/// `ImageTainted` (previously masked as idle `NoAdmission`): that
/// names the stale proof, not the pre-grant loss, so the one exact
/// loss row still stands alone for the disposal.
fn assert_pregrant_loss_disclosed(
    scene: &crate::semantic_capture::tests::custody_chain_tests::CustodyScene,
    calls: u64,
) {
    let gaps = scene.coordinator.registry().gaps();
    let losses: Vec<(&str, &str)> = gaps
        .iter()
        .filter(|gap| gap.reason.starts_with("joint_pregrant_"))
        .map(|gap| (gap.subject.as_str(), gap.reason.as_str()))
        .collect();
    let expected = format!("joint_pregrant_nonadmission_history_loss calls={calls}");
    assert_eq!(
        losses,
        vec![(
            crate::inventory_present::JOINT_RETAINED_S1_SUBJECT,
            expected.as_str()
        )],
        "one typed loss row: exact subject, reason and count"
    );
    assert!(
        gaps.iter()
            .filter(|gap| gap.reason.starts_with("joint_birth_"))
            .all(|gap| gap.reason.starts_with("joint_birth_claim_ImageTainted")),
        "no birth refusal except the surfaced stale taint claim"
    );
}

/// The honest unlinked shape: exactly one caller-less
/// `joint_journal_unavailable` row (repeats counted), no
/// per-birth "Joint birth unavailable" row, the `journal_unavailable`
/// label, and S1 reduced exactly (the one modeled call).
fn assert_unlinked_lane_disclosure(
    scene: &crate::semantic_capture::tests::custody_chain_tests::CustodyScene,
) {
    let coordinator = &scene.coordinator;
    let d1: Vec<&str> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "Joint birth unavailable; retained S1")
        .map(|gap| gap.reason.as_str())
        .collect();
    assert!(
        d1.is_empty(),
        "an unlinked lane stages no per-birth D1 row: {d1:?}"
    );
    let lane_rows: u64 = coordinator
        .registry()
        .gaps()
        .iter()
        .zip(coordinator.registry().gap_repeats().iter())
        .filter(|(gap, _)| gap.caller.is_none() && gap.reason == "joint_journal_unavailable")
        .map(|(_, repeats)| *repeats)
        .sum();
    assert_eq!(lane_rows, 1, "exactly one lane disclosure");
    let registry = coordinator.registry();
    let observations = registry.joint_observations(registry.published_revision());
    assert_eq!(observations.reason, "journal_unavailable");
    let api_total: u64 =
        crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(scene)
            .iter()
            .filter_map(|row| row.0)
            .sum();
    assert_eq!(api_total, 1, "the modeled call still reduces S1");
}

/// A real client's count-only setup calls (`C_GetFunctionList`,
/// `C_GetSlotList`: ordinary H0 calls on COUNT_ONLY slots, never
/// journaled) precede its modeled work in the first linked quantum.
/// Conversion refuses them because they carry no semantic facts, but
/// the journal proves them irrelevant to object proof, so H3 disposes
/// their positions: the first seal certifies, the feed stays Joint and
/// the section populates. A shed barrier here voided the first live
/// linked `--system` seal as H3Loss and left a silent `authority_lost`.
#[test]
fn joint_machine_count_only_setup_calls_seal_populated() {
    use crate::key_operation_projection::ObsStatus;
    use crate::semantics_objects::journal::JournalGap;

    let mut scene = MachineScene::with_initial_files_and_functions(
        1,
        &[0],
        &["C_GetFunctionList", "C_GetSlotList", "C_SignInit"],
        true,
    );
    let pid = std::process::id();
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    push_ordinary_payload(&mut scene, pid, "C_GetSlotList", 2);
    scene.scene.push(pid, 0, "C_SignInit", 3);
    scene.scene.push(pid, 0, "C_SignInit", 4);
    scene.machine.begin_commit(true).unwrap();
    assert_eq!(reach_any(&mut scene, &["Audited"]), "Audited");
    let audit = scene
        .machine
        .diagnostic_audit_for_test()
        .map(|(gap, h3, _, floor, _)| (gap, h3, floor));
    assert!(
        !matches!(
            audit,
            Some((Some(JournalGap::H3Loss), _, _)) | Some((_, "StagedLoss", _))
        ),
        "count-only setup calls are disposed, never an H3 loss barrier: {audit:?}"
    );
    scene.published_labeled("count-only-setup", None);
    let registry = scene.scene.real.scene.coordinator.registry();
    let observations = registry.joint_observations(registry.published_revision());
    assert_eq!(
        (
            registry.joint_feeds(),
            observations.status,
            observations.reason
        ),
        (1, ObsStatus::Populated, "none"),
        "the first seal certifies across the setup calls: audit {audit:?}"
    );
}

/// A real client's first linked quantum carries calls whose words the
/// return probe enriches: `C_Initialize`, `C_CloseAllSessions` and
/// `C_Finalize` (absent session word 0 at entry, `SESSION_NONE` at
/// return), `C_OpenSession` (the returned
/// handle), `C_GenerateKeyPair` and `C_SignInit` (`MECH_NONE` at entry,
/// the mechanism VALUE read at return). The scene's BEGINs carry the
/// production entry-time words while the END and the H0 admission
/// carry the return values. Each admission claim must still name its
/// own staged BEGIN: the seal certifies and the section populates.
/// Exact claim/BEGIN equality left all four Unclaimed and held the
/// first live linked `--system --key-operations` seal on
/// `BoundNotReady` until the finish bound, with zero rows.
#[test]
fn joint_machine_return_enriched_calls_seal_populated() {
    use crate::key_operation_projection::ObsStatus;
    use crate::semantics_objects::journal::JournalGap;

    let functions = [
        "C_Initialize",
        "C_OpenSession",
        "C_GenerateKeyPair",
        "C_SignInit",
        "C_CloseAllSessions",
        "C_Finalize",
    ];
    let mut scene = MachineScene::with_initial_files_and_functions(1, &[0], &functions, true);
    let pid = std::process::id();
    for (sequence, name) in functions.iter().enumerate() {
        scene.scene.push(pid, 0, name, sequence as u64 + 1);
    }
    scene.machine.begin_commit(true).unwrap();
    assert_eq!(reach_any(&mut scene, &["Audited"]), "Audited");
    let mut gaps = Vec::new();
    let mut phases = std::collections::BTreeSet::new();
    let mut published = false;
    for _ in 0..512 {
        phases.insert(phase_of(&scene));
        if let Some((Some(gap), ..)) = scene.machine.diagnostic_audit_for_test() {
            gaps.push(gap);
        }
        if matches!(
            scene.service(1).expect("seal service succeeds"),
            crate::inventory_semantics::JointServiceProgress::Published
        ) {
            published = true;
            break;
        }
    }
    gaps.dedup();
    assert!(
        !gaps.contains(&JournalGap::BoundNotReady),
        "every enriched BEGIN is attributed to its own claim: gaps {gaps:?} phases {phases:?}"
    );
    assert!(
        published,
        "the first seal publishes: gaps {gaps:?} phases {phases:?} audit {:?}",
        scene.machine.diagnostic_audit_for_test()
    );
    let registry = scene.scene.real.scene.coordinator.registry();
    let observations = registry.joint_observations(registry.published_revision());
    assert_eq!(
        (
            registry.joint_feeds(),
            observations.status,
            observations.reason
        ),
        (1, ObsStatus::Populated, "none"),
        "the first seal certifies across the return-enriched calls"
    );
}

/// Drive one begun commit until it publishes, through the machine and
/// the commit poll, with a finite bound.
fn publish_followup(scene: &mut MachineScene, label: &str) {
    use crate::inventory_semantics::JointServiceProgress;
    for _ in 0..600 {
        if matches!(
            scene.service(1024).unwrap(),
            JointServiceProgress::Published
        ) {
            return;
        }
        if matches!(
            scene.poll_commit(1024).unwrap(),
            JointCommitProgress::Published(_)
        ) {
            return;
        }
    }
    panic!(
        "{label}: the follow-up never published; snapshot={:?} audit={:?}",
        scene.machine.diagnostic_snapshot_for_test(),
        scene.machine.diagnostic_audit_for_test(),
    );
}
