
/// Keymeta Task 7 terminal cut (spec §17.4): stop-time
/// per-quantum evidence rows never crowd the terminal
/// aggregates out of the stop-time headroom — the backlog cut
/// and the run totals keep their reserved slots under a
/// saturated stop-time gap phase.
#[test]
fn saturated_stop_time_gap_phase_keeps_the_info_aggregates() {
    use crate::discovery::caller_registry::{DEFAULT_MAX_GAPS, RegistryGap};
    let (mut native, _caller) = NativeScene::new();
    for n in 0..DEFAULT_MAX_GAPS + 10 {
        native.scene.coordinator.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native.scene.coordinator.registry.gaps_suppressed() > 0,
        "the flood saturates the generic log"
    );
    let domain = native.domain;
    let quantum = |delta: [u64; 6], loss: u64, terminal: bool| crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss,
        terminal,
        failure: None,
        evidence_delta: delta,
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: terminal,
    };
    native.scene.coordinator.enter_terminal_phase();
    // Twenty stop-time quanta with distinct per-cell deltas: 80
    // distinct per-quantum rows, past the 64-slot headroom.
    for n in 0..20u64 {
        let base = n * 4;
        native.stage(NativeBatch::Info(quantum(
            [base + 1, base + 2, base + 3, base + 4, 0, 0],
            0,
            false,
        )));
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    native.stage(NativeBatch::Info(quantum([0; 6], 5, true)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let info_gaps: Vec<&str> = gaps
        .iter()
        .filter(|gap| gap.subject.contains("provider info"))
        .map(|gap| gap.reason.as_str())
        .collect();
    assert!(
        info_gaps
            .iter()
            .any(|reason| reason.contains("info terminal backlog: 5 record(s) observed at cut")),
        "the saturated cut still reports its backlog: {info_gaps:?}"
    );
    for (total, cell) in [
        (780u64, "stash insert failure"),
        (800, "unmatched return"),
        (820, "nested overwrite"),
        (840, "stash mismatch"),
    ] {
        let expected = format!("info evidence run total: {total} {cell}(s)");
        assert!(
            info_gaps.iter().any(|reason| reason.contains(&expected)),
            "the saturated cut reports the run total ({expected}): {info_gaps:?}"
        );
    }
}

/// Keymeta Task 7 terminal cut (spec §17.4): stop-time gaps that
/// share the terminal headroom — a failure diagnostic beside
/// the capped per-quantum evidence detail — never crowd the
/// terminal INFO aggregates out: the backlog cut, every run
/// total and the deferred-fold row all retain.
#[test]
fn stop_time_failure_beside_saturated_detail_keeps_every_info_aggregate() {
    use crate::discovery::caller_registry::{DEFAULT_MAX_GAPS, RegistryGap};
    use crate::inventory_provider_info::InfoRecord;
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_TOKEN, INFO_LAYOUT_ILP32};
    let (mut native, caller) = NativeScene::new();
    for n in 0..DEFAULT_MAX_GAPS + 10 {
        native.scene.coordinator.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("flood-{n}"),
            reason: "x".into(),
            budget: None,
            units: None,
        });
    }
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native.scene.coordinator.registry.gaps_suppressed() > 0,
        "the flood saturates the generic log"
    );
    // One queued departed fold with a live row, for the deferred
    // disclosure at Finish.
    let endpoint = native.scene.delta.endpoints[0].id.0;
    let keys = native
        .scene
        .coordinator
        .admitted_modules_for_endpoint(crate::discovery::inventory_attach_set::EndpointId(endpoint))
        .expect("endpoint resolves");
    let module = native
        .scene
        .coordinator
        .registry
        .modules()
        .find(|record| record.key == keys[0])
        .map(|record| record.id)
        .expect("projected module");
    native.scene.coordinator.info.info_join.ingest(
        &InfoRecord {
            endpoint,
            kind: INFO_KIND_TOKEN,
            layout: INFO_LAYOUT_ILP32,
            host_tgid: 7,
            task_cookie: 41,
            exec_id: 1,
            slot: 3,
            mechanism: 0,
            status: 0,
            payload_len: 64,
            payload: [0u8; 120],
        },
        module,
        Some(caller),
        None,
    );
    native.scene.coordinator.info.info_join.enqueue_fold(caller);
    let domain = native.domain;
    let quantum = |delta: [u64; 6], loss: u64, terminal: bool| crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss,
        terminal,
        failure: None,
        evidence_delta: delta,
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: terminal,
    };
    native.scene.coordinator.enter_terminal_phase();
    for n in 0..20u64 {
        let base = n * 4;
        native.stage(NativeBatch::Info(quantum(
            [base + 1, base + 2, base + 3, base + 4, 0, 0],
            0,
            false,
        )));
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    // One stop-time failure diagnostic beside the capped detail.
    let mut failed = quantum([0; 6], 0, false);
    failed.evidence_error = Some("cells broke".into());
    native.stage(NativeBatch::Info(failed));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.stage(NativeBatch::Info(quantum([0; 6], 5, true)));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let info_gaps: Vec<&str> = gaps
        .iter()
        .filter(|gap| gap.subject.contains("provider info"))
        .map(|gap| gap.reason.as_str())
        .collect();
    assert!(
        info_gaps
            .iter()
            .any(|reason| reason.contains("info terminal backlog: 5 record(s) observed at cut")),
        "the cut still reports its backlog beside the failure: {info_gaps:?}"
    );
    for (total, cell) in [
        (780u64, "stash insert failure"),
        (800, "unmatched return"),
        (820, "nested overwrite"),
        (840, "stash mismatch"),
    ] {
        let expected = format!("info evidence run total: {total} {cell}(s)");
        assert!(
            info_gaps.iter().any(|reason| reason.contains(&expected)),
            "the cut reports the run total ({expected}) beside the failure: {info_gaps:?}"
        );
    }
    assert!(
        info_gaps
            .iter()
            .any(|reason| reason.contains("info departed fold deferred")),
        "the Finish discloses the queued fold beside the failure: {info_gaps:?}"
    );
}

/// Keymeta Task 7 presentation (spec §17.5): the rendered view
/// carries the join's module rows and the run-wide observations
/// section.
#[test]
fn present_fills_provider_observations_from_the_join() {
    use crate::inventory_provider_info::InfoRecord;
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_LP64,
    };
    let (mut native, caller) = NativeScene::new();
    let endpoint = native.scene.delta.endpoints[0].id.0;
    let keys = native
        .scene
        .coordinator
        .admitted_modules_for_endpoint(crate::discovery::inventory_attach_set::EndpointId(endpoint))
        .expect("endpoint resolves");
    assert_eq!(keys.len(), 1);
    let module = native
        .scene
        .coordinator
        .registry
        .modules()
        .find(|record| record.key == keys[0])
        .map(|record| record.id)
        .expect("projected module");
    let mut provider_payload = [0u8; 120];
    provider_payload[0..2].copy_from_slice(&[3, 1]);
    provider_payload[2..9].copy_from_slice(b"SoftHSM");
    provider_payload[9..34].fill(b' ');
    provider_payload[42..52].copy_from_slice(b"SoftHSM v2");
    provider_payload[52..74].fill(b' ');
    provider_payload[74..76].copy_from_slice(&[2, 6]);
    native.scene.coordinator.info.info_join.ingest(
        &InfoRecord {
            endpoint,
            kind: INFO_KIND_PROVIDER,
            layout: INFO_LAYOUT_LP64,
            host_tgid: 7,
            task_cookie: 41,
            exec_id: 1,
            slot: 0,
            mechanism: 0,
            status: 0,
            payload_len: 76,
            payload: provider_payload,
        },
        module,
        Some(caller),
        None,
    );
    native.scene.coordinator.info.info_join.ingest(
        &InfoRecord {
            endpoint,
            kind: INFO_KIND_TOKEN,
            layout: INFO_LAYOUT_LP64,
            host_tgid: 7,
            task_cookie: 41,
            exec_id: 1,
            slot: 3,
            mechanism: 0,
            status: 0,
            payload_len: 76,
            payload: [0u8; 120],
        },
        module,
        Some(caller),
        None,
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let view = crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "system",
        1,
        2,
        1,
    );
    let observations = view
        .provider_observations
        .as_ref()
        .expect("observations section renders");
    assert_eq!(observations.tokens.len(), 1);
    assert_eq!(observations.tokens[0].module, module);
    assert!(
        view.modules
            .iter()
            .any(|record| record.id == module && record.provider_info.is_some()),
        "module rows carry provider_info"
    );
}

/// Keymeta Task 7 attribution work (spec §17.5, INV-2): 256
/// no-match rows over a full 4096-instance registry probe once
/// each — attribution scales with the batch, never with the
/// instance population, and the distractors join nothing.
#[test]
fn info_attribution_scales_with_batch_not_registry() {
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use crate::discovery::caller_registry::{CallerId, ModuleKey};
    use crate::discovery::instances::InstanceId;
    use p11scope_ebpf_common::ImageIdentity;
    use p11scope_ebpf_common::inventory_info::INFO_KIND_TOKEN;
    let (mut native, _caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    // A full table of distractor instances on one unrelated
    // pair: no-match rows must not pay for them.
    let domain = crate::attach::capture::NativeDomainId::try_mint().expect("fresh domain");
    let module_key = ModuleKey::Known {
        identity: crate::discovery::identity::KernelFileIdentity::scripted(9, 9, 9),
        sha256: None,
    };
    native
        .scene
        .coordinator
        .registry
        .scripted_module_edge(module_key.clone(), CallerId(7));
    for router in 0..4096u64 {
        let key = InstanceKey::scripted(
            domain,
            ImageIdentity {
                task_cookie: 200 + router,
                exec_id: 1,
            },
            InstanceId::from_raw(router),
            module_key.clone(),
        );
        native
            .scene
            .coordinator
            .registry
            .note_instance(AdmittedInstance::scripted(key, CallerId(7)));
    }
    native.scene.coordinator.commit_batch(false).unwrap();
    let endpoint = native.scene.delta.endpoints[0].id.0;
    let records: Vec<[u8; 176]> = (0..256u64)
        .map(|slot| {
            info_record_bytes(
                INFO_KIND_TOKEN,
                &scripted_token_struct(),
                endpoint,
                41,
                1,
                slot,
                0,
            )
        })
        .collect();
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records,
        malformed: 0,
        produced: 256,
        consumed: 256,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coordinator.info.info_attribution_probes, 256,
        "256 rows probe once each over 4096 distractors"
    );
    let (_, observations) = native.scene.coordinator.provider_info_snapshot();
    assert_eq!(
        observations.tokens.len(),
        256,
        "every row still joins unattributed"
    );
}

/// Keymeta Task 7 pair probes (spec §17.5): each INFO row that
/// needs a lookup probes the pair map exactly once —
/// provider-only batches probe nothing.
#[test]
fn ingest_info_batch_probes_pairs_without_registry_scans() {
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
    let (mut native, _caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    let endpoint = native.scene.delta.endpoints[0].id.0;
    // Provider-only batch: no row needs a lookup, no build.
    let records = vec![info_record_bytes(
        INFO_KIND_PROVIDER,
        &scripted_provider_struct(),
        endpoint,
        41,
        1,
        0,
        0,
    )];
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records,
        malformed: 0,
        produced: 1,
        consumed: 1,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coordinator.info.info_attribution_probes, 0,
        "provider-only batches probe nothing"
    );
    // Each token row probes the pair map exactly once.
    let records = vec![
        info_record_bytes(
            INFO_KIND_TOKEN,
            &scripted_token_struct(),
            endpoint,
            41,
            1,
            3,
            0,
        ),
        info_record_bytes(
            INFO_KIND_TOKEN,
            &scripted_token_struct(),
            endpoint,
            41,
            1,
            4,
            0,
        ),
    ];
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records,
        malformed: 0,
        produced: 3,
        consumed: 3,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coordinator.info.info_attribution_probes, 2,
        "two token rows probe twice"
    );
}

/// An accepted empty-bundle return clears the stashed scan progress:
/// a sole hinted object that unmapped before the next pass leaves no
/// unfinished cursors, so the terminal shows no in-progress gap —
/// never the old stashed counts as a pending resume. While the worker
/// owns the bundle, the stash still serves the live gap (the in-flight
/// ownership positive below). Routed through the accepted-return
/// custody path with the coordinator-issued fence and root, so a
/// revert to the guarded stash call turns this RED.
#[test]
fn accepted_empty_bundle_return_clears_the_stashed_scan_progress() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    // One unfinished cursor, like a sole hinted object mid-scan.
    let file = std::fs::File::open("/bin/sh").unwrap();
    let key = crate::discovery::scan_pass::DecodeCursorKey {
        pid: 7,
        start_time: 9,
        file: crate::discovery::scan::InspectedFileKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 11,
            stamp: scopekit_identity::Stamp::joined(7, scopekit_identity::file::change::pin_of(&file).unwrap(), None),
        },
        exec: None,
    };
    let cursor = crate::discovery::scan_pass::DecodeCursor {
        fingerprint: Vec::new(),
        tables: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        interfaces: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_reprove_below: None,
        relocations_refused: false,
        anchors: None,
        cached_tables: Vec::new(),
        cached_interfaces: Vec::new(),
        unlinked: Vec::new(),
        targets: Vec::new(),
        complete: false,
        validated: false,
        seq: 0,
    };
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    assert!(budget.record_decode_cursor(key, cursor));
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    // The issue path stashes while the bundle leaves for the worker.
    let collect = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap();
    assert!(
        coordinator.live_scan_progress_gap().is_some(),
        "the stash serves the live gap while the worker owns the bundle"
    );
    let mut collection = collect();
    // Pose the empty-return shape a sole object's unmap produces:
    // drain what the live scene scanned (no unmap is performed).
    let _drained = collection.take_retained_file_facts();
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    assert!(
        coordinator.live_scan_progress_gap().is_none(),
        "an accepted empty return leaves no stale in-progress gap"
    );
}

/// One test decode cursor key for `pid`/`start_time` on object
/// `inode`.
fn departed_test_key(
    pid: u32,
    start_time: u64,
    inode: u64,
) -> crate::discovery::scan_pass::DecodeCursorKey {
    let file = std::fs::File::open("/bin/sh").unwrap();
    crate::discovery::scan_pass::DecodeCursorKey {
        pid,
        start_time,
        file: crate::discovery::scan::InspectedFileKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode,
            stamp: scopekit_identity::Stamp::joined(7, scopekit_identity::file::change::pin_of(&file).unwrap(), None),
        },
        exec: None,
    }
}

fn departed_test_cursor(complete: bool) -> crate::discovery::scan_pass::DecodeCursor {
    crate::discovery::scan_pass::DecodeCursor {
        fingerprint: Vec::new(),
        tables: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: u64::from(complete),
        },
        interfaces: crate::discovery::scan_pass::SweepFrontier {
            snapshot: 0,
            word: 0,
        },
        tables_reprove_below: None,
        relocations_refused: false,
        anchors: None,
        cached_tables: Vec::new(),
        cached_interfaces: Vec::new(),
        unlinked: Vec::new(),
        targets: Vec::new(),
        complete,
        validated: complete,
        seq: 0,
    }
}

/// A pid no process holds (above the kernel's pid ceiling), and a
/// live non-member generation (this test process).
// Above PID_MAX_LIMIT (4_194_304): no real process can hold it, so
// a busy host's own pids never collide with the fixture.
const DEPARTED_TEST_PID: u32 = 4_250_000;

fn carried_cursor_table(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pids: &[u32],
) -> Vec<(u32, u64, u64, bool)> {
    coordinator
        .cgroup_pass.cgroup_file_facts
        .decode_cursors_for_test()
        .into_iter()
        .filter(|(key, _)| pids.contains(&key.pid))
        .map(|(key, cursor)| (key.pid, key.start_time, key.file.inode, cursor.complete))
        .collect()
}

fn one_cgroup_pass(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    incomplete: bool,
) -> CgroupCompletion {
    let mut collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    if incomplete {
        collection.preparation_incomplete();
    }
    coordinator
        .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    coordinator.take_cgroup_completion().unwrap()
}

/// v0.7.2 I2: a member that exits mid-decode leaves an unfinished
/// cursor; after the next accepted pass whose complete walk no
/// longer sees its generation, the cursor is gone and the run names
/// the departed member's unfinished scan as one counted loss row —
/// an honest PARTIAL, since the departed member never converged —
/// with no live in-progress row left. The departed member's
/// completed cursor stays (it is done; reclamation already takes it
/// first), and so does nothing else. The progress stash is replaced
/// after the prune, so the converged bundle clears it: a reordered
/// stash would keep the stale live row. RED before the r1 fix: the
/// dead cursor kept the run in progress for good. RED before the r2
/// fix: no row named the unfinished scan.
#[test]
fn complete_walk_drops_a_departed_members_unfinished_cursor() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    assert!(budget.record_decode_cursor(
        departed_test_key(DEPARTED_TEST_PID, 9, 11),
        departed_test_cursor(false)
    ));
    assert!(budget.record_decode_cursor(
        departed_test_key(DEPARTED_TEST_PID, 9, 12),
        departed_test_cursor(true)
    ));
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    assert!(
        coordinator.live_scan_progress_gap().is_some(),
        "setup: in progress"
    );
    let completion = one_cgroup_pass(&mut coordinator, false);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]),
        vec![(DEPARTED_TEST_PID, 9, 12, true)],
        "the departed member's unfinished cursor is dropped, its completed one kept"
    );
    assert!(
        coordinator.cgroup_pass.cgroup_file_facts.bytes_match_entries_for_test(),
        "the retained byte counter releases the dropped cursor's bytes"
    );
    assert!(
        coordinator.live_scan_progress_gap().is_none(),
        "every live member converged: no live in-progress row"
    );
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != crate::discovery::scan_pass::SCAN_IN_PROGRESS_SUBJECT),
        "{:?}",
        presentation.gaps
    );
    let exited = presentation
        .gaps
        .iter()
        .find(|gap| gap.subject == MEMBER_EXITED_MID_SCAN_SUBJECT)
        .expect("the prune names the departed member's unfinished scan");
    assert_eq!(exited.caller, None);
    assert_eq!(exited.pid, Some(DEPARTED_TEST_PID));
    assert_eq!(
        exited.reason,
        member_exited_mid_scan_reason(DEPARTED_TEST_PID, 1, 2)
    );
    assert_eq!(presentation.gaps_suppressed, 0);
    assert_eq!(
        presentation.budgets.refusals(),
        0,
        "no hidden loss: nothing refused or suppressed beside the named rows"
    );
}

/// v0.7.2 I2, incomplete-walk leg: absence from a walk that did not
/// complete proves nothing, so only a metered generation proof
/// drops: a dead generation's unfinished cursor drops, a live
/// non-member generation's unfinished cursor (this test process)
/// stays. The dropped generation names its unfinished scan as one
/// counted loss row. Twin of the complete-walk leg.
#[test]
fn incomplete_walk_drops_only_proven_dead_unfinished_cursors() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let me = std::process::id();
    let my_start = crate::process::process_start_time(me).unwrap();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    assert!(budget.record_decode_cursor(
        departed_test_key(DEPARTED_TEST_PID, 9, 11),
        departed_test_cursor(false)
    ));
    assert!(budget.record_decode_cursor(
        departed_test_key(me, my_start, 11),
        departed_test_cursor(false)
    ));
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let completion = one_cgroup_pass(&mut coordinator, true);
    assert_ne!(
        completion.outcome,
        ScopedCollectionOutcome::Complete,
        "setup: incomplete"
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID, me]),
        vec![(me, my_start, 11, false)],
        "the proven-dead generation drops; the live one stays"
    );
    assert!(
        coordinator.cgroup_pass.cgroup_file_facts.bytes_match_entries_for_test(),
        "the retained byte counter releases the dropped cursor's bytes"
    );
    assert!(
        coordinator.live_scan_progress_gap().is_some(),
        "the live unfinished cursor still names its progress"
    );
    let presentation =
        crate::inventory_present::Presentation::capture(&coordinator, "cgroup", 0, 1, 1);
    let exited = presentation
        .gaps
        .iter()
        .find(|gap| gap.subject == MEMBER_EXITED_MID_SCAN_SUBJECT)
        .expect("the prune names the proven-dead generation's unfinished scan");
    assert_eq!(exited.pid, Some(DEPARTED_TEST_PID));
    assert_eq!(
        exited.reason,
        member_exited_mid_scan_reason(DEPARTED_TEST_PID, 0, 1)
    );
}

/// v0.7.2 B2 mechanism, Complete arm: a refused prune charge
/// leaves the collection's outcome untouched (drained to zero, so
/// no charge can succeed) and keeps every cursor for the next pass.
/// RED before the fix: the refused charge latched WorkLimit.
#[test]
fn refused_prune_charge_leaves_a_complete_collection_complete() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let _ = one_cgroup_pass(&mut coordinator, false);
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    assert!(budget.record_decode_cursor(
        departed_test_key(DEPARTED_TEST_PID, 9, 11),
        departed_test_cursor(false)
    ));
    assert!(budget.record_decode_cursor(
        departed_test_key(DEPARTED_TEST_PID, 9, 12),
        departed_test_cursor(true)
    ));
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let mut collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    assert_eq!(collection.outcome(), ScopedCollectionOutcome::Complete);
    let work = collection.work();
    let left = work.remaining_work_for_test();
    assert!(work.charge(left), "setup: drain to zero");
    assert_eq!(work.remaining_work_for_test(), 0);
    // Mimic apply's handoff: the prune runs on the returned bundle.
    coordinator.cgroup_pass.cgroup_file_facts = collection.take_retained_file_facts();
    coordinator.drop_departed_decode_generations(&collection, &work);
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Complete,
        "the refused prune latches no stop"
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]),
        vec![
            (DEPARTED_TEST_PID, 9, 11, false),
            (DEPARTED_TEST_PID, 9, 12, true)
        ],
        "the refused prune keeps every cursor for the next pass"
    );
}

/// v0.7.2 B2 mechanism, Incomplete arm: refused probe and prune
/// charges leave the collection's own stop untouched and keep every
/// cursor. RED before the fix: the refused probe charge latched
/// WorkLimit over the pass's own stop. Since r3 the prune charge
/// comes first and refuses here; the refused-proof leg is
/// `refused_proof_after_a_paid_incomplete_prune_drops_nothing`.
#[test]
fn refused_probe_charge_keeps_an_incomplete_collections_witness() {
    let (_dir, _child, mut coordinator) = cgroup_provider_scene();
    let _ = one_cgroup_pass(&mut coordinator, false);
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default()
        .with_retained_file_facts(crate::discovery::scan::RetainedFileFacts::default());
    assert!(budget.record_decode_cursor(
        departed_test_key(DEPARTED_TEST_PID, 9, 11),
        departed_test_cursor(false)
    ));
    coordinator.cgroup_pass.cgroup_file_facts = budget.take_retained_file_facts();
    let mut collection = coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    collection.preparation_incomplete();
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::ScanIncomplete
        )
    );
    let work = collection.work();
    let left = work.remaining_work_for_test();
    assert!(work.charge(left), "setup: drain to zero");
    // Mimic apply's handoff: the prune runs on the returned bundle.
    coordinator.cgroup_pass.cgroup_file_facts = collection.take_retained_file_facts();
    coordinator.drop_departed_decode_generations(&collection, &work);
    assert_eq!(
        collection.outcome(),
        ScopedCollectionOutcome::Incomplete(
            crate::inspect_system::inventory_cgroup::ScopedCollectionGap::ScanIncomplete
        ),
        "refused probes latch no stop over the pass's own"
    );
    assert_eq!(
        carried_cursor_table(&coordinator, &[DEPARTED_TEST_PID]),
        vec![(DEPARTED_TEST_PID, 9, 11, false)],
        "the refused prune keeps every cursor for the next pass"
    );
}
