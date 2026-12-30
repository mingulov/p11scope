
/// MECHANICAL: every settled aggregate kind (unrouted ×2 keys,
/// exhaustion, demoted ×2 modules, INFO lane) accumulates
/// across passes with no mid-run rows; one settle disclosure
/// retains one immutable row per entry; replaying the real
/// event stream reproduces the final snapshot's gap array
/// byte-equal (same rows, same order, same repeats). The
/// demoted triggers are real counted installs and the
/// exhaustion filings go through the real pool path; unrouted
/// filings use the real record API (drain-to-staging edges
/// have their own twins).
#[test]
fn settled_aggregates_replay_byte_equal_to_the_snapshot() {
    use crate::discovery::caller_registry::DEMOTED_COUNT_PLACED;
    use crate::inventory::{
        EventLogState, StreamState, emit_pass_events, finish_output, render_json,
    };
    use crate::inventory_events::EventWriter;
    use crate::inventory_output::WriterStdout;
    use crate::inventory_present::Presentation;
    let (mut native, caller) = NativeScene::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    // Mappings for the demoted triggers (the scene's own
    // adapter-resolved caller, fresh keys, admitted).
    let key_a = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 9101), Some("sha9101".into()));
    let key_b = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 9102), Some("sha9102".into()));
    for (key, path) in [(&key_a, "/lib/ma.so"), (&key_b, "/lib/mb.so")] {
        native.scene.coordinator.registry_mut().note_mapping(
            caller,
            50,
            ModuleInfo {
                path: path.into(),
                key: key.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("mountinfo".into()),
                admission: crate::discovery::caller_registry::AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(3),
                admission_reasons: Vec::new(),
            },
            100,
        );
    }
    native.scene.coordinator.commit_batch(false).unwrap();
    // Two passes of accumulation across every kind (the demoted
    // installs file once: after the first demotion the edge
    // base covers the same reads).
    for pass in [1u64, 2] {
        let coordinator = &mut native.scene.coordinator;
        coordinator.note_extend_receipt(
            &ExtendReceipt {
                info_lane_unavailable: pass + 1,
                info_lane_reason: (pass == 1).then(|| {
                    "provider-info program p11_info_return failed to load: injected".into()
                }),
                ..ExtendReceipt::default()
            },
            ReceiptKind::Pass,
        );
        coordinator.leader_exit.holder_pool.reset();
        assert!(coordinator.leader_exit.holder_pool.try_charge(60_000));
        assert!(
            !coordinator
                .leader_exit.holder_pool
                .try_charge(5_000 + pass as usize * 1_000)
        );
        coordinator.record_holder_pool_exhaustion();
        coordinator.registry_mut().record_aggregated_unrouted(
            "semantic calls unrouted".into(),
            4 + pass,
            vec![("NoFile".into(), 4 + pass)],
            0,
        );
        if pass == 2 {
            coordinator.registry_mut().record_aggregated_unrouted(
                "semantic calls unrouted from other callers".into(),
                3,
                vec![("foreign".into(), 3)],
                2,
            );
        }
        if pass == 1 {
            coordinator
                .registry_mut()
                .note_counted_use(None, caller, &key_a, 5, 110, 120, 3);
            coordinator
                .registry_mut()
                .note_counted_use(None, caller, &key_b, 9, 150, 160, 2);
        }
        coordinator.commit_batch(false).unwrap();
        let report = PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let presentation = Presentation::capture(&native.scene.coordinator, "pid", 0, pass, pass);
        emit_pass_events(&mut writer, &mut state, &report, &presentation, pass).unwrap();
        // Nothing settled retains mid-run: sheds are pending
        // (proven nonzero) but no aggregate row is retained yet.
        assert!(
            native
                .scene
                .coordinator
                .registry()
                .unrouted_pending_entries_for_test()
                > 0,
            "silence is meaningful only with pending sheds"
        );
        for gap in native.scene.coordinator.registry().gaps() {
            assert!(
                gap.subject != "provider info"
                    && gap.subject != "holder scan pool exhausted"
                    && !gap.subject.starts_with("semantic calls unrouted")
                    && gap.subject != DEMOTED_COUNT_PLACED,
                "mid-run aggregate row: {gap:?}"
            );
        }
    }
    // Finish alone discloses nothing; the shared finish
    // function (what every terminal tail calls) emits the rows.
    // Then the real terminal path: flush, then `ended`.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let last = Presentation::capture(&native.scene.coordinator, "pid", 0, 3, 3);
    let mut sink = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(Some(writer)),
            &mut state,
            &last,
            false,
            true,
            &mut WriterStdout(&mut sink),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document = render_json(&native.scene.coordinator, "pid", 0, 3, 3);
    let snapshot = document["gaps"].as_array().unwrap();
    // Per-kind content: exact reasons, payloads, repeats.
    let by_subject = |subject: &str| -> Vec<&serde_json::Value> {
        snapshot
            .iter()
            .filter(|gap| gap["subject"] == subject)
            .collect()
    };
    let unrouted = by_subject("semantic calls unrouted");
    assert_eq!(unrouted.len(), 1, "{snapshot:?}");
    assert_eq!(
        unrouted[0]["reason"], "11 calls shed without a route (NoFile=11) with 0 bindings",
        "summed drains: {}",
        unrouted[0]["reason"]
    );
    let other = by_subject("semantic calls unrouted from other callers");
    assert_eq!(other.len(), 1, "{snapshot:?}");
    assert_eq!(
        other[0]["reason"],
        "3 calls shed without a route (foreign=3) from callers other than the 2 bound callers",
        "second key: {}",
        other[0]["reason"]
    );
    let exhausted = by_subject("holder scan pool exhausted");
    assert_eq!(exhausted.len(), 1, "{snapshot:?}");
    assert!(
        exhausted[0]["reason"]
            .as_str()
            .unwrap()
            .contains("2 scans deferred")
    );
    assert_eq!(exhausted[0]["budget"]["requested"].as_u64(), Some(67_000));
    let demoted = by_subject(DEMOTED_COUNT_PLACED);
    assert_eq!(demoted.len(), 2, "{snapshot:?}");
    for marker in &demoted {
        assert!(
            marker["reason"].as_str().unwrap().contains("(1 placement)"),
            "one placement each: {}",
            marker["reason"]
        );
    }
    let lane: Vec<&serde_json::Value> = snapshot
        .iter()
        .filter(|gap| {
            gap["subject"] == "provider info"
                && gap["reason"]
                    .as_str()
                    .unwrap()
                    .contains("kept usage entries only")
        })
        .collect();
    assert_eq!(lane.len(), 1, "{snapshot:?}");
    assert!(
        lane[0]["reason"]
            .as_str()
            .unwrap()
            .contains("5 info endpoint(s)")
    );
    for row in snapshot {
        assert_eq!(row["repeats"], 1, "repeats stay 1: {row}");
    }
    // Fixed disclosure order: byte-equal replay alone would also
    // pass with a nondeterministic accumulator map, so pin the
    // exact retained sequence — unrouted keys in key order, the
    // exhaustion condition, demoted modules in key order, the
    // INFO lane last.
    let registry = native.scene.coordinator.registry();
    let ma = registry.module_id_for(&key_a).map(|id| id.0).unwrap();
    let mb = registry.module_id_for(&key_b).map(|id| id.0).unwrap();
    let settled: Vec<(String, Option<u32>)> = registry
        .gaps()
        .iter()
        .filter(|gap| {
            matches!(
                gap.subject.as_str(),
                "semantic calls unrouted"
                    | "semantic calls unrouted from other callers"
                    | "holder scan pool exhausted"
                    | DEMOTED_COUNT_PLACED
                    | "provider info"
            )
        })
        .map(|gap| (gap.subject.clone(), gap.module.map(|id| id.0)))
        .collect();
    assert_eq!(
        settled,
        vec![
            ("semantic calls unrouted".to_string(), None),
            (
                "semantic calls unrouted from other callers".to_string(),
                None
            ),
            ("holder scan pool exhausted".to_string(), None),
            (DEMOTED_COUNT_PLACED.to_string(), Some(ma)),
            (DEMOTED_COUNT_PLACED.to_string(), Some(mb)),
            ("provider info".to_string(), None),
        ],
        "the settle disclosure order is fixed"
    );
    assert!(ma < mb, "mapping order keys the demoted order");
    // Replay the whole stream; every gap row must match exactly.
    let mut replayed: Vec<serde_json::Value> = Vec::new();
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        match line["kind"].as_str().unwrap() {
            "gap_recorded" => {
                let mut gap = line["event"].clone();
                assert!(gap.get("repeats").is_none(), "identity only: {gap}");
                assert_eq!(gap["index"], replayed.len(), "ordinal index");
                gap.as_object_mut().unwrap().remove("index");
                gap["repeats"] = 1.into();
                replayed.push(gap);
            }
            "gap_repeated" => {
                let index = line["event"]["index"].as_u64().unwrap() as usize;
                replayed[index]["repeats"] = line["event"]["repeats"].clone();
            }
            _ => {}
        }
    }
    assert_eq!(replayed, *snapshot, "stream replay == snapshot");
}

/// Keymeta Task 7 attach-side gaps (spec §17.4): absorb outcomes
/// forward the named counted `info_aliased_endpoint` gap into
/// the join.
#[test]
fn record_absorbed_forwards_info_aliased_endpoints() {
    let mut scene = CaptureScene::new(2);
    scene.coordinator.record_absorbed(AbsorbOutcome {
        info_aliased: 3,
        ..AbsorbOutcome::default()
    });
    let (_, observations) = scene.coordinator.info.info_join.snapshot();
    assert_eq!(observations.gaps.aliased, 3);
}

/// Keymeta Task 7 revocation (spec §17.4): absorb outcomes carry
/// revoked endpoints into the ingest drop set and the pending
/// capture delta (which `has_pending_targets` reports even with
/// no fresh endpoints), while the alias gap counts once.
#[test]
fn record_absorbed_forwards_info_revoked_endpoints() {
    let mut scene = CaptureScene::new(2);
    scene.coordinator.record_absorbed(AbsorbOutcome {
        info_aliased: 1,
        info_revoked: vec![EndpointId(3)],
        ..AbsorbOutcome::default()
    });
    assert!(scene.coordinator.info.info_revoked.contains(&3));
    assert_eq!(
        scene.coordinator.scan_pass.pending_targets.info_revoked,
        vec![EndpointId(3)]
    );
    assert!(scene.coordinator.has_pending_targets());
    let (_, observations) = scene.coordinator.info.info_join.snapshot();
    assert_eq!(observations.gaps.aliased, 1);
}

/// Keymeta Task 7 revocation (spec §17.4): rows from revoked
/// endpoints reject at ingest — provider, token and mechanism
/// rows alike publish nothing — without counting a second alias
/// gap per row.
#[test]
fn ingest_info_batch_rejects_rows_from_revoked_endpoints() {
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
    let (mut native, _caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    let endpoint = native.scene.delta.endpoints[0].id.0;
    native.scene.coordinator.info.info_revoked.insert(endpoint);
    let records = vec![
        info_record_bytes(
            INFO_KIND_PROVIDER,
            &scripted_provider_struct(),
            endpoint,
            41,
            1,
            0,
            0,
        ),
        info_record_bytes(
            INFO_KIND_TOKEN,
            &scripted_token_struct(),
            endpoint,
            41,
            1,
            3,
            0,
        ),
    ];
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records,
        malformed: 0,
        produced: 2,
        consumed: 2,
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
    let (providers, observations) = native.scene.coordinator.info.info_join.snapshot();
    assert!(providers.is_empty(), "revoked provider rows reject");
    assert!(observations.tokens.is_empty(), "revoked token rows reject");
    assert_eq!(
        observations.gaps.aliased, 0,
        "rejected rows count no second alias gap"
    );
}

/// Keymeta Task 7 revocation boundary (spec §17.4):
/// fixed-frame validation runs before the revoked-endpoint
/// rejection — a malformed frame from a revoked endpoint counts
/// malformed exactly like any other, while no revoked row ever
/// reaches semantic parsing, the join or publication.
#[test]
fn malformed_frame_from_a_revoked_endpoint_counts_malformed() {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_TOKEN;
    let (mut native, _caller) = NativeScene::new();
    let endpoint = native.scene.delta.endpoints[0].id.0;
    native.scene.coordinator.info.info_revoked.insert(endpoint);
    let mut frame = info_record_bytes(
        INFO_KIND_TOKEN,
        &scripted_token_struct(),
        endpoint,
        41,
        1,
        3,
        0,
    );
    frame[4] = 0xFF;
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: vec![frame],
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
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter()
            .any(|gap| gap.subject.contains("provider info")
                && gap.reason.contains("failed validation")),
        "a malformed revoked frame counts malformed: {gaps:?}"
    );
    let (_, observations) = native.scene.coordinator.info.info_join.snapshot();
    assert!(
        observations.tokens.is_empty(),
        "no revoked row reaches the join"
    );
}

/// Keymeta Task 7 revocation (spec §17.4): failed INFO_KIND
/// revocation writes reach the operator with their count — the
/// stale cell keeps authorizing probe reads until the retry
/// lands.
#[test]
fn note_extend_receipt_reports_info_revoke_failures() {
    let mut scene = CaptureScene::new(2);
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            info_revoke_failed: 2,
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    scene.coordinator.commit_batch(false).unwrap();
    let gaps = scene.coordinator.registry.gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info revocation failed for 2 endpoint(s)")),
        "revocation failures note a gap: {gaps:?}"
    );
}

/// Keymeta Task 7 fold call sites (spec §17.5): retiring a caller
/// folds its info rows into the run-wide departed counts.
#[test]
fn fold_caller_retires_its_info_rows() {
    use crate::inventory_provider_info::InfoRecord;
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_TOKEN, INFO_LAYOUT_ILP32};
    let (mut native, caller) = NativeScene::new();
    let record = InfoRecord {
        endpoint: 0,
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
    };
    // No witness staged: resolve the module straight from the
    // attach set for this fold-only scene.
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
    native
        .scene
        .coordinator
        .info.info_join
        .ingest(&record, module, Some(caller), None);
    let caller_record = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .unwrap()
        .clone();
    native.scene.coordinator.fold_caller_rendered_state(
        caller,
        &caller_record,
        None,
        None,
        None,
        200,
    );
    // The retire queues the fold; one bounded step retires the
    // single row (as `retire_rendered_callers` drives per call).
    assert!(
        !native
            .scene
            .coordinator
            .info.info_join
            .fold_step(crate::inventory_provider_info::INFO_FOLD_ROWS_PER_CALL),
        "one row folds in one step"
    );
    let (_, observations) = native.scene.coordinator.info.info_join.snapshot();
    assert!(observations.tokens.is_empty(), "folded rows retire");
    assert_eq!(observations.gaps.tokens_departed, 1);
}

/// Keymeta Task 7 departed fold (spec §17.5): a caller queued by
/// the final pass reads departed in the very next snapshot — a
/// stop right after retirement cannot publish its rows as live,
/// even though no fold slice ran for them yet.
#[test]
fn caller_queued_by_the_final_pass_reads_departed_before_any_fold_slice() {
    use crate::inventory_provider_info::InfoRecord;
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_TOKEN, INFO_LAYOUT_ILP32};
    let (mut native, _live) = NativeScene::new();
    native.scene.source.spawn(8, 800);
    let caller = native
        .scene
        .coordinator
        .adapter
        .admit(
            8,
            crate::discovery::caller_registry::ImageAuthority::ScanPinned,
            100,
        )
        .unwrap();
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
    native
        .scene
        .coordinator
        .adapter
        .exec_transition_scoped(caller, 200);
    native.scene.coordinator.note_rendered_callers(&[caller]);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1,
        "the final pass retires the proven-exited row"
    );
    let (_, observations) = native.scene.coordinator.provider_info_snapshot();
    assert!(
        observations.tokens.is_empty(),
        "a queued caller's rows read departed before any fold slice: {:?}",
        observations
            .tokens
            .iter()
            .map(|row| (row.caller, row.slot))
            .collect::<Vec<_>>()
    );
}

/// Keymeta Task 7 departed fold (spec §17.5): a stop with folds
/// still queued reports them instead of silently understating
/// the departed counts — the deferred rows stay out of the live
/// projection and the cut names them.
#[test]
fn stop_with_queued_folds_reports_the_deferred_fold() {
    use crate::inventory_provider_info::InfoRecord;
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_TOKEN, INFO_LAYOUT_ILP32};
    let (mut native, _live) = NativeScene::new();
    native.scene.source.spawn(8, 800);
    let caller = native
        .scene
        .coordinator
        .adapter
        .admit(
            8,
            crate::discovery::caller_registry::ImageAuthority::ScanPinned,
            100,
        )
        .unwrap();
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
    native
        .scene
        .coordinator
        .adapter
        .exec_transition_scoped(caller, 200);
    native.scene.coordinator.note_rendered_callers(&[caller]);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        1,
        "the final pass retires the proven-exited row"
    );
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject == "provider info"
            && gap.reason.contains("info departed fold deferred")),
        "the stop reports the queued fold instead of an understated count: {:?}",
        gaps.iter()
            .filter(|gap| gap.subject == "provider info")
            .map(|gap| gap.reason.as_str())
            .collect::<Vec<_>>()
    );
    let (_, observations) = native.scene.coordinator.provider_info_snapshot();
    assert!(
        observations.tokens.is_empty(),
        "deferred rows stay out of the live projection"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): an unsettled stop
/// still discloses its INFO outcome — the run totals over
/// earlier and late evidence plus the INFO-specific unsettled
/// cut — instead of dropping both with the terminal mark.
#[test]
fn unsettled_finish_reports_evidence_totals_and_the_unsettled_cut() {
    let (mut native, _caller) = NativeScene::new();
    let domain = native.domain;
    let quantum = |delta: [u64; 6], loss: u64| crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss,
        terminal: false,
        failure: None,
        evidence_delta: delta,
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(quantum([2, 1, 0, 3, 0, 0], 0)));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.stage(NativeBatch::Info(quantum([5, 0, 1, 0, 0, 0], 7)));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let info_gaps: Vec<&str> = gaps
        .iter()
        .filter(|gap| gap.subject.contains("provider info"))
        .map(|gap| gap.reason.as_str())
        .collect();
    for (total, cell) in [
        (7u64, "stash insert failure"),
        (1, "unmatched return"),
        (1, "nested overwrite"),
        (3, "stash mismatch"),
    ] {
        let expected = format!("info evidence run total: {total} {cell}(s)");
        assert!(
            info_gaps.iter().any(|reason| reason.contains(&expected)),
            "the unsettled cut reports the run total ({expected}): {info_gaps:?}"
        );
    }
    assert!(
        info_gaps
            .iter()
            .any(|reason| reason.contains("retirement unsettled; backlog 7 observed")),
        "the unsettled cut carries its INFO-specific disclosure: {info_gaps:?}"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): an expired final
/// quantum never erases the run's INFO observation — an
/// evidence-only FULL run whose last quantum expired with no
/// fresh readings still reports its cut status, never silence.
#[test]
fn expired_final_quantum_keeps_the_evidence_only_cut_status() {
    let (mut native, _caller) = NativeScene::new();
    let domain = native.domain;
    // An earlier quantum observes one stash insert failure with
    // zero records produced or consumed.
    let observed = crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [1, 0, 0, 0, 0, 0],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(observed));
    native.scene.coordinator.commit_batch(false).unwrap();
    // The expired final quantum: no new evidence, no fresh
    // produced read, no records — but the run was observed.
    let expired = crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss: 0,
        terminal: true,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: false,
        produced_fresh: false,
        produced_error: None,
        retired: true,
    };
    native.stage(NativeBatch::Info(expired));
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
            .any(|reason| reason
                .contains("info terminal incomplete: drain bound or deadline reached")),
        "the expired cut keeps its status past the empty final quantum: {info_gaps:?}"
    );
    assert!(
        info_gaps
            .iter()
            .any(|reason| reason.contains("info evidence run total: 1 stash insert failure(s)")),
        "the run total survives the expired final quantum: {info_gaps:?}"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): a healthy settled
/// FULL cut — fresh produced reading, zero backlog, zero evidence
/// totals — stays quiet through Finish: the terminal batch already
/// classified it, so Finish never relabels it as unsettled.
#[test]
fn settled_full_zero_backlog_cut_stays_quiet_through_finish() {
    let (mut native, _caller) = NativeScene::new();
    let domain = native.domain;
    let settled = crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 5,
        consumed: 5,
        loss: 0,
        terminal: true,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: true,
    };
    native.stage(NativeBatch::Info(settled));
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
        info_gaps.is_empty(),
        "a healthy settled cut reports no INFO cut at all: {info_gaps:?}"
    );
}

/// Keymeta Task 7 terminal cut (spec §17.4): a quiet P0 run —
/// no INFO observation in any quantum — stays quiet through
/// the terminal cut: no cut row, no run totals.
#[test]
fn quiet_p0_run_stays_quiet_through_the_terminal_cut() {
    let (mut native, _caller) = NativeScene::new();
    let domain = native.domain;
    let quantum = |terminal: bool| crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss: 0,
        terminal,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: false,
        produced_error: None,
        retired: terminal,
    };
    native.stage(NativeBatch::Info(quantum(false)));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.stage(NativeBatch::Info(quantum(true)));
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
        info_gaps.is_empty(),
        "a quiet run reports no INFO cut at all: {info_gaps:?}"
    );
}
