
/// Keymeta Task 7 terminal cut (spec §17.4): a terminal reading
/// reports its observed backlog, never certified loss — exact
/// loss is unproven without producer quiescence (D3), which
/// Inventory FD retirement does not supply.
#[test]
fn ingest_info_batch_reports_terminal_backlog_never_certified_loss() {
    let (mut native, _caller) = NativeScene::new();
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: Vec::new(),
        malformed: 0,
        produced: 9,
        consumed: 7,
        loss: 2,
        terminal: true,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: true,
    };
    native.stage(NativeBatch::Info(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter()
            .all(|gap| { !(gap.subject.contains("provider info") && gap.reason.contains("lost")) }),
        "a terminal cut never certifies loss: {gaps:?}"
    );
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap.reason.contains("backlog: 2 record(s) observed at cut")),
        "a terminal cut reports its observed backlog: {gaps:?}"
    );
}

/// Keymeta Task 7 terminal cuts (spec §17.4): an incomplete
/// drain (bound, deadline or error), an unreadable final counter
/// and an unsettled retirement each report their own cut with
/// the observed backlog or counts — never certified loss. A P0
/// cut and a healthy retired cut stay quiet.
#[test]
fn ingest_info_batch_reports_terminal_cuts_honestly() {
    let cut = |complete: bool,
               fresh: bool,
               retired: bool,
               produced: u64,
               consumed: u64,
               failure: Option<String>,
               produced_error: Option<String>| {
        let (mut native, _caller) = NativeScene::new();
        let batch = crate::attach::capture::InfoBatch {
            domain: native.domain,
            records: Vec::new(),
            malformed: 0,
            produced,
            consumed,
            loss: produced.saturating_sub(consumed),
            terminal: true,
            failure,
            evidence_delta: [0; 6],
            evidence_error: None,
            complete,
            produced_fresh: fresh,
            produced_error,
            retired,
        };
        native.stage(NativeBatch::Info(batch));
        native.scene.coordinator.commit_batch(false).unwrap();
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject.contains("provider info"))
            .map(|gap| gap.reason.clone())
            .collect::<Vec<_>>()
    };
    // Incomplete drain (bound reached, backlog pending).
    let gaps = cut(false, true, true, 356, 256, None, None);
    assert!(
        gaps.iter().any(|reason| reason.contains("incomplete")
            && reason.contains("drain bound or deadline")
            && reason.contains("backlog 100 observed")),
        "an incomplete cut reports its backlog: {gaps:?}"
    );
    // Incomplete drain with a dequeue error: the cause carries.
    let gaps = cut(
        false,
        true,
        true,
        10,
        8,
        Some("ring read broke".into()),
        None,
    );
    assert!(
        gaps.iter().any(|reason| reason.contains("ring read broke")),
        "a failed cut reports its cause: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .any(|reason| reason.contains("incomplete") && reason.contains("backlog 2 observed")),
        "a failed cut reports incomplete with backlog: {gaps:?}"
    );
    // Unreadable final counter after earlier provisional backlog:
    // the stale retained difference never publishes as loss.
    let gaps = cut(true, false, true, 9, 7, None, Some("map read broke".into()));
    assert!(
        gaps.iter().any(|reason| reason.contains("unavailable")
            && reason.contains("map read broke")
            && reason.contains("consumed 7 observed")),
        "an unreadable counter reports unavailable with counts: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|reason| !reason.contains("lost") && !reason.contains("backlog")),
        "no stale backlog or loss publishes: {gaps:?}"
    );
    // Unsettled retirement: producers may still submit.
    let gaps = cut(true, true, false, 12, 7, None, None);
    assert!(
        gaps.iter().any(|reason| reason.contains("incomplete")
            && reason.contains("retirement unsettled")
            && reason.contains("backlog 5 observed")),
        "an unsettled cut reports incomplete: {gaps:?}"
    );
    // P0 (no reader, no records, no counts) stays quiet.
    let gaps = cut(true, false, true, 0, 0, None, None);
    assert!(gaps.is_empty(), "a P0 cut stays quiet: {gaps:?}");
    // A healthy retired cut (complete, fresh, zero backlog) stays quiet.
    let gaps = cut(true, true, true, 0, 0, None, None);
    assert!(gaps.is_empty(), "a healthy cut stays quiet: {gaps:?}");
    // Mid-run batches stay provisional whatever they carry.
    let (mut native, _caller) = NativeScene::new();
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: Vec::new(),
        malformed: 0,
        produced: 9,
        consumed: 7,
        loss: 2,
        terminal: false,
        failure: None,
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: false,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps: Vec<_> = native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject.contains("provider info"))
        .collect();
    assert!(gaps.is_empty(), "mid-run cuts stay provisional: {gaps:?}");
}

/// Keymeta Task 7 drain errors (spec §17.4): a batch carrying
/// a dequeue failure notes an unreadable-ring gap with the
/// error text — a failing INFO ring stays diagnosable.
#[test]
fn ingest_info_batch_reports_unreadable_ring() {
    let (mut native, _caller) = NativeScene::new();
    let batch = crate::attach::capture::InfoBatch {
        domain: native.domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss: 0,
        terminal: false,
        failure: Some("ring read broke".into()),
        evidence_delta: [0; 6],
        evidence_error: None,
        complete: false,
        produced_fresh: true,
        produced_error: None,
        retired: false,
    };
    native.stage(NativeBatch::Info(batch));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap.reason.contains("unreadable")
            && gap.reason.contains("ring read broke")),
        "an unreadable ring notes a gap with its cause: {gaps:?}"
    );
}

/// Keymeta Task 7 INFO ring loss (spec §17.4): a full INFO ring
/// submits nothing, so the loss counts in its own evidence cell
/// and reaches the operator as a named info gap — per quantum
/// and once in the terminal run totals — never as
/// lifecycle-ring loss.
#[test]
fn ingest_info_batch_reports_ring_loss_as_a_named_info_gap() {
    let (mut native, _caller) = NativeScene::new();
    let domain = native.domain;
    let batch = crate::attach::capture::InfoBatch {
        domain,
        records: Vec::new(),
        malformed: 0,
        produced: 0,
        consumed: 0,
        loss: 0,
        terminal: false,
        failure: None,
        evidence_delta: [0, 0, 0, 0, 5, 0],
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
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap.reason.contains("info evidence: 5 info ring loss(s)")),
        "ring loss notes a named info gap: {gaps:?}"
    );
    // The terminal cut reports the run total once beside the cut.
    native.scene.coordinator.enter_terminal_phase();
    let terminal = crate::attach::capture::InfoBatch {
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
        complete: true,
        produced_fresh: true,
        produced_error: None,
        retired: true,
    };
    native.stage(NativeBatch::Info(terminal));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject.contains("provider info")
            && gap
                .reason
                .contains("info evidence run total: 5 info ring loss(s)")),
        "the terminal cut reports the ring-loss run total: {gaps:?}"
    );
}

/// Keymeta Task 7 evidence totals (spec §17.4): the five stash
/// cells accumulate saturating run totals, and the terminal cut
/// reports each nonzero category once — through the terminal
/// headroom, so a saturated generic gap log loses per-quantum
/// rows but never the totals. Mixed and repeated deltas sum
/// exactly, and a failed read followed by a success still lands
/// the full delta.
#[test]
fn info_evidence_run_totals_survive_a_saturated_gap_log() {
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
    let quantum = |delta: [u64; 6], error: Option<String>, terminal: bool| {
        crate::attach::capture::InfoBatch {
            domain,
            records: Vec::new(),
            malformed: 0,
            produced: 0,
            consumed: 0,
            loss: 0,
            terminal,
            failure: None,
            evidence_delta: delta,
            evidence_error: error,
            complete: true,
            produced_fresh: true,
            produced_error: None,
            retired: terminal,
        }
    };
    native.stage(NativeBatch::Info(quantum([2, 1, 0, 3, 0, 1], None, false)));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.stage(NativeBatch::Info(quantum(
        [0; 6],
        Some("cells broke".into()),
        false,
    )));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.stage(NativeBatch::Info(quantum([5, 0, 1, 0, 0, 2], None, false)));
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.enter_terminal_phase();
    native.stage(NativeBatch::Info(quantum([1, 1, 1, 1, 0, 3], None, true)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let info_gaps: Vec<(&str, &str)> = gaps
        .iter()
        .filter(|gap| gap.subject.contains("provider info"))
        .map(|gap| (gap.subject.as_str(), gap.reason.as_str()))
        .collect();
    for (total, cell) in [
        (8u64, "stash insert failure"),
        (2, "unmatched return"),
        (2, "nested overwrite"),
        (4, "stash mismatch"),
        (6, "abandoned in-flight call"),
    ] {
        let expected = format!("info evidence run total: {total} {cell}(s)");
        assert!(
            info_gaps
                .iter()
                .any(|(_, reason)| reason.contains(&expected)),
            "the terminal cut reports the run total ({expected}): {info_gaps:?}"
        );
    }
}

/// Keymeta Task 7 fallback (spec §17.4, fix8 C3): a refused
/// journal start leaves Task 7 running on the ordinary retry's
/// broad inventory — info positives on a journal-refused run
/// equal the unrefused run's. The journal-unavailable disclosure
/// rides the registry; the INFO join never consults it.
#[test]
fn info_positives_match_between_journal_refused_and_plain_runs() {
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN,
    };
    let positives = |journal_refused: bool| {
        let (mut native, _caller) = NativeScene::new();
        native.answer(7, 500, 41);
        let row = native.row(41, 1, 7, 100, 0);
        native.witness(vec![row]);
        if journal_refused {
            native
                .scene
                .coordinator
                .disclose_joint_journal_unavailable_once();
        }
        let endpoint = native.scene.delta.endpoints[0].id.0;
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
            info_record_bytes(
                INFO_KIND_MECHANISM,
                &scripted_mechanism_struct(),
                endpoint,
                41,
                1,
                3,
                0x1082,
            ),
        ];
        native.stage(NativeBatch::Info(crate::attach::capture::InfoBatch {
            domain: native.domain,
            records,
            malformed: 0,
            produced: 3,
            consumed: 3,
            loss: 0,
            terminal: true,
            failure: None,
            evidence_delta: [0; 6],
            evidence_error: None,
            complete: true,
            produced_fresh: true,
            produced_error: None,
            retired: true,
        }));
        native.scene.coordinator.commit_batch(false).unwrap();
        let (providers, observations) = native.scene.coordinator.info.info_join.snapshot();
        (
            providers.len(),
            observations
                .tokens
                .iter()
                .map(|token| (token.slot, token.pin_min_len))
                .collect::<Vec<_>>(),
            observations
                .mechanisms
                .iter()
                .map(|mechanism| mechanism.mechanism)
                .collect::<Vec<_>>(),
            observations.gaps.caller_unavailable,
        )
    };
    let plain = positives(false);
    assert_eq!(plain.0, 1, "the provider row joins");
    assert_eq!(plain.1.len(), 1, "the token row joins");
    assert_eq!(plain.2, [0x1082], "the mechanism row joins");
    assert_eq!(
        positives(true),
        plain,
        "journal refusal changes no info positive"
    );
}

/// Keymeta Task 7 attach-side gaps (spec §17.4): extend receipts
/// forward the named counted `info_return_deferred` gap into the
/// join.
#[test]
fn note_extend_receipt_forwards_info_return_deferred() {
    let mut scene = CaptureScene::new(2);
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            info_return_deferred: 2,
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let (_, observations) = scene.coordinator.info.info_join.snapshot();
    assert_eq!(observations.gaps.return_deferred, 2);
}

/// Keymeta Task 7 attach-side gaps (spec §17.4): extend receipts
/// forward the named counted `info_return_refused_hazard` gap
/// into the join beside the deferred gap.
#[test]
fn note_extend_receipt_forwards_info_return_refused_hazard() {
    let mut scene = CaptureScene::new(2);
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            info_return_refused_hazard: 3,
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let (_, observations) = scene.coordinator.info.info_join.snapshot();
    assert_eq!(observations.gaps.return_refused_hazard, 3);
}

/// A degraded INFO lane discloses exactly once at settle:
/// receipts accumulate the first cause and the run total but
/// stage nothing mid-run — not even at Finish — and the shared
/// finish function emits one immutable `provider info` row
/// with the final count. A second disclosure is a silent
/// no-op, and a healthy lane stays silent.
#[test]
fn note_extend_receipt_names_the_info_lane_gap() {
    let (mut native, _) = NativeScene::new();
    // First receipt: the cause plus two downgrades; later
    // receipts re-report only their new counts, and a
    // conflicting cause must not displace the retained first.
    for receipt in [
        ExtendReceipt {
            info_lane_unavailable: 2,
            info_lane_reason: Some(
                "provider-info program p11_info_return failed to load: injected".into(),
            ),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_unavailable: 3,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_unavailable: 1,
            info_lane_reason: Some("a later cause must not win".into()),
            ..ExtendReceipt::default()
        },
        ExtendReceipt::default(),
    ] {
        native
            .scene
            .coordinator
            .note_extend_receipt(&receipt, ReceiptKind::Pass);
        native.scene.coordinator.commit_batch(false).unwrap();
        assert!(
            !native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "provider info"
                    && gap.reason.contains("kept usage entries only")),
            "nothing stages before the lane settles"
        );
    }
    // Finish alone discloses nothing: every terminal path
    // funnels through the one shared finish function.
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native.scene.coordinator.registry.gaps().iter().any(|gap| {
            gap.subject == "provider info" && gap.reason.contains("kept usage entries only")
        }),
        "Finish alone stages no aggregate row"
    );
    // Settle: exactly one immutable row with the final total.
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let lane: Vec<_> = gaps
        .iter()
        .filter(|gap| {
            gap.subject == "provider info" && gap.reason.contains("kept usage entries only")
        })
        .collect();
    assert_eq!(lane.len(), 1, "one disclosure row: {gaps:?}");
    assert!(
        lane[0].reason.contains("p11_info_return"),
        "{}",
        lane[0].reason
    );
    assert!(
        !lane[0].reason.contains("must not win"),
        "first cause wins: {}",
        lane[0].reason
    );
    assert!(
        lane[0].reason.contains("6 info endpoint(s)"),
        "final total: {}",
        lane[0].reason
    );
    // A second settle discloses nothing more (the
    // accumulators drained): still one row, repeats still 1.
    assert!(
        !native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let gaps = registry.gaps();
    let lane_at: Vec<usize> = gaps
        .iter()
        .enumerate()
        .filter(|(_, gap)| {
            gap.subject == "provider info" && gap.reason.contains("kept usage entries only")
        })
        .map(|(index, _)| index)
        .collect();
    assert_eq!(lane_at.len(), 1, "disclosure is once-only: {gaps:?}");
    assert_eq!(
        registry.gap_repeats()[lane_at[0]],
        1,
        "no restatement repeats: {gaps:?}"
    );
}

/// A healthy lane (no degraded-INFO receipts) discloses no
/// INFO-lane row: neither Finish nor the shared finish
/// function (which reports nothing staged) emits anything.
#[test]
fn healthy_lane_discloses_no_info_lane_gap_at_finish() {
    let (mut native, _) = NativeScene::new();
    let domain = native.domain;
    native.stage(NativeBatch::Finish { domain });
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        !native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.reason.contains("kept usage entries only")),
        "a healthy lane stays silent"
    );
}

/// The degraded INFO lane replays to the final document count:
/// three passes accumulate the cause and 2+3+1 downgrades with
/// no mid-run row, Finish discloses once, and replaying the
/// real event stream (identity once, repeats after) reproduces
/// the snapshot's provider-info row exactly — one
/// `gap_recorded`, never a rewritten identity.
#[test]
fn degraded_info_lane_replays_to_the_final_document_count() {
    use crate::inventory::{
        EventLogState, StreamState, emit_pass_events, finish_output, render_json,
    };
    use crate::inventory_events::EventWriter;
    use crate::inventory_output::WriterStdout;
    use crate::inventory_present::Presentation;
    let (mut native, _) = NativeScene::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    let receipts = [
        ExtendReceipt {
            info_lane_unavailable: 2,
            info_lane_reason: Some(
                "provider-info program p11_info_return failed to load: injected".into(),
            ),
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_unavailable: 3,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_unavailable: 1,
            info_lane_reason: Some("a later cause must not win".into()),
            ..ExtendReceipt::default()
        },
    ];
    for (index, receipt) in receipts.iter().enumerate() {
        let pass = index as u64 + 1;
        native
            .scene
            .coordinator
            .note_extend_receipt(receipt, ReceiptKind::Pass);
        native.scene.coordinator.commit_batch(false).unwrap();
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
    }
    // Nothing for the lane is in the stream until it
    // settles: no mid-run identity for a later count to
    // contradict.
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        let is_lane_record = line["kind"] == "gap_recorded"
            && line["event"]["reason"]
                .as_str()
                .unwrap_or("")
                .contains("kept usage entries only");
        assert!(!is_lane_record, "mid-run lane identity: {line}");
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
    let mut replayed: Vec<serde_json::Value> = Vec::new();
    let mut kinds = Vec::new();
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        kinds.push(line["kind"].as_str().unwrap().to_string());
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
    let snapshot_lane: Vec<&serde_json::Value> = snapshot
        .iter()
        .filter(|gap| {
            gap["subject"] == "provider info"
                && gap["reason"]
                    .as_str()
                    .unwrap()
                    .contains("kept usage entries only")
        })
        .collect();
    assert_eq!(snapshot_lane.len(), 1, "{snapshot:?}");
    assert!(
        snapshot_lane[0]["reason"]
            .as_str()
            .unwrap()
            .contains("6 info endpoint(s)"),
        "final total: {}",
        snapshot_lane[0]["reason"]
    );
    let replayed_lane: Vec<&serde_json::Value> = replayed
        .iter()
        .filter(|gap| {
            gap["subject"] == "provider info"
                && gap["reason"]
                    .as_str()
                    .unwrap()
                    .contains("kept usage entries only")
        })
        .collect();
    assert_eq!(
        replayed_lane.len(),
        1,
        "exactly one stream identity for the lane: {replayed:?}"
    );
    assert_eq!(
        replayed_lane[0], snapshot_lane[0],
        "stream replay == snapshot"
    );
    assert_eq!(kinds.last().map(String::as_str), Some("ended"));
}

/// Count-before-cause INFO receipts keep every endpoint: a
/// count-only receipt opens the lane entry and its count sums
/// with the later cause-bearing receipts; the first reported
/// cause still wins the row.
#[test]
fn info_lane_count_before_cause_keeps_every_endpoint() {
    let (mut native, _) = NativeScene::new();
    for receipt in [
        ExtendReceipt {
            info_lane_unavailable: 2,
            ..ExtendReceipt::default()
        },
        ExtendReceipt {
            info_lane_unavailable: 3,
            info_lane_reason: Some("first cause wins".into()),
            ..ExtendReceipt::default()
        },
    ] {
        native
            .scene
            .coordinator
            .note_extend_receipt(&receipt, ReceiptKind::Pass);
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    assert!(
        native
            .scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != "provider info"),
        "no mid-run lane row"
    );
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let rows: Vec<_> = native
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "provider info")
        .collect();
    assert_eq!(rows.len(), 1, "one lane row");
    assert!(
        rows[0].reason.contains("5 info endpoint(s)"),
        "the count-only receipt sums in: {}",
        rows[0].reason
    );
    assert!(
        rows[0].reason.contains("first cause wins"),
        "the first cause wins: {}",
        rows[0].reason
    );
}

/// Counts without ever a cause still disclose: the row keeps
/// the run total and names the missing cause explicitly
/// instead of dropping the counts or inventing one.
#[test]
fn info_lane_count_without_ever_a_cause_names_the_gap() {
    let (mut native, _) = NativeScene::new();
    let receipt = ExtendReceipt {
        info_lane_unavailable: 4,
        ..ExtendReceipt::default()
    };
    native
        .scene
        .coordinator
        .note_extend_receipt(&receipt, ReceiptKind::Pass);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .scene
            .coordinator
            .disclose_settled_aggregates_for_final()
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let rows: Vec<_> = native
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "provider info")
        .collect();
    assert_eq!(rows.len(), 1, "one lane row");
    assert!(
        rows[0].reason.contains("4 info endpoint(s)"),
        "the count discloses: {}",
        rows[0].reason
    );
    assert!(
        rows[0].reason.contains("cause not reported"),
        "the missing cause is explicit: {}",
        rows[0].reason
    );
}
