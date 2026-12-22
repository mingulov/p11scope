
#[test]
fn native_semantic_stop_orders_gate_drain_finish_output() {
    use crate::inventory_semantics::run_semantic_stop;
    use std::time::{Duration, Instant};
    let domain = crate::attach::capture::NativeDomainId::mint();
    let clock = |ticks: Vec<Duration>| {
        let start = Instant::now();
        let mut at = 0;
        move || {
            let step = ticks
                .get(at)
                .copied()
                .unwrap_or(Duration::from_secs(3600 * 24 * 365));
            at += 1;
            start + step
        }
    };

    // Clean quiesced drain: the gate is requested immediately, bounded
    // audited quanta run while waiting, both producer positions are
    // captured at Q, the same owned cursors drain exactly to Q, and H0
    // stops once after every drained batch.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 2;
    io.positions = [(0, 16), (0, 8)];
    io.advance_per_service = [(8, 0), (4, 0)];
    io.drain_markers = vec![1, 2];
    io.cuts = 3;
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![
            Duration::ZERO,
            Duration::from_millis(1),
            Duration::from_millis(2),
        ]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert!(io.gated.get(), "the stop request gates immediately");
    assert!(summary.quiesced);
    assert_eq!(
        summary.q,
        Some(crate::run::TerminalQuiescence {
            events_q: 16,
            discovery_q: 8,
        }),
        "Q captures both producer positions"
    );
    assert_eq!(
        markers,
        vec![1, 2, u64::MAX],
        "drained batches finalize before Finish"
    );
    assert_eq!(io.finish_calls, 1, "H0 stops exactly once");
    assert_eq!(summary.drain_batches, 2);
    assert_eq!(summary.continuity_cuts, 3);
    assert!(!summary.semantic_loss);
    assert!(summary.final_drain);
    assert_eq!(io.events_stops, vec![16]);
    assert_eq!(io.discovery_stops, vec![8]);

    // A delayed last return drained after Q still finalizes before the
    // Finish batch: the stop request is not Finish.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.positions = [(0, 16), (0, 0)];
    io.advance_per_service = [(16, 0), (0, 0)];
    io.drain_markers = vec![7];
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert_eq!(markers, vec![7, u64::MAX]);
    assert!(summary.final_drain);

    // Quiesce refusals (pending H0 work that will not route) never stall
    // the wait: they count, and the Finish batch still expires joins.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 3;
    io.quiesce_failures = 2;
    io.positions = [(0, 0), (0, 0)];
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO; 8]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert_eq!(summary.quiesce_refusals, 2);
    assert_eq!(markers, vec![u64::MAX]);
    assert_eq!(io.finish_calls, 1);
    assert!(summary.final_drain);

    // Pending-expiry below the scripted refusals: the refusals above
    // count H0 quanta that will not route, but join expiry is a router
    // transition, not a count. Drive the production router directly:
    // unobserved calls pend real joins, and `expire_image` — the exact
    // call `SemanticCapture::stop` makes per awaiting image — resolves
    // that image's joins as unknown while other images stay pending.
    use crate::discovery::instances::UnknownReason;
    let mut router = InstanceRouter::new(domain, RouterLimits::default());
    let stamp = InstanceStamp {
        epoch: 1,
        global: 0,
        fault: 0,
        file_slot_plus1: 1,
        flags: STAMP_VALID,
    };
    let facts = |token: u64, cookie: u64| CallFacts {
        token,
        domain,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 0,
        },
        entry: stamp,
        ret: stamp,
        ip: EntryIp::new(0x7000_1000),
        attached_offset: Some(0x1000),
    };
    assert_eq!(router.route(facts(11, 71)), Route::Pending);
    assert_eq!(router.route(facts(12, 72)), Route::Pending);
    assert_eq!(router.pending_len(), 2, "unobserved calls pend joins");
    let resolved = router.expire_image(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    assert_eq!(
        resolved,
        vec![(11, Route::Unknown(UnknownReason::Unobserved))]
    );
    assert_eq!(router.pending_len(), 1, "expiry is image-scoped");
    // TASK6-LIVE: live H0 `SemanticCapture::stop()` expiring a real
    // awaiting join, with the expiry resolution observed in the Finish
    // batch of an installed loss-recovery cell.

    // Quiescence timeout: the 5 s budget ends the wait unproven, only
    // one bounded poll drains each cursor under the terminal bound, and
    // semantic loss is declared with positive history preserved.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = usize::MAX;
    io.positions = [(4, 40), (2, 20)];
    io.events_drain = LaneDrainOutcome {
        records: 3,
        post_q: false,
        backlog: true,
        failed: false,
    };
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(3),
            Duration::from_secs(4),
            Duration::from_secs(5),
            Duration::from_secs(6),
        ]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert!(!summary.quiesced);
    assert_eq!(summary.q, None);
    assert!(summary.semantic_loss);
    assert!(!summary.final_drain);
    assert_eq!(io.services, 4, "bounded audited work while waiting");
    assert_eq!(io.events_stops, vec![40], "one terminal-bound poll");
    assert_eq!(io.discovery_stops, vec![20]);
    assert_eq!(summary.unrouted_returns, 3);
    assert_eq!(markers, vec![u64::MAX], "the Finish batch still finalizes");

    // An unreadable ring at Q capture declares loss without hanging or
    // certifying a drain; the Finish batch still runs once.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.fail_positions = true;
    let mut markers = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |batch| markers.push(batch.observed_ns()),
    );
    assert!(summary.quiesced);
    assert!(summary.semantic_loss);
    assert!(!summary.final_drain);
    assert!(io.events_stops.is_empty());
    assert_eq!(markers, vec![u64::MAX]);
    assert_eq!(io.finish_calls, 1);

    // A post-Q writer is detected and reported, and the drain is not
    // certified; the violation is disclosure, not silent loss.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.positions = [(16, 16), (8, 8)];
    io.events_drain = LaneDrainOutcome {
        records: 0,
        post_q: true,
        backlog: false,
        failed: false,
    };
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |_| {},
    );
    assert!(summary.post_q_events);
    assert!(!summary.post_q_discovery);
    assert!(!summary.final_drain);
    assert!(!summary.semantic_loss);

    // A failed drain read declares loss and refuses certification.
    let mut io = ScriptedStopIo::new(domain);
    io.quiesce_after = 0;
    io.positions = [(16, 16), (8, 8)];
    io.discovery_drain = LaneDrainOutcome {
        records: 0,
        post_q: false,
        backlog: true,
        failed: true,
    };
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |_| {},
    );
    assert!(summary.semantic_loss);
    assert!(!summary.final_drain);

    // Failed startup finishes nothing: no gate, no drain, no Finish
    // batch, and no disturbance to positive history elsewhere.
    let mut conv = ConversionScene::new();
    conv.lane.mark_startup_failed();
    assert!(!conv.lane.is_live());
    let mut batches = 0;
    let summary = conv
        .lane
        .run_semantic_stop(&[], clock(vec![Duration::ZERO]), |_| {
            batches += 1;
        });
    assert_eq!(batches, 0);
    assert!(!summary.quiesced);
    assert!(!summary.final_drain);
    assert_eq!(
        conv.lane.semantic_summary().status,
        SemanticCaptureStatus::Unavailable
    );
    // A shell lane without any startup attempt reports disabled with a
    // null final drain: no manifests, no Detailed anything.
    let quiet = ConversionScene::new();
    let summary = quiet.lane.semantic_summary();
    assert_eq!(summary.status, SemanticCaptureStatus::Disabled);
    assert_eq!(
        summary.stop_quiescence,
        SemanticStopQuiescence::NotRequested
    );
    assert_eq!(summary.final_drain, None);
    assert_eq!(
        summary.json(),
        serde_json::json!({
            "status": "disabled",
            "admitted_endpoints": 0,
            "refused_endpoints": 0,
            "continuity_cuts": 0,
            "unrouted_returns": 0,
            "events_lost": 0,
            "length_insert_failures": 0,
            "length_stash_mismatches": 0,
            "hook_misses": 0,
            "continued_across_misses": 0,
            "stop_quiescence": "not_requested",
            "final_drain": null,
        })
    );
    let stopped = SemanticCaptureSummary {
        status: SemanticCaptureStatus::Stopped,
        admitted_endpoints: 4,
        refused_endpoints: 1,
        continuity_cuts: 2,
        unrouted_returns: 3,
        events_lost: 5,
        length_insert_failures: 6,
        length_stash_mismatches: 7,
        hook_misses: 8,
        continued_across_misses: 9,
        stop_quiescence: SemanticStopQuiescence::Quiesced,
        final_drain: Some(true),
    };
    assert_eq!(stopped.json()["status"], "stopped");
    assert_eq!(stopped.json()["stop_quiescence"], "quiesced");
    assert_eq!(stopped.json()["final_drain"], true);
    assert_eq!(stopped.json()["events_lost"], 5);
    assert_eq!(stopped.json()["length_insert_failures"], 6);
    assert_eq!(stopped.json()["length_stash_mismatches"], 7);
    assert_eq!(stopped.json()["hook_misses"], 8);
    assert_eq!(stopped.json()["continued_across_misses"], 9);

    // Finish certifies nothing about Inventory: the terminal batches
    // commit beside the registry without mutating it, and a repeat
    // commit stays quiet. One producer's stop never settles the other.
    let mut conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    let before = (conv.edge_rows(), conv.instance_states(), conv.gap_pairs());
    let lane_domain = conv.lane.domain();
    let mut io = ScriptedStopIo::new(lane_domain);
    io.quiesce_after = 0;
    io.positions = [(0, 0), (0, 0)];
    let mut terminal = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(vec![Duration::ZERO]),
        |batch| terminal.push(batch),
    );
    assert!(summary.final_drain);
    for batch in terminal {
        conv.scene.coordinator.stage_semantic_batch(batch);
        conv.commit_with_lane();
    }
    conv.commit_with_lane();
    assert_eq!(
        (conv.edge_rows(), conv.instance_states(), conv.gap_pairs()),
        before,
        "the semantic Finish mutates no reducer and settles nothing else"
    );

    // The reverse direction: Inventory-side terminal work never
    // certifies the semantic lane. Pure-Inventory commits and a
    // retirement disclosure leave the lane's stop accounting
    // untouched, and the Inventory-side gap discloses verbatim beside
    // semantic rows through the shared audited path.
    let lane_before = conv.lane.semantic_summary();
    assert_eq!(lane_before.status, SemanticCaptureStatus::Disabled);
    conv.commit();
    conv.scene.coordinator.note_scope_gap(
        "native capture retirement unsettled".into(),
        "budget passed".into(),
    );
    conv.commit();
    let lane_after = conv.lane.semantic_summary();
    assert_eq!(lane_after.status, SemanticCaptureStatus::Disabled);
    assert_eq!(
        lane_after.stop_quiescence,
        SemanticStopQuiescence::NotRequested,
        "Inventory commits never certify semantic quiescence"
    );
    assert_eq!(lane_after.final_drain, None);
    assert!(
        conv.gap_pairs().contains(&(
            "native capture retirement unsettled".to_string(),
            "budget passed".to_string()
        )),
        "the Inventory-side disclosure survives, got {:?}",
        conv.gap_pairs()
    );
    let gaps_after_inventory = conv.gap_pairs();
    conv.commit();
    assert_eq!(
        conv.gap_pairs(),
        gaps_after_inventory,
        "a repeat Inventory commit stays quiet"
    );
    // TASK6-LIVE: one live loop with a quiesced H0 lane and an
    // unsettled native retirement, asserting the observation shows
    // semantic_capture.stop_quiescence=quiesced beside
    // settlement=unsettled.

    // Output legs: a slow, broken or signal-cancelled stdout records
    // its failure while the event stream still completes with the
    // semantic summary; a broken event sink likewise never suppresses
    // the document. Both owners stay preserved through every attempt.
    use crate::inventory::{EventLogState, StreamState, finish_output};
    use crate::inventory_events::EventWriter;
    use crate::inventory_output::{FinalStdout, StdoutFailure, StdoutFailureReason, StdoutResult};
    struct FailingStdout {
        reason: Option<StdoutFailureReason>,
        pub written: Vec<u8>,
    }
    impl FinalStdout for FailingStdout {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.written.extend_from_slice(bytes);
            match self.reason.take() {
                None => Ok(bytes.len()),
                Some(StdoutFailureReason::Io(error)) => Err(StdoutFailure {
                    accepted: 0,
                    total: bytes.len(),
                    reason: StdoutFailureReason::Io(error),
                }),
                Some(reason) => Err(StdoutFailure {
                    accepted: 0,
                    total: bytes.len(),
                    reason,
                }),
            }
        }
    }
    let output_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        output_dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    for (name, reason, expect) in [
        (
            "broken",
            StdoutFailureReason::Io(std::io::Error::other("EPIPE")),
            "I/O error: EPIPE",
        ),
        (
            "slow",
            StdoutFailureReason::NoProgress,
            "no progress for 5 seconds",
        ),
        (
            "second-signal",
            StdoutFailureReason::Cancelled,
            "cancelled by a later signal",
        ),
    ] {
        let path = output_dir.path().join(format!("{name}.jsonl"));
        let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
        let mut stdout = FailingStdout {
            reason: Some(reason),
            written: Vec::new(),
        };
        let mut presentation = crate::inventory_present::Presentation::capture(
            &conv.scene.coordinator,
            "test",
            0,
            500,
            6,
        );
        presentation.semantic_capture = conv.lane.semantic_summary();
        let outcome = finish_output(
            None,
            &mut EventLogState::new(Some(writer)),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut stdout,
            None,
            None,
        );
        assert_eq!(outcome.exit_code(), 1, "{name} stdout fails the run");
        assert_eq!(outcome.event_log_confirmed(), Some(true));
        assert!(
            outcome.failures().iter().any(|line| line.contains(expect)),
            "{name} stdout discloses its reason, got {:?}",
            outcome.failures()
        );
        if name == "second-signal" {
            assert!(outcome.stdout_cancelled());
        }
        let document: serde_json::Value = serde_json::from_slice(&stdout.written).unwrap();
        assert_eq!(
            document["observation"]["semantic_capture"]["status"], "disabled",
            "{name} stdout still attempted the full document"
        );
    }
    // A broken event sink (a planted rotation link) fails the stream
    // while the document still completes with its semantic summary.
    let events = output_dir.path().join("broken.jsonl");
    let writer = EventWriter::create(&events, 64, 2).unwrap();
    let victim = output_dir.path().join("victim.txt");
    std::fs::write(&victim, b"do not touch").unwrap();
    std::os::unix::fs::symlink(&victim, output_dir.path().join("broken.jsonl.1")).unwrap();
    let mut document_bytes = Vec::new();
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 500, 6);
    let outcome = finish_output(
        None,
        &mut EventLogState::new(Some(writer)),
        &mut StreamState::new(),
        &presentation,
        true,
        false,
        &mut crate::inventory_output::WriterStdout(&mut document_bytes),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 1);
    assert_eq!(outcome.event_log_confirmed(), Some(false));
    assert!(!document_bytes.is_empty());
    let document: serde_json::Value = serde_json::from_slice(&document_bytes).unwrap();
    assert_eq!(
        document["observation"]["semantic_capture"]["status"],
        "disabled"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"do not touch");
}

#[test]
fn semantic_summary_reports_ring_loss_as_events_lost() {
    // Ring loss rides its own additive summary field, disjoint from
    // the terminal drain's unrouted returns: the two never double
    // count.
    let mut conv = ConversionScene::new();
    conv.lane.note_events_ring_loss(11);
    let summary = conv.lane.semantic_summary();
    assert_eq!(summary.events_lost, 11);
    assert_eq!(summary.unrouted_returns, 0);
    assert_eq!(summary.json()["events_lost"], 11);
}

#[test]
fn live_capture_status_counts_ring_loss_toward_partial() {
    use crate::inventory_semantics::live_capture_status;
    // Any ring loss reads partial while the lane is live; a
    // finished lane stays stopped whatever it lost.
    assert_eq!(
        live_capture_status(false, 0, false, 0),
        SemanticCaptureStatus::Active
    );
    assert_eq!(
        live_capture_status(false, 0, false, 7),
        SemanticCaptureStatus::Partial
    );
    assert_eq!(
        live_capture_status(false, 1, false, 0),
        SemanticCaptureStatus::Partial
    );
    assert_eq!(
        live_capture_status(false, 0, true, 0),
        SemanticCaptureStatus::Partial
    );
    assert_eq!(
        live_capture_status(true, 1, true, 7),
        SemanticCaptureStatus::Stopped
    );
}

#[test]
fn native_semantic_stop_bounds_noisy_terminal_staging() {
    use crate::inventory_semantics::{
        TERMINAL_STAGED_BATCH_CAP, TerminalBatchStage, run_semantic_stop,
    };
    use std::time::{Duration, Instant};
    let domain = crate::attach::capture::NativeDomainId::mint();
    // A noisy producer: several caps of quiesce-wait batches before Q.
    // Phase 1 proves the bound matters; phase 2 proves it holds.
    const NOISE: usize = 4 * TERMINAL_STAGED_BATCH_CAP;
    let scripted = || {
        let mut io = ScriptedStopIo::new(domain);
        io.quiesce_after = NOISE;
        io.positions = [(0, 0), (0, 0)];
        io.drain_markers = (1..=(NOISE as u64)).collect();
        io
    };
    let clock = || {
        let start = Instant::now();
        let mut at = 0;
        move || {
            at += 1;
            start + Duration::from_millis(at)
        }
    };

    // Phase 1 (noise control): unbounded staging would hold every
    // quiesce-wait batch plus Finish — far beyond the cap. If the fake
    // ever goes quiet this fails instead of a vacuous GREEN.
    let mut io = scripted();
    let mut unbounded = Vec::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(),
        |batch| unbounded.push(batch.observed_ns()),
    );
    assert!(summary.quiesced);
    assert_eq!(summary.drain_batches, NOISE);
    assert_eq!(unbounded.len(), NOISE + 1);
    assert!(
        unbounded.len() > TERMINAL_STAGED_BATCH_CAP,
        "the producer must be noisy enough to overflow the cap"
    );

    // Phase 2 (bound): the stage sheds oldest-first, discloses the
    // shed count, and preserves delivery order with Finish last.
    let mut io = scripted();
    let mut stage = TerminalBatchStage::new();
    let summary = run_semantic_stop(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        clock(),
        |batch| stage.push(batch),
    );
    assert!(summary.quiesced);
    assert!(summary.final_drain);
    assert_eq!(summary.drain_batches, NOISE);
    assert_eq!(stage.len(), TERMINAL_STAGED_BATCH_CAP);
    assert!(!stage.is_empty());
    let shed = NOISE + 1 - TERMINAL_STAGED_BATCH_CAP;
    assert_eq!(stage.shed(), shed, "every over-cap batch discloses");
    let markers: Vec<u64> = stage
        .into_batches()
        .map(|batch| batch.observed_ns())
        .collect();
    let mut expected: Vec<u64> = ((shed as u64 + 1)..=(NOISE as u64)).collect();
    expected.push(u64::MAX);
    assert_eq!(markers, expected, "oldest shed, order kept, Finish last");
}

#[test]
fn native_semantic_one_cursor_and_independent_producers() {
    // No manifests means no Detailed anything: subset preparation
    // refuses, no lane starts, and broad Inventory is untouched.
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let mut engine = engine_for_test(
        Vec::new(),
        Vec::new(),
        crate::discovery::identity::PinnedObjects::empty(),
    );
    let preparation = prepare_attested_subset(&mut engine, &[]);
    assert!(preparation.subset.is_none());
    assert!(
        preparation.refusals.contains(&SemanticRefusal::Unattested),
        "no manifests refuses without attesting, got {:?}",
        preparation.refusals
    );

    // A shell lane drives no H0 work: ticks and refreshes refuse
    // instead of inventing calls, and nothing stages behind them.
    let mut conv = ConversionScene::new();
    assert!(!conv.lane.is_live());
    let bindings: Vec<SemanticCallerBinding> = Vec::new();
    assert!(
        matches!(conv.lane.tick(&bindings), Err(SemanticRefusal::Unavailable)),
        "a shell lane refuses ticks instead of inventing calls"
    );
    let pin = conv.binding().pin();
    assert_eq!(
        conv.lane.refresh_candidate(pin, conv.init_slot),
        Err(SemanticRefusal::Unavailable)
    );

    // Interleaved counts and calls commit together: a staged semantic
    // quantum publishes beside physical staging with exact totals.
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(conv.detailed(), Vec::new(), 130));
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    let edge = conv
        .scene
        .coordinator
        .registry()
        .edge(conv.caller, mid)
        .unwrap();
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert!(
        edge.semantics.is_none(),
        "instance calls never feed the legacy physical reducer"
    );

    // A foreign batch refuses loudly through the audited path: the
    // retained Session's namespace rejects it at staging, so no
    // positives, no disturbance, broad counts intact.
    let foreign = crate::attach::capture::NativeDomainId::mint();
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(foreign, Vec::new(), 140));
    conv.commit_with_lane();
    assert!(
        conv.gap_pairs().contains(&(
            "semantic batch refused for another Session".into(),
            "the retained Session has not completed; another domain cannot stage or change \
             its finalizer namespace"
                .into()
        )),
        "foreign batches refuse loudly, got {:?}",
        conv.gap_pairs()
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        1,
        "a foreign batch stages no records"
    );
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);

    // Subset failure preserves broad counts: a manifest whose
    // provider the retained pins never saw cannot attest a lane.
    let fixture = ProviderFixture::new();
    let mut bad = fixture.manifest.clone();
    bad.module_path = "/nonexistent/provider.so".to_string();
    let bad_path = fixture.dir.path().join("bad-input.json");
    std::fs::write(&bad_path, serde_json::to_vec(&bad).unwrap()).unwrap();
    let mut engine = engine_for_test(Vec::new(), Vec::new(), fixture.pins.clone());
    let preparation = prepare_attested_subset(&mut engine, &[bad_path]);
    assert!(preparation.subset.is_none());
    assert!(
        preparation
            .refusals
            .contains(&SemanticRefusal::ManifestInput),
        "unresolvable manifests refuse at the input, got {:?}",
        preparation.refusals
    );

    // A no-call registration rows unknown: null returns, no operation
    // claims, never observed zeros.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 200, None);
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[1],
        (None, 0, false, 0, 0),
        "no-call rows stay unknown"
    );

    // Per-edge refusal and unknown stay independent of the global
    // usage feed: semantic gaps never flip physical coverage.
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 300, 3);
    assert!(
        !presentation.usage_feed,
        "semantic-only activity never feeds the physical usage signal"
    );
    assert_eq!(presentation.semantic_edges.len(), 2);
    assert!(presentation.edges.iter().all(|edge| edge.entry_count == 0));
}

#[test]
fn native_semantic_finalizer_orchestrates_cut_and_queued_batch_through_commit() {
    use crate::discovery::caller_registry::instance_input::{
        self as instance, Retirement as RefRetirement,
    };
    // TASK3 CARRYOVER (a): end-to-end finalizer orchestration through
    // commit_with_lane with H0-timeline batch inputs. A published pair
    // reduces cleanly before any physical cut.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert_eq!(conv.lane.take_last_conversion_barrier(), None);

    // A retired sibling stays exactly retired: the finalizer invents
    // no retirements and revives none.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 150, None);
    conv.commit_with_lane();
    let module = conv.scene.module.clone();
    let detailed = conv.detailed();
    let key = instance::key(detailed, conv.image, r1, module);
    let position = instance::position(detailed, 3);
    conv.scene
        .coordinator
        .registry_mut()
        .retire_instance(instance::retirement(
            RefRetirement::Exact(key),
            position,
            InstanceReason::InstanceRetired,
        ));
    conv.commit_with_lane();
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Observed, InstanceLifecycle::Retired]
    );

    // A staged ordinary quantum plus a tail cut co-finalize in one
    // publication: the cut joins first and its floor fences the queued
    // quantum's conversion barrier.
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(conv.detailed(), Vec::new(), 200));
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(5);
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_recorded_gaps().len(), 1);
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        Some(5),
        "the cut floor fences the queued quantum"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Retired],
        "the cut invalidates live flesh; the retired sibling is untouched"
    );
    assert_eq!(conv.edge_rows()[0], (Some(2), 0, true, 1, 1));

    // A pending batch's own barrier fences its own calls without any
    // tail cut: the conversion barrier is the batch's own negative.
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(
            conv.detailed(),
            vec![crate::inventory_semantics::LaneNegative::CutBarrier { ordinal: 7 }],
            300,
        ));
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_last_conversion_barrier(), Some(7));
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // Both batches were consumed exactly once: a second commit stages
    // nothing, records nothing, and disturbs nothing.
    let gaps_before = conv.gap_pairs().len();
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_last_conversion_barrier(), None);
    assert_eq!(conv.gap_pairs().len(), gaps_before);
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Retired]
    );
}
