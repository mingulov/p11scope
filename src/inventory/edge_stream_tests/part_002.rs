
/// One randomized shape from `next` (a deterministic xorshift draw).
fn random_shape(next: &mut impl FnMut(u64) -> u64, template: &EdgeView) -> Outcome {
    // A third of the shapes use rotate sizes under 2 KiB (review R2-1's
    // window: a fresh file can take the real `ended` but not the padded
    // reservation), the rest up to 32 KiB; 1 to 6 files.
    let max_bytes = if next(3) == 0 {
        1024 + next(1024)
    } else {
        2048 + next(30 * 1024)
    };
    let files = 1 + next(6) as usize;
    let shape = Shape {
        max_bytes,
        files,
        passes: 1 + next(6),
        rotations: next(files as u64 + 1),
        room: 50 + next(2000),
        ended_pad: 100 + next(1400) as usize,
    };
    let count = 2 + next(40) as u32;
    let edges: Vec<EdgeView> = (0..count)
        .map(|index| {
            let mut edge = template.clone();
            edge.caller = CallerId(index);
            edge.mapping_reason = Some("r".repeat(next(600) as usize));
            edge
        })
        .collect();
    let changed: Vec<usize> = (0..count as usize).filter(|_| next(3) == 0).collect();
    run_shape(&shape, edges, &changed)
}

/// Review R-1 / R2-2, randomized: rotate sizes (including under 2 KiB),
/// 1 to 6 files, records over several passes, padding, changed subsets
/// and `ended` lengths vary; after `ended` the retained files always hold
/// exactly the edges `ended` does not report unretained. 120 shapes by
/// default; set `P11SCOPE_EDGE_SHAPES=<n>` (for example 2000) for a long
/// run. Each outcome (none lost, some lost, a full copy written, and an
/// over-reserved count that settling lowered) must occur at least once.
#[test]
fn edges_unretained_is_final_after_ended_over_random_shapes() {
    let shapes: usize = std::env::var("P11SCOPE_EDGE_SHAPES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(120);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let template = synthetic_edges(1).remove(0);
    let (mut lossy, mut clean, mut dumped, mut settled) = (0, 0, 0, 0);
    for _ in 0..shapes {
        let outcome = random_shape(&mut next, &template);
        if outcome.settled > 0 {
            lossy += 1;
        } else {
            clean += 1;
        }
        dumped += usize::from(outcome.sweep.dumped);
        settled += usize::from(outcome.settled < outcome.sweep.unretained);
    }
    assert!(
        lossy > 0 && clean > 0 && dumped > 0 && settled > 0,
        "every outcome exercised: lossy {lossy} clean {clean} dumped {dumped} settled {settled}"
    );
}

/// C5.3 re-check R2: a dashboard pass streams the classic view, not the
/// display's 5 s window. A counted edge is recent on pass 1 in both
/// windows; by pass 2 its last use is 10 s old, so the display reads it
/// `quiet` while the classic view still reads `recently observed`. The
/// dashboard's stream, through `dashboard_stream_pass`, must equal a
/// classic run's stream byte for byte (streaming the display view would
/// add a mid-run activity record on pass 2).
#[test]
fn a_dashboard_pass_streams_the_classic_view_when_the_display_window_expires() {
    let mut harness = harness(1, 1);
    let started = harness.now_ns();
    let c0 = caller(&harness, 0);
    harness.advance(1_000);
    let at = harness.now_ns();
    {
        let registry = harness.coordinator_mut().registry_mut();
        registry.note_coverage(c0, &key(0), CoverageNote::Counted { since_ns: at });
        registry.note_counted_use(None, c0, &key(0), 3, at, at, 0);
    }
    harness.commit();
    let dir = private_tempdir();
    let dashboard_path = dir.path().join("dashboard.jsonl");
    let classic_path = dir.path().join("classic.jsonl");
    let mut dashboard = EventLogState::new(Some(
        EventWriter::create(&dashboard_path, 1 << 20, 2).unwrap(),
    ));
    let mut classic = EventLogState::new(Some(
        EventWriter::create(&classic_path, 1 << 20, 2).unwrap(),
    ));
    let mut dashboard_state = StreamState::new();
    let mut classic_state = StreamState::new();
    let mut display_activity = Vec::new();
    for (pass, age) in [(1u64, 1_000_000_000u64), (2, 10_000_000_000)] {
        let now = at + age;
        let coordinator = harness.coordinator();
        let (display, error) = dashboard_stream_pass(
            &mut dashboard,
            &mut dashboard_state,
            &report(pass),
            coordinator,
            "pid",
            started,
            now,
            crate::inventory_semantics::SemanticCaptureSummary::default(),
        );
        assert!(error.is_none());
        display_activity.push(display.edges[0].activity.label());
        let view = stream_presentation(coordinator, "pid", started, now);
        emit_pass_events(
            classic.writer.as_mut().unwrap(),
            &mut classic_state,
            &report(pass),
            &view,
            now,
        )
        .unwrap();
    }
    assert_eq!(
        display_activity,
        ["recently observed", "quiet"],
        "the display window expires mid-run"
    );
    let end = at + 11_000_000_000;
    let last = stream_presentation(harness.coordinator(), "pid", started, end);
    for (writer, state) in [
        (&mut dashboard, &mut dashboard_state),
        (&mut classic, &mut classic_state),
    ] {
        let mut sink = Vec::new();
        let outcome = finish_output(
            None,
            writer,
            state,
            &last,
            false,
            true,
            &mut crate::inventory_output::WriterStdout(&mut sink),
            None,
            None,
        );
        assert_eq!(outcome.exit_code(), 0);
        assert_eq!(outcome.event_log_confirmed, Some(true));
    }
    drop((dashboard, classic));
    let dashboard_lines = lines(&dashboard_path);
    assert!(
        dashboard_lines
            .iter()
            .filter(|line| line["kind"] == "edge_observed")
            .all(|line| line["event"]["activity"] == "recently observed")
    );
    assert_eq!(
        std::fs::read(&dashboard_path).unwrap(),
        std::fs::read(&classic_path).unwrap()
    );
}

/// C7 C4 (D-C7-5): a count change that is not a class change emits at
/// most once per edge per 10 s, with the latest count. Within-bucket
/// drift waits; the 10 s record carries every rise since the last one.
#[test]
fn count_drift_emits_at_most_once_per_edge_per_ten_seconds() {
    // Synthetic edge fixtures have no retained caller/module records.
    let identity_revision = presentation(&harness(0, 0));
    let identities = IdentityIndex::new(&identity_revision);
    use crate::discovery::caller_registry::UseCoverage;
    use crate::inventory_events::EDGE_COUNT_EMIT_INTERVAL_NS;
    use crate::inventory_present::Activity;
    assert_eq!(EDGE_COUNT_EMIT_INTERVAL_NS, 10_000_000_000);
    let mut edges = synthetic_edges(1);
    edges[0].coverage = UseCoverage::Counted {
        since_ns: 100,
        lossy: false,
        pid_exit: false,
    };
    edges[0].entry_count = 4;
    edges[0].entry_observation = "observed";
    edges[0].activity = Activity::Quiet;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut emitter = EdgeEmitter::new();
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 1)
            .unwrap()
            .emitted,
        1
    );
    // Same power-of-two bucket (4-7): drift, never a class change.
    edges[0].entry_count = 5;
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 2)
            .unwrap()
            .emitted,
        0
    );
    edges[0].entry_count = 6;
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 5_000_000_000)
            .unwrap()
            .emitted,
        0
    );
    edges[0].entry_count = 7;
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 10_000_000_001)
            .unwrap()
            .emitted,
        1,
        "ten seconds after the last record the drift goes out"
    );
    // No new drift since the 10 s record: nothing goes out.
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 11_000_000_000)
            .unwrap()
            .emitted,
        0
    );
    drop(writer);
    let last = lines(&path).pop().unwrap();
    assert_eq!(last["event"]["entries"]["count"], 7);
}

/// A class emission carries the latest count, so it resets the 10 s
/// cadence; a bucket jump is a class change and still goes out at
/// once, never waiting for the cadence.
#[test]
fn class_emissions_reset_the_count_cadence_and_buckets_stay_immediate() {
    // Synthetic edge fixtures have no retained caller/module records.
    let identity_revision = presentation(&harness(0, 0));
    let identities = IdentityIndex::new(&identity_revision);
    use crate::discovery::caller_registry::UseCoverage;
    use crate::inventory_present::Activity;
    let mut edges = synthetic_edges(1);
    edges[0].coverage = UseCoverage::Counted {
        since_ns: 100,
        lossy: false,
        pid_exit: false,
    };
    edges[0].entry_count = 4;
    edges[0].entry_observation = "observed";
    edges[0].activity = Activity::Quiet;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut emitter = EdgeEmitter::new();
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 1)
            .unwrap()
            .emitted,
        1
    );
    edges[0].entry_count = 5;
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 2)
            .unwrap()
            .emitted,
        0
    );
    // A class change goes out at once, carrying the drifted count.
    edges[0].activity = Activity::RecentlyObserved;
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 3)
            .unwrap()
            .emitted,
        1
    );
    edges[0].entry_count = 6;
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 4)
            .unwrap()
            .emitted,
        0,
        "the class record carried 5, so 6 waits a fresh ten seconds"
    );
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 10_000_000_004)
            .unwrap()
            .emitted,
        1
    );
    // A bucket jump (7 to 8) is a class change: immediate.
    edges[0].entry_count = 8;
    assert_eq!(
        emitter
            .emit(&mut writer, &edges, &identities, 64, 10_000_000_005)
            .unwrap()
            .emitted,
        1
    );
    drop(writer);
    let counts: Vec<u64> = lines(&path)
        .iter()
        .filter(|line| line["kind"] == "edge_observed")
        .map(|line| line["event"]["entries"]["count"].as_u64().unwrap())
        .collect();
    assert_eq!(counts, [4, 5, 6, 8]);
}

/// N11: a populated key section with retention too small for the
/// final sweep + terminal record (30 rows ≈ 15 KiB against 4 KiB x
/// 2 files) discloses exactly which key rows lost their last
/// record — `ended` carries the exact unretained count, never
/// silent loss.
#[test]
fn final_sweep_under_tiny_retention_discloses_unretained_key_rows() {
    use crate::key_operation_projection::{KeyAggRow, ObjectObservations, ObsBudgets, ObsStatus};

    const ROWS: u64 = 30;
    let rows: Vec<KeyAggRow> = (0..ROWS)
        .map(|n| KeyAggRow {
            instance: "i3".to_string(),
            object: 1000 + n,
            category: "sign",
            role: "key",
            metadata_at_use: "rsa_2048",
            unit: "operations",
            started: 1,
            completed: 1,
            failed: 0,
            cancelled: 0,
            unknown: 0,
            active: 0,
            key_join_lost: 0,
            inferred: Default::default(),
            type_established: false,
        })
        .collect();
    let observations = ObjectObservations {
        revision: 1,
        status: ObsStatus::Populated,
        reason: "none",
        sessions: Vec::new(),
        objects: Vec::new(),
        key_operations: rows,
        unknown_key_operations: Vec::new(),
        unattributed: Vec::new(),
        gaps: Vec::new(),
        gaps_suppressed: 0,
        budgets: ObsBudgets {
            key_limit: 64,
            key_occupied: ROWS as usize,
            key_refused: 0,
            object_limit: 65_536,
            object_occupied: 0,
            object_refused: 0,
            unknown_occupied: 0,
            encoded_bytes: 0,
        },
    };
    let harness = harness(0, 0);
    let mut last = presentation(&harness);
    last.object_observations = observations;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&path, 4096, 2).unwrap();
    let mut state = StreamState::new();
    let mut text = Vec::new();
    let outcome = finish_output(
        None,
        &mut EventLogState::new(Some(writer)),
        &mut state,
        &last,
        false,
        false,
        &mut crate::inventory_output::WriterStdout(&mut text),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 0);
    assert_eq!(outcome.event_log_confirmed, Some(true));
    let mut retained = std::collections::BTreeSet::new();
    let mut ended = None;
    for line in retained_lines(&path) {
        if line["kind"] == "key_operations_observed" {
            let row = &line["event"]["row"];
            retained.insert((
                row["instance"].as_str().unwrap().to_string(),
                row["object"].as_u64().unwrap(),
            ));
        }
        if line["kind"] == "ended" {
            ended = Some(line["event"].clone());
        }
    }
    let ended = ended.expect("the terminal record is retained");
    assert_eq!(
        ended["key_operation_events"], ROWS,
        "every row written by the sweep"
    );
    let unretained = ended["key_operations_unretained"]
        .as_u64()
        .expect("the exact key disclosure");
    assert!(unretained > 0, "tiny retention cannot keep the sweep");
    assert_eq!(
        unretained as usize,
        ROWS as usize - retained.len(),
        "the disclosure is exact"
    );
}

/// N11 (repair): under retention pressure some swept key rows lose
/// their last record and the counter names them exactly; when one
/// contiguous copy fits, the repair dump rewrites every row and
/// nothing stays unretained.
#[test]
fn key_rows_lost_to_pressure_are_repaired_by_the_dump_when_it_fits() {
    use crate::inventory_events::KeyOperationEmitter;
    use crate::key_operation_projection::{KeyAggRow, ObjectObservations, ObsBudgets, ObsStatus};

    fn observations(bump_through: u64) -> ObjectObservations {
        ObjectObservations {
            revision: 1,
            status: ObsStatus::Populated,
            reason: "none",
            sessions: Vec::new(),
            objects: Vec::new(),
            key_operations: (0..20u64)
                .map(|n| KeyAggRow {
                    instance: "i3".to_string(),
                    object: 1000 + n,
                    category: "sign",
                    role: "key",
                    metadata_at_use: "rsa_2048",
                    unit: "operations",
                    started: 1,
                    completed: if n < bump_through { 2 } else { 1 },
                    failed: 0,
                    cancelled: 0,
                    unknown: 0,
                    active: 0,
                    key_join_lost: 0,
                    inferred: Default::default(),
                    type_established: false,
                })
                .collect(),
            unknown_key_operations: Vec::new(),
            unattributed: Vec::new(),
            gaps: Vec::new(),
            gaps_suppressed: 0,
            budgets: ObsBudgets {
                key_limit: 64,
                key_occupied: 20,
                key_refused: 0,
                object_limit: 65_536,
                object_occupied: 0,
                object_refused: 0,
                unknown_occupied: 0,
                encoded_bytes: 0,
            },
        }
    }

    fn retained_completed(path: &std::path::Path) -> std::collections::BTreeMap<u64, u64> {
        let mut completed = std::collections::BTreeMap::new();
        for line in retained_lines(path) {
            if line["kind"] == "key_operations_observed" {
                let row = &line["event"]["row"];
                completed.insert(
                    row["object"].as_u64().unwrap(),
                    row["completed"].as_u64().unwrap(),
                );
            }
        }
        completed
    }

    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 8 * 1024, 4).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    emitter.emit(&mut writer, &observations(0), 1).unwrap();
    assert_eq!(emitter.tracked(), 20);
    // Most rows change; the sweep rewrites them while the rest keep
    // their older records.
    let swept_state = observations(16);
    let swept = emitter.sweep_exact(&mut writer, &swept_state, 2).unwrap();
    assert_eq!(swept, 16, "only changed rows rewritten");
    // Pressure until rows actually lose their last record (measured,
    // not sized by arithmetic).
    let pad = serde_json::json!({"pad": "x".repeat(64)});
    for _ in 0..10_000 {
        if emitter.unretained_after(&writer, &swept_state, 0) > 0 {
            break;
        }
        writer.append("probe", pad.clone(), 2).unwrap();
    }
    let missing = 20 - retained_completed(&path).len();
    assert!(missing > 0, "pressure evicted rows before the assertion");
    assert_eq!(
        emitter.unretained_after(&writer, &swept_state, 0),
        missing,
        "the counter names exactly the rows without a record"
    );
    let tail = 512u64;
    writer.reserve(tail).unwrap();
    assert!(
        crate::inventory_events::combined_dump_fits(
            &crate::inventory_events::EdgeEmitter::new(),
            &crate::inventory_events::InstanceEmitter::new(),
            &emitter,
            &writer,
            tail,
        ),
        "one contiguous copy fits"
    );
    let dumped = emitter.dump_all(&mut writer, &swept_state, 2).unwrap();
    assert_eq!(dumped, 20);
    assert_eq!(
        emitter.unretained_after(&writer, &swept_state, tail),
        0,
        "the repair keeps every row past the tail"
    );
    drop(writer);
    let completed = retained_completed(&path);
    assert_eq!(completed.len(), 20);
    for (object, count) in &completed {
        let expected = if object - 1000 < 16 { 2 } else { 1 };
        assert_eq!(*count, expected, "retained rows equal the swept state");
    }
}

/// N11 remainder (fix round 2): the finish path threads the SAME
/// SELECTED publication through every convergence/count/bound step.
/// The current presentation names object#2 but the publisher retains
/// the stale object#1 selection (exact-byte refusal); under
/// retention pressure the swept object#1 row loses its record and
/// `ended` must disclose 1 unretained (the selected row) — never 0
/// (the current row, which was never swept).
#[test]
fn finish_counts_the_selected_stale_publication_not_the_current() {
    use crate::key_operation_projection::{
        MetadataBlock, MetadataField, ObjectObservations, ObjectRow, ObsBudgets, ObsStatus,
        ObservationPublisher, QueriesBlock,
    };

    fn row(object: u64) -> ObjectRow {
        let blank = MetadataField {
            status: "absent",
            scalar: None,
            curve: None,
            source: None,
            reason: None,
        };
        let block = MetadataBlock {
            class: blank,
            key_type: blank,
            token: blank,
            value_len: blank,
            modulus_bits: blank,
            ec_params: blank,
            parameter_set: blank,
        };
        ObjectRow {
            object,
            session: 7,
            origin: "observed",
            creation: None,
            birth: None,
            lifetime: "active",
            lifetime_reason: None,
            attribution: "valid",
            attribution_reason: None,
            requested: block,
            established: block,
            queries: QueriesBlock {
                class: "not_queried",
                key_type: "not_queried",
                token: "not_queried",
                value_len: "not_queried",
                modulus_bits: "not_queried",
                ec_params: "not_queried",
                parameter_set: "not_queried",
            },
            label: None,
            successful_references: 1,
            successful_key_references: 0,
            accessing_sessions: 1,
            creation_truncated: false,
        }
    }

    fn observations(revision: u64, object: u64, bytes: usize) -> ObjectObservations {
        ObjectObservations {
            revision,
            status: ObsStatus::Populated,
            reason: "none",
            sessions: Vec::new(),
            objects: vec![row(object)],
            key_operations: Vec::new(),
            unknown_key_operations: Vec::new(),
            unattributed: Vec::new(),
            gaps: Vec::new(),
            gaps_suppressed: 0,
            budgets: ObsBudgets {
                key_limit: 64,
                key_occupied: 0,
                key_refused: 0,
                object_limit: 65_536,
                object_occupied: 1,
                object_refused: 0,
                unknown_occupied: 0,
                encoded_bytes: bytes,
            },
        }
    }

    // The retained selection names object#1; the current presentation
    // names object#2 but refuses the exact-byte bound (stale).
    let old = observations(1, 1, 1000);
    let current = observations(u64::MAX, 2, 1001);
    let mut publisher = ObservationPublisher::with_byte_limit(old.budgets.encoded_bytes);
    publisher.publish(old);
    let mut state = StreamState::new();
    state.reference_key_publisher(publisher);
    let harness = harness(0, 0);
    let mut last = presentation(&harness);
    last.object_observations = current;
    // Retention too small for the swept row plus the terminal record:
    // the swept row must lose its record while `ended` survives.
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&path, 512, 2).unwrap();
    let mut text = Vec::new();
    let outcome = finish_output(
        None,
        &mut EventLogState::new(Some(writer)),
        &mut state,
        &last,
        false,
        false,
        &mut crate::inventory_output::WriterStdout(&mut text),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 0);
    assert_eq!(outcome.event_log_confirmed, Some(true));
    let mut swept_object = None;
    let mut ended = None;
    for line in retained_lines(&path) {
        if line["kind"] == "object_observed" {
            swept_object = Some(line["event"]["row"]["object"].as_u64().unwrap());
        }
        if line["kind"] == "ended" {
            ended = Some(line["event"].clone());
        }
    }
    assert_eq!(swept_object, None, "pressure evicted the swept row");
    let ended = ended.expect("the terminal record is retained");
    assert_eq!(
        ended["key_operation_events"], 1,
        "the sweep wrote the selected row"
    );
    assert_eq!(
        ended["key_operations_unretained"], 1,
        "the disclosure counts the SELECTED row, not the current one"
    );
}

/// N11 remainder (fix round 2, guard): when the stale selection fits
/// retention, nothing is unretained — threading the selected
/// publication must not over-count either.
#[test]
fn finish_with_fitting_stale_selection_discloses_nothing() {
    use crate::key_operation_projection::{
        MetadataBlock, MetadataField, ObjectObservations, ObjectRow, ObsBudgets, ObsStatus,
        ObservationPublisher, QueriesBlock,
    };

    fn row(object: u64) -> ObjectRow {
        let blank = MetadataField {
            status: "absent",
            scalar: None,
            curve: None,
            source: None,
            reason: None,
        };
        let block = MetadataBlock {
            class: blank,
            key_type: blank,
            token: blank,
            value_len: blank,
            modulus_bits: blank,
            ec_params: blank,
            parameter_set: blank,
        };
        ObjectRow {
            object,
            session: 7,
            origin: "observed",
            creation: None,
            birth: None,
            lifetime: "active",
            lifetime_reason: None,
            attribution: "valid",
            attribution_reason: None,
            requested: block,
            established: block,
            queries: QueriesBlock {
                class: "not_queried",
                key_type: "not_queried",
                token: "not_queried",
                value_len: "not_queried",
                modulus_bits: "not_queried",
                ec_params: "not_queried",
                parameter_set: "not_queried",
            },
            label: None,
            successful_references: 1,
            successful_key_references: 0,
            accessing_sessions: 1,
            creation_truncated: false,
        }
    }

    fn observations(revision: u64, object: u64, bytes: usize) -> ObjectObservations {
        ObjectObservations {
            revision,
            status: ObsStatus::Populated,
            reason: "none",
            sessions: Vec::new(),
            objects: vec![row(object)],
            key_operations: Vec::new(),
            unknown_key_operations: Vec::new(),
            unattributed: Vec::new(),
            gaps: Vec::new(),
            gaps_suppressed: 0,
            budgets: ObsBudgets {
                key_limit: 64,
                key_occupied: 0,
                key_refused: 0,
                object_limit: 65_536,
                object_occupied: 1,
                object_refused: 0,
                unknown_occupied: 0,
                encoded_bytes: bytes,
            },
        }
    }

    let old = observations(1, 1, 1000);
    let current = observations(u64::MAX, 2, 1001);
    let mut publisher = ObservationPublisher::with_byte_limit(old.budgets.encoded_bytes);
    publisher.publish(old);
    let mut state = StreamState::new();
    state.reference_key_publisher(publisher);
    let harness = harness(0, 0);
    let mut last = presentation(&harness);
    last.object_observations = current;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut text = Vec::new();
    let outcome = finish_output(
        None,
        &mut EventLogState::new(Some(writer)),
        &mut state,
        &last,
        false,
        false,
        &mut crate::inventory_output::WriterStdout(&mut text),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 0);
    assert_eq!(outcome.event_log_confirmed, Some(true));
    let mut swept_object = None;
    let mut ended = None;
    for line in retained_lines(&path) {
        if line["kind"] == "object_observed" {
            swept_object = Some(line["event"]["row"]["object"].as_u64().unwrap());
        }
        if line["kind"] == "ended" {
            ended = Some(line["event"].clone());
        }
    }
    assert_eq!(swept_object, Some(1), "the SELECTED row is swept");
    let ended = ended.expect("the terminal record is retained");
    assert_eq!(ended["key_operation_events"], 1);
    assert_eq!(
        ended["key_operations_unretained"], 0,
        "a fitting selection discloses nothing"
    );
}

// ==================== v0.7.2 F3: fold waits for terminal rows ====================

/// Kill one harness pid through the production reconcile path.
fn kill_pid(harness: &mut Harness, pid: u32, survivors: &[u32]) {
    harness.source().kill(pid);
    let observed: BTreeSet<u32> = survivors.iter().copied().collect();
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.advance(10);
}
