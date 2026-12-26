
#[test]
fn a_rejected_count_is_never_promoted_by_a_later_mapping() {
    // P3 finalization (sol#2): a bound row with no mapping edge
    // places its witness module-level and rejects its count; the
    // rejection finalizes — a mapping that appears later must not
    // promote the held count onto the new edge.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    // B is known to the attach set (admitted) but never projected:
    // no mapping edge exists for it.
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &b, &fx::offsets(2))),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    let endpoint_b = absorbed_b.delta.endpoints[0];
    native.scene.verdicts.extend(absorbed_b.verdicts);
    // B's first-use row binds through the cached identity with no
    // mapping staged at all.
    let row_b = WitnessRow::scripted(
        native.domain,
        41,
        1,
        endpoint_b.object,
        endpoint_b.id,
        7,
        210,
    );
    native.read(vec![row_b]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Premise: the witness went module-level (no edge to place on).
    let placement = native.scene.coordinator.registry.witness_placement();
    assert_eq!(
        (placement.edge, placement.module + placement.unresolved),
        (1, 1),
        "A's witness took its edge, B's went module-level: {placement:?}"
    );
    // The mapping appears later and the count advances: the rejected
    // count must not promote onto the new edge.
    native.scene.project_paths(7, &[&a_path, &b], 300);
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: endpoint_b.object,
        count: 9,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge_b = registry
        .edges()
        .find(|edge| {
            edge.caller == caller
                && registry
                    .module(edge.module)
                    .is_some_and(|module| module.paths.iter().any(|p| p.contains("b.so")))
        })
        .expect("the later mapping created the B edge");
    assert_eq!(
        edge_b.entry_count, 0,
        "the rejected count never promotes onto the later edge"
    );
    assert!(
        !matches!(registry.coverage(edge_b), UseCoverage::Counted { .. }),
        "the B edge never reads counted: {:?}",
        registry.coverage(edge_b)
    );
}

#[test]
fn a_previously_placed_ambiguous_count_suspends_without_retirement_authority() {
    // P3 finalization (sol#2): a shared-endpoint use both edges hold
    // reads ambiguous. Its successfully placed prefix remains recoverable
    // only through private retirement authority, absent from this fixture.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    // B shares A's first endpoint; both mappings commit up front,
    // so the committed snapshot itself reads ambiguous.
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module_with_targets(
                &native.scene.pins,
                &b,
                &[(&a_path, 0x1000)],
            )),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed_b.verdicts);
    let shared = native.scene.delta.endpoints[0];
    native.scene.project_paths(7, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    // The shared use with a risen first-sight count.
    let mut row = WitnessRow::scripted(native.domain, 41, 1, shared.object, shared.id, 7, 210);
    row.entry_count = 9;
    let key = PairKey::of(&row);
    native.read(vec![row]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Premise: the witness read ambiguous.
    let placement = native.scene.coordinator.registry.witness_placement();
    assert_eq!(
        placement.ambiguous, 1,
        "the shared-endpoint witness reads ambiguous: {placement:?}"
    );
    // The rejection suspends the previously placed exact pair.
    assert!(
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Suspended { .. })
        ),
        "the previously placed pair suspends: {:?}",
        native.scene.coordinator.pairs.pair_targets.get(&key)
    );
    assert!(
        native.scene.coordinator.pairs.pair_counts.contains_key(&key),
        "the recoverable exact pair keeps its bounded held maximum"
    );
    // Permanence: a later advance attributes nowhere.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 12,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    for edge in registry.edges().filter(|edge| edge.caller == caller) {
        let path = registry
            .module(edge.module)
            .map(|module| module.paths.iter().next().cloned().unwrap_or_default())
            .unwrap_or_default();
        let count = edge.entry_count;
        if path.contains("a.so") {
            assert_eq!(count, 1, "A keeps only its own first-sight count");
        } else {
            assert_eq!(count, 0, "B never carries the ambiguous use: {path}");
        }
    }
}

#[test]
fn persistent_refresh_failure_keeps_the_lower_bound_but_withholds_quiet() {
    // P1-5: after a successful positive read, persistent refresh
    // failures keep the observed count as a lower bound while the
    // coverage reads lossy — live AND terminal output withhold a
    // quiet claim over the stale count.
    use crate::inventory_present::{Activity, Presentation};
    let (mut native, caller) = NativeScene::new();
    // Production order: capture coverage begins before the reads, so
    // witness batches run the coverage half (health, freshness).
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    let edge_of = |native: &NativeScene| {
        let registry = &native.scene.coordinator.registry;
        let edge = registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the caller has its edge");
        (
            edge.entry_count,
            edge.entry_last_seen_ns,
            registry.coverage(edge),
        )
    };
    assert!(
        matches!(
            edge_of(&native).2,
            UseCoverage::Counted { lossy: false, .. }
        ),
        "a clean positive read is loss-free: {:?}",
        edge_of(&native).2
    );
    // Persistent refresh failures: reads carrying only the failure.
    for _ in 0..2 {
        let at = native.stamps.tick();
        let mut batch = witness_batch();
        batch.domain = native.domain;
        batch.read_failures = vec!["count refresh: lookup of cookie 41 failed".into()];
        batch.health.discovery_counters = Some([0; 5]);
        batch.health_read_ns = at;
        batch.rows_read_ns = at + 1;
        batch.counts_read_ns = at + 1;
        native.stage(NativeBatch::Witness(Box::new(batch)));
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    let (count, last_seen, coverage) = edge_of(&native);
    assert_eq!(count, 1, "the observed lower bound stands");
    assert!(
        matches!(coverage, UseCoverage::Counted { lossy: true, .. }),
        "failed refreshes publish lossy freshness: {coverage:?}"
    );
    // Live: the per-pass signal withholds quiet over the stale
    // count, window-free.
    let last_seen = last_seen.expect("the positive read left a last-seen");
    let live = Presentation::capture(&native.scene.coordinator, "s", 0, last_seen, 1);
    let activity = live
        .edges
        .iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has its edge")
        .activity;
    assert_eq!(
        activity,
        Activity::Lossy,
        "a stale count under failed refresh withholds quiet"
    );
    // Terminal: the loss survives the stop; the document keeps the
    // lower bound with lossy freshness, never quiet.
    let end_ns = last_seen + 2000;
    native.scene.coordinator.end_capture_coverage(end_ns);
    let document = crate::inventory::render_json(&native.scene.coordinator, "s", 0, end_ns, 1);
    assert_eq!(document["edges"][0]["entries"]["count"], 1);
    assert_eq!(
        document["edges"][0]["entries"]["coverage"]["lossy"], true,
        "{}",
        document["edges"][0]["entries"]["coverage"]
    );
    assert_ne!(
        document["edges"][0]["activity"], "quiet",
        "{}",
        document["edges"][0]
    );
}

#[test]
fn repeated_refresh_starvation_keeps_the_lower_bound_but_withholds_quiet() {
    // F1: after a successful positive read, repeated deadline
    // starvation of the refresh — no failures, no gaps, no sweep —
    // keeps the observed count as a lower bound while the coverage
    // reads lossy, so live output withholds a quiet claim over the
    // stale count.
    use crate::inventory_present::{Activity, Presentation};
    let (mut native, caller) = NativeScene::new();
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    let edge_of = |native: &NativeScene| {
        let registry = &native.scene.coordinator.registry;
        let edge = registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the caller has its edge");
        (
            edge.entry_count,
            edge.entry_last_seen_ns,
            registry.coverage(edge),
        )
    };
    assert!(
        matches!(
            edge_of(&native).2,
            UseCoverage::Counted { lossy: false, .. }
        ),
        "a clean positive read is loss-free: {:?}",
        edge_of(&native).2
    );
    // Repeated starvation: reads carrying only the starved flag.
    for _ in 0..2 {
        let at = native.stamps.tick();
        let mut batch = witness_batch();
        batch.domain = native.domain;
        batch.refresh_deadline_reached = true;
        batch.refresh_sweep_completed = false;
        batch.health.discovery_counters = Some([0; 5]);
        batch.health_read_ns = at;
        batch.rows_read_ns = at + 1;
        batch.counts_read_ns = at + 1;
        native.stage(NativeBatch::Witness(Box::new(batch)));
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    let (count, last_seen, coverage) = edge_of(&native);
    assert_eq!(count, 1, "the observed lower bound stands");
    assert!(
        matches!(coverage, UseCoverage::Counted { lossy: true, .. }),
        "starved refreshes publish lossy freshness: {coverage:?}"
    );
    let last_seen = last_seen.expect("the positive read left a last-seen");
    let live = Presentation::capture(&native.scene.coordinator, "s", 0, last_seen, 1);
    let activity = live
        .edges
        .iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has its edge")
        .activity;
    assert_eq!(
        activity,
        Activity::Lossy,
        "a stale count under starved refresh withholds quiet"
    );
}

#[test]
fn a_refresh_failure_beginning_after_stop_withholds_quiet() {
    // P1-5 terminal-first (sol#1 + astra#2): reads succeed while
    // live, then stop begins, and only the post-stop terminal
    // refresh fails. The stale count must demote to lossy — quiet
    // is withheld even though no live loss was ever recorded.
    use crate::inventory_present::{Activity, Presentation};
    let (mut native, caller) = NativeScene::new();
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    let edge_of = |native: &NativeScene| {
        let registry = &native.scene.coordinator.registry;
        let edge = registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the caller has its edge");
        (
            edge.entry_count,
            edge.entry_last_seen_ns,
            registry.coverage(edge),
        )
    };
    assert!(
        matches!(
            edge_of(&native).2,
            UseCoverage::Counted { lossy: false, .. }
        ),
        "live reads succeed loss-free: {:?}",
        edge_of(&native).2
    );
    // Stop begins (production order: the coverage ends before the
    // post-stop terminal refresh, inventory/capture.rs).
    let live_last_seen = edge_of(&native)
        .1
        .expect("the positive read left a last-seen");
    let end_ns = live_last_seen + 2000;
    native.scene.coordinator.end_capture_coverage(end_ns);
    // The terminal refresh fails after stop: reads carrying only
    // the failure, staged the way the terminal loop stages them.
    for _ in 0..2 {
        let at = native.stamps.tick();
        let mut batch = witness_batch();
        batch.domain = native.domain;
        batch.read_failures = vec!["count refresh: lookup of cookie 41 failed".into()];
        batch.health.discovery_counters = Some([0; 5]);
        batch.health_read_ns = at;
        batch.rows_read_ns = at + 1;
        batch.counts_read_ns = at + 1;
        native.stage(NativeBatch::Witness(Box::new(batch)));
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    let (count, _, coverage) = edge_of(&native);
    assert_eq!(count, 1, "the observed lower bound stands");
    assert!(
        matches!(coverage, UseCoverage::Counted { lossy: true, .. }),
        "a terminal-first refresh failure publishes lossy freshness: {coverage:?}"
    );
    // Terminal: the stale count withholds quiet.
    let live = Presentation::capture(&native.scene.coordinator, "s", 0, end_ns, 1);
    let activity = live
        .edges
        .iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has its edge")
        .activity;
    assert_eq!(
        activity,
        Activity::Lossy,
        "a stale count under failed terminal refresh withholds quiet"
    );
    let document = crate::inventory::render_json(&native.scene.coordinator, "s", 0, end_ns, 1);
    assert_eq!(document["edges"][0]["entries"]["count"], 1);
    assert_eq!(
        document["edges"][0]["entries"]["coverage"]["lossy"], true,
        "{}",
        document["edges"][0]["entries"]["coverage"]
    );
    assert_ne!(
        document["edges"][0]["activity"], "quiet",
        "{}",
        document["edges"][0]
    );
}

#[test]
fn per_pass_activity_reads_a_rise_then_quiet_on_unchanged_passes() {
    // ACT (Choice 3 re-rule): activity is per-pass ("rose since
    // previous pass"), pinned with production clock ordering: a rise
    // reads recently observed; following unchanged passes read quiet
    // (never a window echo); unreadable refreshes read lossy; a later
    // rise reads recently observed again.
    use crate::inventory_present::{Activity, Presentation};
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    // Production ordering: passes commit in stamp order, and every
    // presentation reads the pass it presents after it committed.
    // The signal is per-pass (window-free): only the pass sequence
    // orders it.
    let activity_of = |native: &NativeScene| {
        Presentation::capture(&native.scene.coordinator, "s", 0, 0, 1)
            .edges
            .into_iter()
            .find(|edge| edge.caller == caller)
            .expect("the caller has its edge")
            .activity
    };
    // Rising: first sight, then an advance.
    native.witness(vec![native.row(41, 1, 7, 100, 0)]);
    assert_eq!(
        activity_of(&native),
        Activity::RecentlyObserved,
        "first sight rose"
    );
    native.counts_read(Vec::new(), vec![(41, 1, 0, 6)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        activity_of(&native),
        Activity::RecentlyObserved,
        "the advance rose"
    );
    // Unchanged, then stale: quiet, whatever any window covers.
    for _ in 0..2 {
        native.read(Vec::new());
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    assert_eq!(
        activity_of(&native),
        Activity::Quiet,
        "unchanged passes read quiet, never a window echo"
    );
    // The dashboard display keeps its window: the stale rise still
    // reads recently observed on screen while in the trailing
    // window, quiet once past it.
    let display_of = |native: &NativeScene, now_ns: u64| {
        Presentation::capture_dashboard(
            &native.scene.coordinator,
            "s",
            0,
            now_ns,
            1,
            now_ns,
            crate::inventory_present::DASHBOARD_ACTIVITY_WINDOW_NS,
        )
        .edges
        .into_iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has its edge")
        .activity
    };
    let last_seen = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has its edge")
        .entry_last_seen_ns
        .expect("the rise left a last-seen");
    assert_eq!(
        display_of(&native, last_seen + 1_000),
        Activity::RecentlyObserved,
        "the display keeps window recency"
    );
    assert_eq!(
        display_of(
            &native,
            last_seen + crate::inventory_present::DASHBOARD_ACTIVITY_WINDOW_NS + 1
        ),
        Activity::Quiet,
        "the display goes quiet past its window"
    );
    // Unreadable: the refresh fails persistently.
    native
        .scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    for _ in 0..2 {
        let at = native.stamps.tick();
        let mut batch = witness_batch();
        batch.domain = native.domain;
        batch.read_failures = vec!["count refresh: lookup of cookie 41 failed".into()];
        batch.health.discovery_counters = Some([0; 5]);
        batch.health_read_ns = at;
        batch.rows_read_ns = at + 1;
        batch.counts_read_ns = at + 1;
        native.stage(NativeBatch::Witness(Box::new(batch)));
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    assert_eq!(
        activity_of(&native),
        Activity::Lossy,
        "unreadable refreshes withhold quiet"
    );
    // A later rise beats lossy.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 12)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        activity_of(&native),
        Activity::RecentlyObserved,
        "a fresh rise beats lossy"
    );
}

#[test]
fn native_counts_render_identically_in_json_jsonl_and_dashboard() {
    // C7 C4 three-consumer equality: a natively counted edge —
    // count, coverage, observation, activity — reads the same in
    // the JSON document, the JSONL edge event, the pager snapshot,
    // and the dashboard frame.
    use crate::inventory_dashboard::{
        DashboardState, DisplayFrame, LogTail, Viewport, render_frame,
    };
    use crate::inventory_present::{
        Presentation, coverage_label_at, entries_display, render_snapshot_with_verbosity,
    };
    let (mut native, _) = NativeScene::new();
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 100, 0);
    row.entry_count = 4;
    native.witness(vec![row]);
    native.counts_read(Vec::new(), vec![(41, 1, 0, 9)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&native.scene.coordinator, "native", 0, 2000, 1);
    let document = crate::inventory::render_json(&native.scene.coordinator, "native", 0, 2000, 1);
    assert_eq!(presentation.edges.len(), 1);
    let edge = &presentation.edges[0];
    let edge_json = &document["edges"][0];
    assert_eq!(edge_json["entries"]["count"], 9);
    assert_eq!(edge_json["entries"]["coverage"]["state"], "counted");
    assert_eq!(edge_json["entries"]["coverage"]["since_ns"], 100);
    assert_eq!(edge_json["entries"]["coverage"]["lossy"], false);
    assert_eq!(edge_json["entries"]["observation"], "observed");
    assert_eq!(edge_json["entries"]["last_seen_ns"], 1071);
    assert_eq!(edge.activity.label(), "recently observed");
    assert_eq!(edge.capture.label(), "armed");
    // JSONL: the edge event carries the JSON edge verbatim.
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("events.jsonl");
    let mut writer = crate::inventory_events::EventWriter::create(&path, 1 << 20, 5).unwrap();
    crate::inventory_events::emit_snapshot_as_events(&mut writer, &presentation, 1).unwrap();
    drop(writer);
    let body = std::fs::read_to_string(&path).unwrap();
    let events: Vec<serde_json::Value> = body
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["kind"] == "edge_observed")
        .map(|line| line["event"].clone())
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["entries"], edge_json["entries"]);
    assert_eq!(events[0]["activity"], "recently observed");
    assert_eq!(events[0]["capture"], "armed");
    // Pager snapshot and dashboard frame: the same labels.
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let label = coverage_label_at(&edge.coverage, None, presentation.ended_ns);
    let line = snapshot
        .lines()
        .find(|line| {
            line.starts_with(&format!(
                "edge {} -> {} ",
                edge.caller.label(),
                edge.module.label()
            ))
        })
        .unwrap();
    assert!(line.contains(&format!("coverage {label}")), "{line}");
    assert_eq!(entries_display(edge), "9");
    let mut tail = LogTail::bounded();
    tail.push("p11scope: pass 1: 1 scanned (1 native, 0 scan-pinned)");
    // The frame reads the dashboard display's windowed view.
    let display = Presentation::capture_dashboard(
        &native.scene.coordinator,
        "native",
        0,
        2000,
        1,
        2000,
        crate::inventory_present::DASHBOARD_ACTIVITY_WINDOW_NS,
    );
    let frame = DisplayFrame {
        presentation: std::sync::Arc::new(display),
        log: tail.snapshot(),
    };
    let text = String::from_utf8(render_frame(
        &frame,
        Viewport {
            width: 200,
            height: 120,
        },
        &DashboardState::new(),
    ))
    .unwrap()
    .replace("\x1b[H", "")
    .replace("\x1b[K", "");
    assert!(text.contains("entries 9"), "{text}");
    assert!(text.contains("activity recently observed"), "{text}");
    assert!(text.contains("capture armed"), "{text}");
}

#[test]
fn integrity_rows_and_unresolved_endpoints_are_gaps() {
    let (mut native, _) = NativeScene::new();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.health.discovery_counters = Some([0; 5]);
    batch.integrity_total = 1;
    batch
        .integrity
        .push(crate::attach::capture::WitnessIntegrity {
            key: p11scope_ebpf_common::inventory_callers::CallerObjectKey {
                image: ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1,
                },
                object_id: 0,
                reserved: 0,
            },
            value: None,
            reason: "scripted".into(),
        });
    // An endpoint the attach set never admitted.
    batch.rows.push(WitnessRow::scripted(
        native.domain,
        41,
        1,
        native.scene.delta.endpoints[0].object,
        EndpointId(9),
        9,
        100,
    ));
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.drain();
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    let subjects = native.gap_subjects();
    assert!(subjects.contains(&"native witness rows failed validation".to_string()));
    assert!(subjects.contains(&"native witness without a module".to_string()));
    assert_eq!(native.module_unbound(), None);
    assert_eq!(
        native.scene.coordinator.registry.witness_census().integrity,
        1
    );
    // M3/M4: the unresolved row is counted where it went, the counts
    // reconcile with the census, and no gap reads as attribution.
    let registry = &native.scene.coordinator.registry;
    let census = registry.witness_census();
    let placement = registry.witness_placement();
    assert_eq!(placement.unresolved, 1);
    assert_eq!(placement.total(), census.bound + census.unbound_total());
    assert!(registry.gaps().iter().all(|gap| gap.pid.is_none()));
}

#[test]
fn finish_decides_every_waiting_row_unbound() {
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.read(vec![row]);
    let receipt = native.stage(NativeBatch::Finish {
        domain: native.domain,
    });
    assert_eq!(receipt.decided, 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(!native.scene.coverage(caller).is_witnessed());
    assert_eq!(
        native
            .module_unbound()
            .unwrap()
            .reasons
            .get("evidence_incomplete"),
        Some(&1)
    );
}

/// Answers one ticket for every pin of one domain (self-process tests).
struct OneTicket {
    domain: NativeDomainId,
    ticket: u64,
}

impl NativeIdentity<crate::process::PidPin> for OneTicket {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, _: &crate::process::PidPin) -> CookieQuery {
        if domain == self.domain {
            CookieQuery::Cookie(DomainCookie::scripted(domain, self.ticket))
        } else {
            CookieQuery::Unavailable("another domain".into())
        }
    }
}

#[test]
fn a_native_owner_gets_the_exec_proof_and_its_caller_still_retires() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let now = crate::discovery::caller_registry::now_ns();
    let caller = coordinator
        .test_open_native_owner(pid, fixture_image(pid).unwrap(), &mut FixtureImages, now)
        .unwrap();
    let domain = NativeDomainId::mint();
    let mut identity = OneTicket { domain, ticket: 41 };
    let object = crate::discovery::inventory_attach_set::AttachObjectId::scripted(0);
    let stamps = Stamps::from(now);
    coordinator
        .binder
        .note_exec_coverage(ExecCoverage::scripted(domain, 0));
    let mut stage = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                     rows: Vec<WitnessRow>| {
        let mut events = Vec::new();
        for batch in [
            stamps.read(domain, rows),
            stamps.drain(domain),
            stamps.read(domain, Vec::new()),
        ] {
            events.extend(
                coordinator
                    .stage_native(batch, &mut identity, now + 10)
                    .events,
            );
        }
        events
    };
    let bound = WitnessRow::scripted(domain, 41, 1, object, EndpointId(0), pid, now + 1);
    assert!(stage(&mut coordinator, vec![bound]).is_empty());
    let later = WitnessRow::scripted(domain, 41, 2, object, EndpointId(1), pid, now + 2);
    let events = stage(&mut coordinator, vec![later]);
    assert!(
        matches!(events.as_slice(), [CallerEvent::ExecRetired { old, .. }] if *old == caller),
        "{events:?}"
    );
    coordinator.commit_batch(false).unwrap();
    assert!(
        !coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native exec proof not applied"),
        "the lifecycle adapter applies the proof: {:?}",
        coordinator.registry().gaps()
    );
    let owner = coordinator.owner_of(caller).unwrap();
    assert_eq!(
        coordinator
            .engine
            .inventory_owner_epochs(owner)
            .unwrap()
            .image_state,
        ImageCheck::Changed,
        "the proved old owner is invalidated"
    );
    assert!(coordinator.adapter().record(caller).unwrap().retired);
}
