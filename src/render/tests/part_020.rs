
// Nullable-pairs snapshot/ledger arms, rendered through the
// production streamer + envelope path exactly as the seal sites
// build documents: evidence_envelope(base, snapshot, ledger)
// under StreamedProfileReport / StreamedMetricsReport,
// materialized with to_value. profile_json/json() are this path
// with (None, None); every arm shares these helpers so the none
// arms cannot drift from the snapshot arms.
fn nullable_streamed_profile(
    reports: &[crate::metrics::SlotReport],
    ev: &Evidence,
    state: &crate::semantics::State,
    capture: &CaptureMeta,
    snapshot_opt: Option<&crate::metrics::CaptureSnapshot>,
    ledger_opt: Option<&crate::metrics::selected_detail_driver::SelectionLedger>,
) -> serde_json::Value {
    let versioned = VersionedEvidence::wrap(ev);
    let base = versioned.evidence();
    let envelope = super::evidence_envelope(versioned.into_value(), snapshot_opt, ledger_opt);
    let streamer = super::StreamedProfileReport::new(
        reports, base, &envelope, state, capture, None, false, false,
    );
    serde_json::to_value(&streamer).expect("the profile streamer serializes to a value")
}

fn nullable_streamed_metrics(
    reports: &[crate::metrics::SlotReport],
    ev: &Evidence,
    capture: &CaptureMeta,
    snapshot_opt: Option<&crate::metrics::CaptureSnapshot>,
    ledger_opt: Option<&crate::metrics::selected_detail_driver::SelectionLedger>,
) -> serde_json::Value {
    let envelope = super::evidence_envelope(
        super::metrics_evidence_base_value(ev),
        snapshot_opt,
        ledger_opt,
    );
    let streamer =
        super::StreamedMetricsReport::new(reports, ev, &envelope, capture, None, false, false);
    serde_json::to_value(&streamer).expect("the metrics streamer serializes to a value")
}

// The snapshot mode matches the rows' mode: the counter mode is
// capture-wide, so a snapshot arm with mixed modes is a document
// the producer can never emit (the schema's latency conditionals
// pin every row's latency shape to the collection mode).
fn nullable_fresh_snapshot(mode: CounterMode) -> crate::metrics::CaptureSnapshot {
    let mut fixture = crate::metrics::ConsumerFixture::new();
    fixture
        .fresh(mode, 1, 5, None)
        .expect("counter fixture yields a snapshot")
}

fn nullable_stale_snapshot() -> crate::metrics::CaptureSnapshot {
    // A faulted re-read at the same generation: the last read went
    // stale, so health renders null, and the partial read carries
    // named bank gaps (see
    // counter_bank_gaps_publish_partial_with_named_counts).
    let mut fixture = crate::metrics::ConsumerFixture::new();
    fixture
        .fresh(CounterMode::Counts, 1, 5, None)
        .expect("counter fixture yields a snapshot");
    fixture
        .fresh(
            CounterMode::Counts,
            1,
            9,
            Some(crate::metrics::ConsumerFault::BankGaps),
        )
        .expect("faulted re-read yields a stale snapshot")
}

fn nullable_legacy_snapshot() -> crate::metrics::CaptureSnapshot {
    crate::metrics::CaptureSnapshot::degraded_legacy(
        "legacy_slots",
        "fixture legacy gaps".to_string(),
    )
}

// Selected-detail ledgers come from the shared K0 fixture
// builders (the same healthy/refused windows the K0 tests
// construct): selection plus aggregate/detail on a clean close,
// a bare refused selection otherwise. Production K0 records no
// window events and joins no lineage.
fn nullable_k0_ledger(
    mode: CounterMode,
) -> crate::metrics::selected_detail_driver::SelectionLedger {
    crate::metrics::selected_detail_driver::k0_fixtures::k0_healthy_ledger(mode)
}

fn nullable_k0_refused_ledger() -> crate::metrics::selected_detail_driver::SelectionLedger {
    crate::metrics::selected_detail_driver::k0_fixtures::k0_refused_ledger()
}

fn nullable_k0_selection(document: &serde_json::Value) -> &serde_json::Value {
    document["evidence"]["selected_detail"]
        .get("selection")
        .expect("a passed ledger always records its selection attempt")
}

#[test]
fn profile_none_pair() {
    // Profile rows come from legacy reads, which are always
    // latency-mode; null latency lives in the metrics counter
    // arms instead.
    let mut rows = reports_fixture();
    rows[0].module = None;
    let mut second = report("C_Verify", 1, 0, false);
    second.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 71,
        identity: crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 71),
        sha256: None,
    });
    rows.push(second);
    for row in &mut rows {
        row.mode = CounterMode::Latency;
    }
    let mut capture = capture_fixture();
    capture.caller = Some(nullable_caller_none());
    let ev = nullable_evidence_none();
    let document =
        nullable_streamed_profile(&rows, &ev, &state_fixture(), &capture, None, None);
    assert!(
        document["functions"][0]["latency_ns"].is_object(),
        "legacy profile rows render latency objects"
    );
    assert!(
        document["capture"]["caller"]["exe"].is_null(),
        "unreadable exe renders null"
    );
    assert!(
        document["evidence"].get("counter_collection").is_none(),
        "the profile lane never carries counter snapshots"
    );
    assert!(
        document["evidence"].get("selected_detail").is_none(),
        "the profile lane never passes a ledger"
    );
    nullable_check_pair("profile-none", &document);
}

#[test]
fn profile_some_pair() {
    let mut rows = reports_fixture();
    rows[0].mode = p11scope_ebpf_common::CounterMode::Latency;
    rows[0].module = Some(crate::plan::ModuleId(8));
    rows[0].target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 71,
        identity: crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 71),
        sha256: Some("3".repeat(64)),
    });
    rows[0].total_ns = 50;
    rows[0].max_ns = 9;
    rows[0].buckets[10] = 5;
    rows[0].rv_counts.insert(0, 3);
    let mut init_ok = report("C_Initialize", 2, 0, false);
    init_ok.mode = p11scope_ebpf_common::CounterMode::Counts;
    init_ok.rv_counts.insert(0, 2);
    rows.push(init_ok);
    let mut init_err = report("C_Initialize", 1, 0, false);
    init_err.mode = p11scope_ebpf_common::CounterMode::Counts;
    init_err.rv_counts.insert(0xDEAD, 1);
    rows.push(init_err);
    let mut capture = capture_fixture();
    capture.caller = Some(nullable_caller_some(Some("/opt/target/execed".to_string())));
    // Uniform latency capture: profile rows always come from
    // legacy reads. No counter snapshot and no ledger ever reach
    // the profile lane.
    for row in &mut rows {
        row.mode = CounterMode::Latency;
    }
    let ev = nullable_evidence_some();
    let document =
        nullable_streamed_profile(&rows, &ev, &state_fixture(), &capture, None, None);
    assert!(
        document["functions"][0]["latency_ns"].is_object(),
        "latency mode renders a latency object"
    );
    assert!(
        document["evidence"].get("counter_collection").is_none(),
        "the profile lane never carries counter snapshots"
    );
    assert!(
        document["evidence"].get("selected_detail").is_none(),
        "the profile lane never passes a ledger"
    );
    nullable_check_pair("profile-some", &document);
}

#[test]
fn profile_legacy_pair() {
    // A failed legacy read seals a degraded snapshot with no
    // rows; the gaps render as legacy_collection.
    let rows: Vec<crate::metrics::SlotReport> = Vec::new();
    let mut capture = capture_fixture();
    capture.caller = Some(nullable_caller_none());
    let ev = nullable_evidence_none();
    let snapshot = nullable_legacy_snapshot();
    let document = nullable_streamed_profile(
        &rows,
        &ev,
        &state_fixture(),
        &capture,
        Some(&snapshot),
        None,
    );
    assert!(
        document["functions"]
            .as_array()
            .expect("functions")
            .is_empty(),
        "a degraded snapshot carries no rows"
    );
    assert!(
        document["evidence"]["legacy_collection"].is_object(),
        "a legacy snapshot carries legacy_collection"
    );
    assert!(
        document["evidence"].get("counter_collection").is_none(),
        "a legacy snapshot carries no counter_collection"
    );
    nullable_check_pair("profile-legacy", &document);
}

#[test]
fn metrics_none_pair() {
    // A counts run whose terminal read failed: no snapshot, no
    // ledger, aggregate-only privacy. The null-latency baseline.
    let mut rows = reports_fixture();
    rows[0].mode = p11scope_ebpf_common::CounterMode::Counts;
    rows[0].module = None;
    let mut capture = capture_fixture();
    capture.caller = None;
    capture.policy = CapturePolicy::Counter(CounterMode::Counts);
    let ev = nullable_evidence_none();
    let document = nullable_streamed_metrics(&rows, &ev, &capture, None, None);
    assert!(
        document["capture"].get("caller").is_none(),
        "missing caller omits the key"
    );
    assert!(
        document["evidence"].get("counter_collection").is_none(),
        "no snapshot means no counter_collection"
    );
    assert_eq!(
        document["capture"]["privacy_mode"], "aggregate-only",
        "a counter run renders aggregate-only privacy"
    );
    nullable_check_pair("metrics-none", &document);
}

#[test]
fn metrics_some_pair() {
    let mut rows = reports_fixture();
    rows[0].mode = p11scope_ebpf_common::CounterMode::Timestamps;
    rows[0].module = Some(crate::plan::ModuleId(8));
    let mut capture = capture_fixture();
    capture.caller = Some(nullable_caller_some(None));
    capture.policy = CapturePolicy::Counter(CounterMode::Timestamps);
    // Uniform timestamps capture: every row shares the snapshot mode.
    for row in &mut rows {
        row.mode = CounterMode::Timestamps;
    }
    let ev = nullable_evidence_some();
    let snapshot = nullable_fresh_snapshot(CounterMode::Timestamps);
    let ledger = nullable_k0_ledger(CounterMode::Timestamps);
    let document =
        nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
    assert!(
        document["functions"][0]["latency_ns"]["p50"].is_null(),
        "timestamps mode renders null percentiles"
    );
    assert_eq!(
        document["evidence"]["counter_collection"]["mode"], "timestamps",
        "the snapshot mode matches the rows"
    );
    assert!(
        document["evidence"]["counter_collection"].is_object(),
        "a fresh snapshot carries counter_collection"
    );
    assert!(
        nullable_k0_selection(&document).is_object(),
        "a clean K0 close records its selection"
    );
    assert!(
        document["evidence"]["selected_detail"]["aggregate"].is_object(),
        "a clean K0 close renders aggregate"
    );
    assert_eq!(
        document["evidence"]["selected_detail"]["detail"]["mode"], "timestamps",
        "the K0 detail carries the capture mode"
    );
    assert_eq!(
        document["evidence"]["selected_detail"]["aggregate"]["mode"], "timestamps",
        "the K0 aggregate carries the capture mode"
    );
    assert!(
        document["evidence"]["selected_detail"]["events"]
            .as_array()
            .expect("K0 renders an events array")
            .is_empty(),
        "production K0 records no window events"
    );
    nullable_check_pair("metrics-some", &document);
}

#[test]
fn metrics_stale_pair() {
    let mut rows = reports_fixture();
    rows[0].mode = p11scope_ebpf_common::CounterMode::Counts;
    rows[0].module = None;
    let mut capture = capture_fixture();
    capture.caller = None;
    capture.policy = CapturePolicy::Counter(CounterMode::Counts);
    let ev = nullable_evidence_none();
    let snapshot = nullable_stale_snapshot();
    let ledger = nullable_k0_ledger(CounterMode::Counts);
    let document =
        nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
    assert!(
        document["evidence"]["counter_collection"]["health"].is_null(),
        "a stale read renders null health"
    );
    assert!(
        document["evidence"]["counter_collection"]["bank_gaps"].is_object(),
        "the partial stale read names its bank gaps"
    );
    assert!(
        nullable_k0_selection(&document).is_object(),
        "a clean K0 close records its selection"
    );
    assert_eq!(
        document["evidence"]["selected_detail"]["detail"]["mode"], "counts",
        "the K0 detail carries the capture mode"
    );
    assert_eq!(
        document["evidence"]["selected_detail"]["aggregate"]["mode"], "counts",
        "the K0 aggregate carries the capture mode"
    );
    nullable_check_pair("metrics-stale", &document);
}

#[test]
fn metrics_k0_latency_pair() {
    let mut rows = reports_fixture();
    rows[0].mode = p11scope_ebpf_common::CounterMode::Latency;
    rows[0].module = Some(crate::plan::ModuleId(8));
    let mut capture = capture_fixture();
    capture.caller = Some(nullable_caller_some(None));
    capture.policy = CapturePolicy::Counter(CounterMode::Latency);
    for row in &mut rows {
        row.mode = CounterMode::Latency;
    }
    let ev = nullable_evidence_some();
    let snapshot = nullable_fresh_snapshot(CounterMode::Latency);
    let ledger = nullable_k0_ledger(CounterMode::Latency);
    let document =
        nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
    assert!(
        document["functions"][0]["latency_ns"].is_object(),
        "latency mode renders a latency object"
    );
    assert_eq!(
        document["evidence"]["selected_detail"]["detail"]["mode"], "latency",
        "the K0 detail carries the capture mode"
    );
    assert_eq!(
        document["evidence"]["selected_detail"]["aggregate"]["mode"], "latency",
        "the K0 aggregate carries the capture mode"
    );
    assert!(
        nullable_k0_selection(&document).is_object(),
        "a clean K0 close records its selection"
    );
    nullable_check_pair("metrics-k0-latency", &document);
}

#[test]
fn metrics_k0_refused_pair() {
    // The name resolves nowhere: the selection records with a
    // named refusal, no window opens, no aggregate/detail render.
    let mut rows = reports_fixture();
    rows[0].mode = p11scope_ebpf_common::CounterMode::Counts;
    rows[0].module = None;
    let mut capture = capture_fixture();
    capture.caller = None;
    capture.policy = CapturePolicy::Counter(CounterMode::Counts);
    let ev = nullable_evidence_none();
    let snapshot = nullable_fresh_snapshot(CounterMode::Counts);
    let ledger = nullable_k0_refused_ledger();
    let document =
        nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), Some(&ledger));
    assert!(
        nullable_k0_selection(&document)["refusal"].is_string(),
        "a refused selection names its refusal"
    );
    assert!(
        document["evidence"]["selected_detail"]
            .get("aggregate")
            .is_none(),
        "no window means no aggregate"
    );
    assert!(
        document["evidence"]["selected_detail"]
            .get("detail")
            .is_none(),
        "no window means no detail"
    );
    nullable_check_pair("metrics-k0-refused", &document);
}

#[test]
fn metrics_legacy_pair() {
    // An aggregate-only run whose legacy read failed: a degraded
    // snapshot with no rows; the gaps render as legacy_collection.
    let rows: Vec<crate::metrics::SlotReport> = Vec::new();
    let mut capture = capture_fixture();
    capture.caller = None;
    capture.policy = CapturePolicy::AggregateOnly;
    let ev = nullable_evidence_none();
    let snapshot = nullable_legacy_snapshot();
    let document = nullable_streamed_metrics(&rows, &ev, &capture, Some(&snapshot), None);
    assert!(
        document["functions"]
            .as_array()
            .expect("functions")
            .is_empty(),
        "a degraded snapshot carries no rows"
    );
    assert!(
        document["evidence"]["legacy_collection"].is_object(),
        "a legacy snapshot carries legacy_collection"
    );
    assert!(
        document["evidence"].get("counter_collection").is_none(),
        "a legacy snapshot carries no counter_collection"
    );
    nullable_check_pair("metrics-legacy", &document);
}

#[test]
fn internal_calls_text_preserves_an_explicit_zero_column() {
    use crate::cli::TextVerbosity::{Concise, Quiet};

    let frame = |reports: &[SlotReport], verbosity, count_internal| {
        live_scoped_with_internal(
            reports,
            &evidence(),
            Duration::ZERO,
            "owned",
            "profile",
            CapturePolicy::Allowlisted,
            "pid",
            &BTreeMap::new(),
            verbosity,
            &crate::semantics::SessionStats::default(),
            &BTreeMap::new(),
            count_internal,
        )
    };
    let reports = [internal_report("C_Sign", 3, 0)];
    let legend =
        "INTERNAL = suppressed same-provider calls (--count-internal-calls); never in CALLS.";
    for enabled in [true, false] {
        let text = frame(&reports, Concise, enabled);
        let mut lines = text
            .lines()
            .skip_while(|line| !line.starts_with("FUNCTION "));
        let header = lines.next().unwrap().split_whitespace().collect::<Vec<_>>();
        let row = lines.next().unwrap().split_whitespace().collect::<Vec<_>>();
        let mut columns = vec![
            "FUNCTION",
            "PROVIDER",
            "CALLS",
            "ERR",
            "p50~",
            "p95~",
            "p99~",
            "IN-FLIGHT",
        ];
        let mut cells = vec!["C_Sign", "unknown", "3", "0", "-", "-", "-", "0"];
        if enabled {
            columns.push("INTERNAL");
            cells.push("0");
        }
        assert_eq!(header, columns);
        assert_eq!(row, cells);
        assert_eq!(
            text.lines().filter(|line| *line == legend).count(),
            usize::from(enabled)
        );
    }
    for text in [
        frame(&reports, Quiet, true),
        frame(&[], Concise, true),
        frame(&[internal_report("C_Sign", 0, 0)], Concise, true),
    ] {
        assert!(
            !text
                .lines()
                .any(|line| line.starts_with("FUNCTION ") || line == legend)
        );
    }
    let hidden = frame(&[internal_report("C_Sign", 0, 1)], Concise, false);
    assert!(!hidden.lines().any(|line| line.starts_with("FUNCTION ")));
    for (report, calls, flight, internal) in [
        (internal_report("C_Sign", 0, 1), "0", "0", "1"),
        (internal_report("C_Sign", 1, 0), "1", "0", "0"),
        (internal_report("C_Sign", 1, 7), "1", "0", "7"),
        (report("C_Sign", 0, 1, false), "0", "1", "0"),
    ] {
        let shown = frame(&[report], Concise, true);
        let row = shown
            .lines()
            .find(|line| line.starts_with("C_Sign "))
            .unwrap();
        assert_eq!(
            row.split_whitespace().collect::<Vec<_>>(),
            [
                "C_Sign", "unknown", calls, "0", "-", "-", "-", flight, internal
            ]
        );
    }
}

/// A system-wide metrics capture says how late a first provider may be found,
/// and "no provider files found" never stands alone there.
#[test]
fn a_system_metrics_capture_names_the_late_first_provider() {
    use crate::cli::TextVerbosity::{Concise, Quiet, Verbose};
    let mut without = evidence();
    without.discovery.modules.clear();
    without.slots = 0;
    without.active_slots = 0;
    without.verdict();
    let with = evidence();
    assert!(!with.discovery.modules.is_empty());
    let says = |ev: &Evidence, mode, scope, verbosity| {
        live_scoped_with_verbosity(
            &[],
            ev,
            Duration::ZERO,
            "/opt/p11.so",
            mode,
            CapturePolicy::Allowlisted,
            scope,
            &BTreeMap::new(),
            verbosity,
        )
        .lines()
        .any(|line| line == LATE_FIRST_PROVIDER_LINE)
    };
    let mut listed = evidence();
    listed.discovery.modules.clear();
    listed.discovery.discovery_mode = Some("module-only".into());
    for verbosity in [Quiet, Concise, Verbose] {
        assert!(!says(&listed, "metrics", "system", verbosity));
        assert!(says(&without, "metrics", "system", verbosity));
        assert_eq!(says(&with, "metrics", "system", verbosity), verbosity != Quiet);
        assert!(!says(&without, "profile", "system", verbosity));
        assert!(!says(&without, "metrics", "pid", verbosity));
    }
}
