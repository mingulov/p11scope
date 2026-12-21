
/// Runs `body` in a forked-off test child with a bounded watchdog, so a
/// hung stage cannot hang the campaign. The child re-executes this exact
/// ignored test with `SOFT1024_CHILD` set, runs `body`, then prints its
/// done marker. The parent captures the child's output and requires the
/// marker plus `1 passed`; a skipped or filtered child fails the parent.
/// Child output stays small (one libtest summary plus the marker), so the
/// parent reads the pipes after exit; a child that ever fills a pipe
/// blocks into the watchdog and fails loudly instead of hanging.
fn soft1024_cell(cell: &str, test: &str, deadline_secs: u64, body: impl FnOnce()) {
    if let Some(requested) = std::env::var_os(SOFT1024_CHILD) {
        if requested == cell {
            body();
            print!("{}", soft1024_child_marker_line(cell));
        }
        return;
    }
    struct Reaped(std::process::Child);
    impl Drop for Reaped {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    let start = std::time::Instant::now();
    let deadline = start + std::time::Duration::from_secs(deadline_secs);
    let mut child = Reaped(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                test,
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(SOFT1024_CHILD, cell)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            let mut stdout = String::new();
            if let Some(mut pipe) = child.0.stdout.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut stdout);
            }
            let mut stderr = String::new();
            if let Some(mut pipe) = child.0.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
            }
            assert!(
                soft1024_child_output_ok(cell, status.success(), &stdout),
                "soft-1024 cell {cell} failed: status={status} \
                     stdout_tail={:?} stderr_tail={:?}",
                soft1024_tail(&stdout, 2000),
                soft1024_tail(&stderr, 2000),
            );
            return;
        }
        if std::time::Instant::now() >= deadline {
            let pid = child.0.id();
            child.0.kill().unwrap();
            let status = child.0.wait().unwrap();
            panic!(
                "soft-1024 watchdog expired: {cell}, owned_pid={pid}, \
                     elapsed={:?}, killed=true reaped=true status={status}",
                start.elapsed()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn soft1024_cell_rejects_child_that_ran_nothing() {
    // A child filtered to zero tests exits 0 with "0 passed"; the
    // parent must fail that, never pass vacuously. Uses a test name
    // that matches nothing, so the body can never run.
    let result = std::panic::catch_unwind(|| {
        soft1024_cell("probe-none", "this::test::does::not::exist", 60, || {
            panic!("the body must never run in a filtered child");
        });
    });
    assert!(
        result.is_err(),
        "a soft-1024 child that ran zero tests must fail the parent"
    );
}

#[test]
fn soft1024_output_check_accepts_marker_and_one_passed() {
    let stdout = "running 1 test\ntest metrics::counter_reader::tests::cell ... ok\n\
            P11SCOPE_SOFT1024_CHILD_DONE raise\n\
            test result: ok. 1 passed; 0 failed; 0 ignored; finished in 0.01s\n";
    assert!(soft1024_child_output_ok("raise", true, stdout));
}

#[test]
fn soft1024_output_check_rejects_skipped_or_filtered_child() {
    // The a2-7a root shape: exit 0, no marker, zero passed.
    let filtered = "running 1 test\ntest metrics::counter_reader::tests::cell ... ignored\n\
            test result: ok. 0 passed; 0 failed; 1 ignored; finished in 0.00s\n";
    assert!(!soft1024_child_output_ok("raise", true, filtered));
    // A failed child never passes, even with marker and count.
    let failed =
        "P11SCOPE_SOFT1024_CHILD_DONE raise\ntest result: FAILED. 0 passed; 1 failed\n";
    assert!(!soft1024_child_output_ok("raise", false, failed));
    // Marker without the passed count, and count without the marker.
    let uncounted = "P11SCOPE_SOFT1024_CHILD_DONE raise\n\
            test result: ok. 0 passed; 0 failed; 1 ignored\n";
    assert!(!soft1024_child_output_ok("raise", true, uncounted));
    let unmarked = "test result: ok. 1 passed; 0 failed; 0 ignored; finished in 0.01s\n";
    assert!(!soft1024_child_output_ok("raise", true, unmarked));
    // Another cell's marker does not satisfy this cell.
    let foreign = "P11SCOPE_SOFT1024_CHILD_DONE bypass\n\
            test result: ok. 1 passed; 0 failed; 0 ignored\n";
    assert!(!soft1024_child_output_ok("raise", true, foreign));
}

#[test]
fn soft1024_marker_matches_on_its_own_nocapture_line() {
    // Under `--nocapture`, libtest prints `test <name> ... ` with no
    // trailing newline, so the child's marker bytes land on that
    // progress line unless they start their own. The parent keeps its
    // exact-line match, so the marker must match inside this stream.
    let progress = "test metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64 ... ";
    let stdout = format!(
        "running 1 test\n{progress}{}ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; finished in 0.01s\n",
        soft1024_child_marker_line("raise")
    );
    assert!(
        soft1024_child_output_ok("raise", true, &stdout),
        "the done marker must match exactly inside a nocapture stream: {stdout:?}"
    );
    // The interleaved root shape stays rejected: pinning the parent's
    // strictness is what makes the marker's own line load-bearing.
    let interleaved = format!(
        "running 1 test\n{progress}{SOFT1024_DONE_MARKER} raise\nok\n\ntest result: ok. 1 passed; 0 failed\n"
    );
    assert!(!soft1024_child_output_ok("raise", true, &interleaved));
}

#[test]
fn soft1024_tail_stays_bounded_on_character_boundaries() {
    assert_eq!(soft1024_tail("abc", 2000), "abc");
    assert_eq!(soft1024_tail("abcdef", 3), "def");
    assert_eq!(soft1024_tail("aébc", 3), "bc");
    assert_eq!(soft1024_tail("", 2000), "");
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures, authorized native Multi staging as root, and a high hard RLIMIT_NOFILE: soft-1024 start raises through the Engine path"]
fn counter_start_raises_nofile_from_soft_1024_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64",
        );
        return;
    }
    const TEST: &str =
        "metrics::counter_reader::tests::counter_start_raises_nofile_from_soft_1024_lp64";
    let hard = hard_nofile();
    assert!(
        hard >= growth_fd_soft_floor(512),
        "the raise proves nothing without a high hard limit, got {hard}"
    );
    soft1024_cell("raise", TEST, 180, || {
        assert_eq!(hard_nofile(), hard);
        let _limit = set_soft_nofile(1024);
        assert_eq!(soft_nofile(), 1024);
        let mut parts = engine_counter_fixture();
        let first = parts.slots[..512].to_vec();
        let mut engine = engine_over_counter_fixture(&mut parts, first);
        assert_eq!(
            soft_nofile(),
            1024,
            "nothing raised before the Engine start"
        );
        let session = engine
            .start_session(
                crate::attach::CapturePolicy::Counter(CounterMode::Counts),
                None,
                crate::attach::BackendSelection::Multi,
            )
            .unwrap();
        // The raise happened inside the Engine start, before the first
        // staged link; this cell never runs capture tracking, so
        // Tracker::for_producer cannot have raised it.
        let raised = soft_nofile();
        assert!(
            raised > 1024,
            "the Engine start raised the soft limit, got {raised}"
        );
        assert_eq!(session.counter_budgets(0).unwrap().endpoints.published, 512);
        drop(session);
        drop(engine);
    });
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native BPF as root: soft-1024 direct preparation without the raise hits FD exhaustion"]
fn counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64",
        );
        return;
    }
    use crate::attach::counter_banks::{BankPublication, BankRefusal, BankReservation};
    const TEST: &str = "metrics::counter_reader::tests::counter_start_without_raise_refuses_fd_exhausted_from_soft_1024_lp64";
    let hard = hard_nofile();
    assert!(
        hard >= growth_fd_soft_floor(512),
        "the bypass proves nothing without a high hard limit, got {hard}"
    );
    soft1024_cell("bypass", TEST, 180, || {
        let _limit = set_soft_nofile(1024);
        assert_eq!(soft_nofile(), 1024);
        let parts = engine_counter_fixture();
        // Direct preparation bypasses the start chain raise.
        let pool = SemanticResourcePool::reference_limit(2 * 1024 * 1024 * 1024);
        let cpus = aya::util::nr_cpus().unwrap();
        let base = BankReservation {
            retained_bytes: 128 * 1024 * 1024,
            transient_bytes: 64 * 1024 * 1024,
            metadata_bytes: 32 * 1024 * 1024,
            file_descriptors: cpus.checked_mul(4).unwrap() + 512,
        };
        // Embedded bytes, never staged OUT_DIR files: privileged cells
        // also run from a delivered binary (CI shards, Fedora live
        // hosts), where the build directory does not exist.
        let artifact =
            crate::attach::counter_banks::counter_object_for_mode(CounterMode::Counts);
        let scope = crate::attach::Scope::Pid(parts.fixture.child.id());
        let mut session =
            Session::prepare_counter_banks(&scope, artifact, base, &pool.reserver()).unwrap();
        let mut history = crate::plan::AttachPlan::from_slots_with_policy(
            parts.slots[..512].to_vec(),
            crate::plan::AdmissionPolicy::Counters(
                crate::capacity::CounterBudget::new(8192).unwrap(),
            ),
        )
        .unwrap();
        let stage = stage_envelope_for_range(
            CounterMode::Counts,
            cpus,
            &history.slots,
            provider_copy_charge(&parts.pins, &history.slots),
            true,
        );
        match session.stage_counter_banks(&mut history, &parts.pins, stage, &pool.reserver()) {
            BankPublication::Refused(BankRefusal::BudgetExhausted {
                resource,
                needed,
                available,
            }) => {
                assert_eq!(resource, "file descriptors");
                assert!(needed >= 1026, "first-512 FD demand, got {needed}");
                assert_eq!(available, 1024);
            }
            other => panic!("bypassed stage must hit FD exhaustion, got {other:?}"),
        }
        assert_eq!(
            history.counter_consumed_end(),
            0,
            "FD refusal stages nothing"
        );
        drop(session);
    });
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures and authorized native Multi staging as root: counter collection reads live and terminal rows"]
fn counter_collection_reads_live_and_terminal_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_collection_reads_live_and_terminal_lp64",
        );
        return;
    }
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .unwrap();
    // Legacy never consulted: this session attached zero Detailed
    // links (counter starts skip slot attach), so the Detailed maps
    // the legacy read needs do not exist on this object.
    assert!(crate::metrics::read(&session, engine.plan()).is_err());
    let mut collection = crate::metrics::CaptureCollection::new(Some(
        crate::metrics::CounterCaptureInputs::new(
            CounterMode::Counts,
            8192,
            65536,
            engine.counter_reserver(),
        ),
    ));
    parts.fixture.command("START");
    parts.fixture.expect("HELD 0");
    let live = collection
        .fresh(&session, engine.plan(), engine.pinned(), true)
        .unwrap();
    let reports = live.reports();
    assert_eq!(reports.len(), 512);
    let row = reports
        .iter()
        .find(|row| row.file_offset == parts.slots[0].file_offset)
        .unwrap();
    assert!(row.in_flight >= 1, "held call visible live: {row:?}");
    let _ = live.kernel_evidence();
    parts.fixture.command("RELEASE");
    parts.fixture.expect("RELEASED 0 0000000000000204");
    let terminal = collection
        .terminal(&session, engine.plan(), engine.pinned(), true)
        .unwrap();
    let reports = terminal.reports();
    assert_eq!(reports.len(), 512);
    let row = reports
        .iter()
        .find(|row| row.file_offset == parts.slots[0].file_offset)
        .unwrap();
    assert!(row.calls >= 1, "released call completed: {row:?}");
    let _ = terminal.kernel_evidence();
    drop(session);
    drop(engine);
}

use super::cli_report_fixture::RemoveReportOnDrop;

/// Row-0 liveness predicate for the CLI cells' `-o` JSON: the held call
/// spans live nanoseconds, so cumulative total and max are both nonzero.
/// A bare `total >= max` passes on all-zero timing and would hide a BPF
/// clock or collection zeroing on this path.
fn held_timing_is_live(total: u64, max: u64) -> bool {
    total > 0 && max > 0
}

#[test]
fn held_timing_predicate_rejects_all_zero_timing() {
    assert!(!held_timing_is_live(0, 0));
    assert!(!held_timing_is_live(5, 0));
    assert!(!held_timing_is_live(0, 5));
    assert!(held_timing_is_live(1, 1));
    assert!(held_timing_is_live(9, 4));
}

/// CLI-shaped counter capture for one mode: real parsed argv → the real
/// `capture_policy` → the injected Engine over the counter fixture →
/// the real session start → the real profile loop to `-o` JSON, whose
/// numbers must equal the workload ledger exactly. Only discovery is
/// injected (the fixture provider exports no PKCS#11 surface for real
/// discovery); everything from parsed args to rendered bytes is
/// production. The transcript runs after the probes attach but before
/// the loop: the terminal read is cumulative, so pre-loop calls land
/// exactly with no threads and no timing dependence. Module attribution
/// is not pinned here (injected discovery carries no discovery
/// evidence); discovery cells own it.
fn counter_cli_capture_cell(mode: CounterMode) {
    counter_cli_capture_cell_with_selection(mode, None);
}

/// The CLI cell plus an optional 6.15 `--select-endpoint`: the same
/// real path with the selection riding argv into the loop. When a
/// name is given, the terminal document must also carry the additive
/// `selected_detail` envelope with the genuine live-plan resolution
/// (slot, names, file offset — never process identity) plus the
/// honest host-composition seam refusal — while the aggregate still
/// equals the workload ledger exactly, so selection adds no
/// duplicate counts.
fn counter_cli_capture_cell_with_selection(mode: CounterMode, select: Option<&str>) {
    let parts = engine_counter_fixture();
    counter_cli_capture_cell_with_selection_inner(mode, select, parts);
}

/// The CLI cell over owned `cc`-built fixtures instead of the
/// prebuilt env inputs: the same real path once the owned binaries
/// exist on disk (the tempdir outlives the capture).
fn counter_cli_capture_cell_with_selection_owned(mode: CounterMode, select: Option<&str>) {
    let owned = build_owned_growth_fixtures();
    let parts = engine_counter_fixture_from(&owned.provider, &owned.workload);
    counter_cli_capture_cell_with_selection_inner(mode, select, parts);
}

fn counter_cli_capture_cell_with_selection_inner(
    mode: CounterMode,
    select: Option<&str>,
    mut parts: EngineCounterFixture,
) {
    const STAGED: usize = 512;
    let first = parts.slots[..STAGED].to_vec();
    let offsets: Vec<u64> = first.iter().map(|slot| slot.file_offset).collect();
    let pid = parts.fixture.child.id();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    // Real argv, exactly as a user runs it (the workload PID and the
    // `-o` path are the only runtime values).
    let out_path = std::env::temp_dir().join(format!(
        "p11scope-counter-cli-{}{}-{}.json",
        mode.name(),
        if select.is_some() { "-sel" } else { "" },
        std::process::id()
    ));
    let _cleanup = RemoveReportOnDrop(out_path.clone());
    let pid_text = pid.to_string();
    let out_text = out_path.to_string_lossy().into_owned();
    let mut argv = vec![
        "profile",
        "--pid",
        pid_text.as_str(),
        "--mode",
        "metrics",
        "--counter-mode",
        mode.name(),
        "--attach-backend",
        "multi",
        "--duration",
        "3s",
        "-o",
        out_text.as_str(),
    ];
    if let Some(name) = select {
        argv.extend(["--select-endpoint", name]);
    }
    let Ok(crate::cli::Command::Profile(capture_args)) = crate::cli::parse(argv) else {
        panic!("counter argv must parse as a profile capture");
    };
    assert_eq!(capture_args.select_endpoint.as_deref(), select);
    assert_eq!(capture_args.counter_mode, Some(mode));
    assert!(capture_args.metrics);
    assert_eq!(
        capture_args.attach_backend,
        crate::attach::BackendSelection::Multi
    );
    let policy = crate::run::capture_policy(
        capture_args.kind,
        capture_args.metrics,
        capture_args.unsafe_requested,
        capture_args.counter_mode,
        capture_args.track_short_lived,
        capture_args.select_endpoint.as_deref(),
    )
    .expect("counter argv builds its policy");
    assert_eq!(policy, crate::attach::CapturePolicy::Counter(mode));
    let mut session = engine
        .start_session(policy, capture_args.ring_bytes, capture_args.attach_backend)
        .expect("counter session starts");
    assert_eq!(
        session.counter_budgets(0).unwrap().endpoints.published,
        STAGED
    );
    parts.fixture.command("START");
    parts.fixture.expect("HELD 0");
    parts.fixture.command("RUN 0 512");
    parts.fixture.expect("RAN 0 512");
    let hot = format!("HOT_RV 511 {:016x} 3", 0x2_0000_0204u64);
    parts.fixture.command(&hot);
    parts.fixture.expect(&hot);
    parts.fixture.command("RELEASE");
    parts.fixture.expect("RELEASED 0 0000000000000204");
    let ledger = parts.fixture.ledger();
    assert_eq!(
        ledger.hot,
        Some(GrowthHotRange {
            index: 511,
            first: 0x2_0000_0204,
            count: 3,
            completed: 3,
        })
    );
    let scope = crate::attach::Scope::Pid(pid);
    let duration = capture_args.duration.expect("parsed duration");
    drop(
        crate::run::run_profile_loop_for_test(
            &mut engine,
            &mut session,
            &scope,
            policy,
            duration,
            &out_path,
            select,
        )
        .expect("profile loop completes"),
    );
    let text = std::fs::read_to_string(&out_path).expect("-o report exists");
    let document: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(document["schema"], "p11scope/observed-profile/v3-metrics");
    assert_eq!(document["lane"], "metrics");
    assert_eq!(document["capture"]["mode"], "metrics");
    assert_eq!(document["capture"]["scope"], "pid");
    let collection = &document["evidence"]["counter_collection"];
    assert_eq!(collection["mode"], mode.name());
    assert_eq!(collection["status"], "fresh");
    assert_eq!(collection["health"]["saturated"], false);
    assert_eq!(collection["health"]["contended"], false);
    assert_eq!(collection["discontinuity"], false);
    assert!(collection["failure"].is_null());
    let functions = document["functions"].as_array().expect("functions array");
    assert_eq!(functions.len(), STAGED);
    let by_offset: std::collections::BTreeMap<u64, &serde_json::Value> = functions
        .iter()
        .map(|function| {
            (
                function["target"]["file_offset"].as_u64().unwrap(),
                function,
            )
        })
        .collect();
    assert_eq!(by_offset.len(), STAGED, "distinct reported offsets");
    for (index, offset) in offsets.iter().enumerate() {
        let function = by_offset[offset];
        let row = ledger.rows[index];
        assert_eq!(
            function["names"],
            serde_json::json!([format!("counter_bank_growth_e{index:04x}")]),
            "row {index} names"
        );
        assert_eq!(
            function["calls"].as_u64().unwrap(),
            row.returned,
            "row {index}"
        );
        assert_eq!(
            function["errors"].as_u64().unwrap(),
            row.errors,
            "row {index}"
        );
        assert_eq!(
            function["pending_returns"].as_u64().unwrap(),
            row.rvs[1],
            "row {index}"
        );
        assert_eq!(
            function["in_flight"].as_u64().unwrap(),
            row.entered - row.returned,
            "row {index}"
        );
        let expected_rvs = ledger.rv_counts(index);
        let actual_rvs = function["rv_counts"].as_object().expect("rv map");
        assert_eq!(actual_rvs.len(), expected_rvs.len(), "row {index} rv keys");
        for (rv, count) in &expected_rvs {
            let key = format!("0x{rv:016x}");
            assert_eq!(actual_rvs[key.as_str()], *count, "row {index} rv {rv:#x}");
        }
        match mode {
            CounterMode::Counts => {
                assert!(function["latency_ns"].is_null(), "row {index}");
            }
            CounterMode::Timestamps => {
                let latency = &function["latency_ns"];
                assert_eq!(latency["approximate"], false, "row {index}");
                assert!(
                    latency["p50"].is_null()
                        && latency["p95"].is_null()
                        && latency["p99"].is_null(),
                    "row {index}"
                );
                let total = latency["total"].as_u64().unwrap();
                let max = latency["max"].as_u64().unwrap();
                assert!(total >= max, "row {index}");
                // Row 0 was held from START to RELEASE across several
                // fixture round-trips: it provably spans live
                // nanoseconds, so both values are nonzero (mirrors
                // `assert_held_timing` through the `-o` JSON path).
                if index == 0 {
                    assert!(
                        held_timing_is_live(total, max),
                        "row 0 held call carries live timing"
                    );
                }
            }
            CounterMode::Latency => {
                let latency = &function["latency_ns"];
                assert_eq!(latency["approximate"], true, "row {index}");
                let total = latency["total"].as_u64().unwrap();
                let max = latency["max"].as_u64().unwrap();
                assert!(total >= max, "row {index}");
                // Row 0 was held from START to RELEASE across several
                // fixture round-trips: it provably spans live
                // nanoseconds, so both values are nonzero (mirrors
                // `assert_held_timing` through the `-o` JSON path).
                if index == 0 {
                    assert!(
                        held_timing_is_live(total, max),
                        "row 0 held call carries live timing"
                    );
                }
                for quantile in ["p50", "p95", "p99"] {
                    let percentile = latency[quantile]
                        .as_u64()
                        .unwrap_or_else(|| panic!("row {index} {quantile} present"));
                    assert!(percentile <= max, "row {index} {quantile}");
                }
            }
        }
    }
    if let Some(name) = select {
        // K0: the selection resolved against the live plan (slot 7
        // of the staged 512) and the window opened after the
        // transcript, so the idle window renders explicit zeros:
        // the transcript stays in the aggregate above (exact) and
        // out of the windowed detail.
        let selected = &document["evidence"]["selected_detail"];
        let record = &selected["selection"];
        assert_eq!(record["endpoint"], serde_json::json!(name));
        assert_eq!(record["slot"], serde_json::json!(7));
        assert_eq!(record["file_offset"], serde_json::json!(offsets[7]));
        assert_eq!(record["names"], serde_json::json!([name]));
        assert!(
            record.get("refusal").is_none(),
            "the idle window succeeds: {record:?}"
        );
        let record_map = record.as_object().expect("selection is an object");
        assert!(
            record_map.get("original_pid").is_none(),
            "no raw PID publishes: {record_map:?}"
        );
        assert_eq!(
            record_map.len(),
            4,
            "resolved selection carries exactly its closed keys: {record_map:?}"
        );
        assert_eq!(selected["events"], serde_json::json!([]));
        assert!(selected.get("lineage").is_none(), "K0 joins no lineage");
        let aggregate = selected.get("aggregate").expect("window aggregate renders");
        assert_eq!(aggregate["seq_before"], serde_json::json!(1));
        assert_eq!(aggregate["seq_after"], serde_json::json!(2));
        let aggregate_rows = aggregate["rows"].as_array().expect("aggregate rows");
        assert_eq!(aggregate_rows.len(), STAGED);
        for (index, row) in aggregate_rows.iter().enumerate() {
            assert_eq!(row["entered"], serde_json::json!(0), "row {index} idle");
            assert_eq!(row["returned"], serde_json::json!(0), "row {index} idle");
            assert_eq!(row["errors"], serde_json::json!(0), "row {index} idle");
        }
        let detail = selected.get("detail").expect("window detail renders");
        assert_eq!(detail["scope"], serde_json::json!("detail"));
        assert_eq!(detail["mode"], serde_json::json!(mode.name()));
        assert!(
            detail["detail_generation"].as_u64().is_some(),
            "detail names its broad generation"
        );
        let detail_rows = detail["rows"].as_array().expect("detail rows");
        assert_eq!(
            detail_rows.len(),
            1,
            "Detail carries only the selected slot"
        );
        assert_eq!(detail_rows[0]["slot"], serde_json::json!(7));
        assert_eq!(detail_rows[0]["entered"], serde_json::json!(0));
        assert_eq!(detail_rows[0]["returned"], serde_json::json!(0));
        assert_eq!(detail_rows[0]["errors"], serde_json::json!(0));
        assert_eq!(
            detail_rows[0], aggregate_rows[7],
            "Detail equals the aggregate cells for the slot"
        );
    } else {
        // No `--select-endpoint`: the report carries no
        // `selected_detail` key at all — the envelope's presence
        // is exactly the flag's presence.
        assert!(
            document["evidence"].get("selected_detail").is_none(),
            "no flag means no selected_detail envelope"
        );
    }
    parts.fixture.command("QUIT");
    parts.fixture.expect("DONE 512");
    parts.fixture.wait_after_done();
    drop(session);
    drop(engine);
    eprintln!(
        "COUNTER_CLI_{} functions={} status=fresh",
        mode.name().to_uppercase(),
        STAGED
    );
}

#[test]
#[ignore = "requires cc-built owned LP64 growth fixtures and authorized native Multi staging as root: profile --counter-mode counts to -o JSON with exact workload-ledger numbers"]
fn counter_cli_profile_counts_matches_workload_ledger_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_cli_profile_counts_matches_workload_ledger_lp64",
        );
        return;
    }
    counter_cli_capture_cell_with_selection_owned(CounterMode::Counts, None);
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures and authorized native Multi staging as root: profile --counter-mode timestamps to -o JSON with exact workload-ledger numbers"]
fn counter_cli_profile_timestamps_matches_workload_ledger_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_cli_profile_timestamps_matches_workload_ledger_lp64",
        );
        return;
    }
    counter_cli_capture_cell(CounterMode::Timestamps);
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures and authorized native Multi staging as root: profile --counter-mode latency to -o JSON with exact workload-ledger numbers"]
fn counter_cli_profile_latency_matches_workload_ledger_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_cli_profile_latency_matches_workload_ledger_lp64",
        );
        return;
    }
    counter_cli_capture_cell(CounterMode::Latency);
}

#[test]
#[ignore = "requires cc-built owned LP64 growth fixtures and authorized native Multi staging as root: K0 profile --select-endpoint counts to -o JSON with live-plan resolution, exact workload-ledger aggregate and explicit zero-call detail"]
fn selected_detail_cli_profile_counts_resolves_live_plan_and_conserves_aggregate_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::selected_detail_cli_profile_counts_resolves_live_plan_and_conserves_aggregate_lp64",
        );
        return;
    }
    counter_cli_capture_cell_with_selection_owned(
        CounterMode::Counts,
        Some("counter_bank_growth_e0007"),
    );
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures as root: 6.15 selection stage against the live plan refuses system scope by name"]
fn selected_detail_system_scope_refuses_live_plan_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::selected_detail_system_scope_refuses_live_plan_lp64",
        );
        return;
    }
    // The system neighbor: the same live plan the positive
    // resolves against refuses a system scope by name — no slot,
    // no original, aggregate untouched (there is no capture here
    // to disturb). The engine arms pid-scoped as in the CLI cell;
    // only the plan's live names matter to the stage. The session
    // starts first as in production: session start re-admits the
    // injected plan under the Counters policy, and the stage reads
    // the plan post-start like the capture loop does.
    let mut parts = engine_counter_fixture();
    let first = parts.slots[..512].to_vec();
    let mut engine = engine_over_counter_fixture(&mut parts, first);
    let session = engine
        .start_session(
            crate::attach::CapturePolicy::Counter(CounterMode::Counts),
            None,
            crate::attach::BackendSelection::Multi,
        )
        .expect("counter session starts");
    let mut ledger = crate::metrics::selected_detail_driver::SelectionLedger::new();
    let resolved = crate::metrics::selected_detail_driver::run_metrics_selection_stage(
        "counter_bank_growth_e0007",
        engine.plan(),
        &crate::attach::Scope::System,
        None,
        &mut ledger,
    );
    assert!(
        resolved.is_none(),
        "system scope never resolves one original"
    );
    let composed = crate::metrics::selected_detail_driver::with_selected_detail(
        serde_json::json!({"evidence": {}}),
        &ledger,
    );
    let record = &composed["evidence"]["selected_detail"]["selection"];
    assert_eq!(
        record["endpoint"],
        serde_json::json!("counter_bank_growth_e0007")
    );
    assert_eq!(
        record["refusal"],
        serde_json::json!("promotion_scope_unsupported")
    );
    assert!(record.get("slot").is_none());
    assert!(record.get("original_pid").is_none());
    assert_eq!(
        record.as_object().expect("selection is an object").len(),
        2,
        "unresolved selection carries exactly its closed keys: {record:?}"
    );
    // No transcript ran: the session and engine drop, and the owned
    // fixture drops (kill/reap) with the parts.
    drop(session);
    drop(engine);
}

/// Marker the owned child writes: must live where the
/// privilege-dropped child can create it, like the other owned-run
/// cells (CARGO_TARGET_TMPDIR), never under a root-owned TMPDIR.
/// `None` when the lookup has no CARGO_TARGET_TMPDIR: there is no
/// TMPDIR fallback.
fn counter_cli_run_marker_path_from(
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
    id: u32,
) -> Option<std::path::PathBuf> {
    lookup("CARGO_TARGET_TMPDIR").map(|base| {
        std::path::PathBuf::from(base).join(format!("p11scope-counter-run-{id}.marker"))
    })
}

/// The runner sets CARGO_TARGET_TMPDIR to an owned-child-writable
/// dir for this cell (cargo sets it only while compiling
/// integration tests, never for this lib test at run time).
fn counter_cli_run_marker_path(id: u32) -> std::path::PathBuf {
    counter_cli_run_marker_path_from(|name| std::env::var_os(name), id)
        .expect("CARGO_TARGET_TMPDIR for owned-child marker")
}

#[test]
fn counter_cli_run_marker_is_owned_child_writable() {
    let id = 424242;
    let lookup = |name: &str| match name {
        "CARGO_TARGET_TMPDIR" => Some(std::ffi::OsString::from("/owned/target/tmp")),
        "TMPDIR" => Some(std::ffi::OsString::from("/root-only")),
        _ => None,
    };
    let path = counter_cli_run_marker_path_from(lookup, id).expect("marker path");
    assert!(
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains(&id.to_string())),
        "marker stays pid-unique: {}",
        path.display()
    );
    assert_eq!(
        path.parent(),
        Some(std::path::Path::new("/owned/target/tmp")),
        "marker must live in the owned-child-writable target tmpdir, not TMPDIR"
    );
    let no_target_tmpdir = |name: &str| match name {
        "TMPDIR" => Some(std::ffi::OsString::from("/root-only")),
        _ => None,
    };
    assert_eq!(
        counter_cli_run_marker_path_from(no_target_tmpdir, id),
        None,
        "without CARGO_TARGET_TMPDIR the marker never falls back to TMPDIR"
    );
}
