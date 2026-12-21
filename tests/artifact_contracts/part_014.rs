
#[test]
fn policy_specific_ebpf() {
    const KEY_SIZE: usize = 1;
    let definitions = embedded_map_definitions();
    let symbols = embedded_symbols();

    assert_eq!(definitions["ASYNC_FUNCTIONS"][KEY_SIZE], 32);
    assert_eq!(definitions["TAIL_CALLS"][0], 3);
    assert_eq!(definitions["TAIL_CALLS"][3], 2);
    // docs/privacy/allowlist-v1.md: the template decoders are "Unsafe
    // diagnostic only" and "absent from the default release BPF object",
    // so the diagnostic object carries these maps and symbols instead.
    let diagnostic = cfg!(feature = "unsafe-unvalidated-metadata");
    for unsafe_map in ["ATTR_BOOL_BITS", "PAIR_CALLS"] {
        if diagnostic {
            assert!(
                definitions.contains_key(unsafe_map),
                "diagnostic object misses unsafe-only map {unsafe_map}"
            );
        } else {
            assert!(
                !definitions.contains_key(unsafe_map),
                "default object contains unsafe-only map {unsafe_map}"
            );
        }
    }
    for unsafe_symbol in [
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
        "p11_entry_template_second",
        "walk_template",
        "decode_params",
    ] {
        if diagnostic {
            assert!(
                symbols.contains(unsafe_symbol),
                "diagnostic object misses unsafe-only symbol {unsafe_symbol}"
            );
        } else {
            assert!(
                !symbols.contains(unsafe_symbol),
                "default object contains unsafe-only symbol {unsafe_symbol}"
            );
        }
    }
}

/// Assert a Python `unittest` suite ran clean, without pinning an exact count.
///
/// Pinning `Ran N tests` made every *added* case a build break, which punished
/// the one change a suite should always welcome, and the bump that followed
/// carried no information. The contract those assertions were reaching for is
/// narrower: coverage must never silently shrink, and no case may be skipped or
/// tolerated. So require the named class, a run of at least the cases the suite
/// had when its floor was recorded, and `unittest`'s own bare `OK` verdict — a
/// qualified `OK (skipped=1)`, `OK (expected failures=1)` or any `FAILED (...)`
/// is not clean. Adding a case passes; deleting one below the floor does not.
fn assert_clean_python_suite(report: &str, class: &str, floor: usize) {
    assert!(report.contains(class), "{class} did not run: {report}");
    // The verdict line, not the last line: suites may print after unittest does.
    let mut verdict = None;
    let mut offset = 0;
    for raw in report.split_inclusive('\n') {
        let line = raw.trim();
        if line == "OK" || line.starts_with("OK (") || line.starts_with("FAILED") {
            verdict = Some((offset, line));
        }
        offset += raw.len();
    }
    let (verdict_at, verdict) =
        verdict.unwrap_or_else(|| panic!("no unittest verdict for {class}: {report}"));
    // The count of that verdict's own summary, which `unittest` prints just
    // before it. Taking the last match in the whole report would let a stale
    // count in trailing chatter decide the floor, in either direction.
    let ran = report[..verdict_at]
        .match_indices("Ran ")
        .filter_map(|(at, _)| report[at + "Ran ".len()..].split_once(" test"))
        .filter_map(|(count, _)| count.parse::<usize>().ok())
        // `MatchIndices` is not double-ended, so take the last by reduction.
        .reduce(|_, last| last)
        .unwrap_or_else(|| panic!("no unittest summary for {class}: {report}"));
    assert!(
        ran >= floor,
        "{class} coverage shrank below its recorded floor: ran {ran}, floor {floor}: {report}"
    );
    assert_eq!(
        verdict, "OK",
        "{class} must finish on a clean OK, with no skipped, expected-failure or \
         unexpected-success case: {report}"
    );
}

/// The suite gate is itself a contract, so prove both directions rather than
/// trusting it: a grown suite passes, and every way coverage can quietly go
/// missing fails.
#[test]
fn clean_python_suite_gate_accepts_growth_and_refuses_loss() {
    let clean = "test_one (__main__.ExampleTests.test_one) ... ok\n\
                 ----\nRan 12 tests in 0.4s\n\nOK\n";
    assert_clean_python_suite(clean, "ExampleTests", 12);
    // Added cases are the change a suite should welcome, not a build break.
    assert_clean_python_suite(
        &clean.replace("Ran 12 tests", "Ran 13 tests"),
        "ExampleTests",
        12,
    );
    // Trailing chatter after unittest's verdict must not hide it, and a count
    // inside that chatter is not this verdict's summary in either direction.
    assert_clean_python_suite(
        &format!("{clean}observer pid 55: dumped 6 owned maps\n"),
        "ExampleTests",
        12,
    );
    assert_clean_python_suite(
        &format!("{clean}replaying: Ran 11 tests in 0.1s\n"),
        "ExampleTests",
        12,
    );
    // No panic-hook swap: the hook is process-global while tests run in parallel,
    // and restoring it after the assertions would leave it silenced for the rest
    // of the binary on exactly the failure this test exists to report. The other
    // `catch_unwind` sites in this file take the same expected-panic noise.
    let mut accepted = Vec::new();
    for (report, reason) in [
        (
            clean.replace("Ran 12 tests", "Ran 11 tests"),
            "deleted case",
        ),
        (
            clean.replace("\nOK\n", "\nOK (skipped=1)\n"),
            "skipped case",
        ),
        (
            clean.replace("\nOK\n", "\nOK (expected failures=1)\n"),
            "tolerated failure",
        ),
        (
            clean.replace("\nOK\n", "\nFAILED (failures=1)\n"),
            "failing case",
        ),
        (clean.replace("ExampleTests", "OtherTests"), "wrong suite"),
        (clean.replace("Ran 12 tests", "no summary"), "no summary"),
        // Chatter after the verdict may not supply the count either: the
        // summary that belongs to this verdict is the one that precedes it.
        (
            format!(
                "{}Ran 12 tests in 0.4s\n",
                clean.replace("Ran 12 tests", "Ran 11 tests")
            ),
            "deleted case behind a stale trailing count",
        ),
    ] {
        let caught =
            std::panic::catch_unwind(|| assert_clean_python_suite(&report, "ExampleTests", 12));
        if caught.is_ok() {
            accepted.push(reason);
        }
    }
    assert!(accepted.is_empty(), "the suite gate accepted: {accepted:?}");
}

#[test]
fn canary_process_custody_lifecycle() {
    // SLACK hang guard for the isolated suite.
    let bound = slack_timeout(60);
    let output = Command::new("timeout")
        .args([
            "--kill-after=2s",
            &bound,
            "python3",
            "-I",
            "tests/python/test_canary_process_custody.py",
            "ProcessCustodyTests",
            "-v",
        ])
        .output()
        .expect("run isolated canary process custody tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "canary custody tests failed: {report}"
    );
    assert_clean_python_suite(&report, "ProcessCustodyTests", 40);
}

#[test]
fn capture_privacy_redaction_holds() {
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_capture_privacy_redaction.py",
            "CapturePrivacyRedactionTests",
            "-v",
        ])
        .output()
        .expect("run capture privacy redaction tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "capture privacy redaction tests failed: {report}"
    );
    assert_clean_python_suite(&report, "CapturePrivacyRedactionTests", 29);
}

#[test]
fn retained_ring_refusal_diagnostics_are_closed() {
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_stopped_canary_capture.py",
            "RetainedRingDiagnosticTests",
            "-v",
        ])
        .output()
        .expect("run finite retained-ring diagnostic boundaries");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "retained-ring diagnostics: {report}"
    );
    assert_clean_python_suite(&report, "RetainedRingDiagnosticTests", 5);
}

#[test]
fn stopped_canary_capture_lifecycle() {
    // Hang guard at ~4x the ~70 s isolated suite time (43-63 s plus ~4 s
    // for the widened missing_* budgets): the old 90 s (~1.5x) fired under
    // 4x CPU oversubscription while every subtest was still healthy.
    let output = Command::new("timeout")
        .args([
            "--kill-after=2s",
            "300s",
            "python3",
            "-I",
            "tests/python/test_stopped_canary_capture.py",
            "StoppedCanaryCaptureTests",
            "-v",
        ])
        .output()
        .expect("run isolated stopped canary coordinator tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "stopped coordinator tests failed: {report}"
    );
    assert_clean_python_suite(&report, "StoppedCanaryCaptureTests", 106);
}

#[test]
fn snapshot_inventory_single_listing() {
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_stopped_canary_capture.py",
            "SnapshotInventoryTests",
            "-v",
        ])
        .output()
        .expect("run single-snapshot inventory tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "snapshot inventory tests failed: {report}"
    );
    assert_clean_python_suite(&report, "SnapshotInventoryTests", 5);
}

#[test]
fn task_storage_canary_seed_lifecycle() {
    // About 9 s alone; the 60 s outer bound is a SLACK hang guard.
    let bound = slack_timeout(60);
    let output = Command::new("timeout")
        .args([
            "--kill-after=2s",
            &bound,
            "python3",
            "-I",
            "tests/python/test_task_storage_canary.py",
            "TaskStorageCanaryTests",
            "-v",
        ])
        .output()
        .expect("run isolated task-storage seed qualifier tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "task-storage seed qualifier tests failed: {report}"
    );
    assert_clean_python_suite(&report, "TaskStorageCanaryTests", 34);
}

/// N5: the task-storage iterator emits the live THREAD_OWNER ABI.
/// The reader accepts 544 B (Inventory) and 560 B (Detailed) rows and
/// rejects any frame whose length disagrees with the reused map, so
/// the iterator carries one program per (surface, ABI) pair with a
/// verifier-visible constant length each. This pins the real emitted
/// constants in the real object: each program's disassembly carries
/// its own ABI length and never the other's.
#[test]
fn task_storage_iterator_dual_abi() {
    let directory = tempfile::tempdir().unwrap();
    let reader_build = directory.path().join("task-storage-reader");
    let reader_build_text = reader_build.to_str().unwrap();
    run_ok(
        "sh",
        &["scripts/build-task-storage-reader.sh", reader_build_text],
    );
    let iterator = reader_build.join("dump-task-storage.bpf.o");
    let iterator_disassembly = run_ok(
        "llvm-objdump",
        &["-d", "--print-imm-hex", iterator.to_str().unwrap()],
    );
    for (program, own, foreign) in [
        ("dump_task_storage_544", "0x220", "0x230"),
        ("dump_task_storage_560", "0x230", "0x220"),
        ("dump_task_storage_epoch_544", "0x220", "0x230"),
        ("dump_task_storage_epoch_560", "0x230", "0x220"),
    ] {
        let label = format!("<{program}>:");
        let start = iterator_disassembly.find(&label).unwrap_or_else(|| {
            panic!("iterator object lacks program {program}: {iterator_disassembly}")
        });
        // Programs end at the next program label (label lines lead
        // with an address, so match the bare `<name` prefix); local
        // block labels (`<LBB..>:`) stay inside the chunk.
        let rest = &iterator_disassembly[start + label.len()..];
        let end = rest
            .find("<dump_task_storage")
            .map(|at| start + label.len() + at);
        let chunk = match end {
            Some(end) => &iterator_disassembly[start..end],
            None => &iterator_disassembly[start..],
        };
        assert!(
            chunk.contains(own),
            "{program} must emit its {own} ABI length: {chunk}"
        );
        assert!(
            !chunk.contains(foreign),
            "{program} must never emit the foreign {foreign} length: {chunk}"
        );
    }
}

#[test]
fn metadata_canary_matrix() {
    let canaries = read("scripts/verify-canaries.sh");
    let checker = read("scripts/check-canary-evidence.py");
    let assert_lanes = between(
        &canaries,
        "assert_lanes() {",
        "\n}\n\nif [ \"$SELF_TEST\" -eq 1 ]",
    );
    assert!(
        !assert_lanes.contains("<<'PY'")
            && canaries.contains("python3 -I scripts/check-canary-evidence.py")
            && canaries.contains("python3 -I tests/python/test_canary_evidence.py"),
        "canary shell gate must delegate to checked-in isolated Python entry points"
    );
    assert!(
        checker.contains("def main(argv=None):")
            && checker.contains("if __name__ == \"__main__\":")
            && checker.contains("SCRIPT_DIR = Path(__file__).resolve().parent"),
        "canary checker must retain an import-safe explicit entry point and source root"
    );
    let lane_block = canaries
        .split_once("done <<'LANES'\n")
        .expect("canary lane table")
        .1
        .split_once("\nLANES")
        .unwrap()
        .0;
    assert_eq!(
        lane_block,
        "default-safe-profile default profile\n\
default-safe-trace default trace\n\
feature-safe-profile feature profile\n\
feature-safe-trace feature trace\n\
feature-unsafe-profile feature-unsafe profile\n\
feature-unsafe-trace feature-unsafe trace\n\
aggregate-only-metrics default metrics"
    );
    let blocked_lanes = canaries
        .split_once("done <<'BLOCKED_LANES'\n")
        .expect("blocked safe-policy lane table")
        .1
        .split_once("\nBLOCKED_LANES")
        .unwrap()
        .0;
    assert_eq!(
        blocked_lanes,
        "default-safe-start default\nfeature-safe-start feature"
    );
    let owned_lanes = canaries
        .split_once("done <<'OWNED_LANES'\n")
        .expect("owned metrics lane table")
        .1
        .split_once("\nOWNED_LANES")
        .unwrap()
        .0;
    assert_eq!(
        owned_lanes,
        "owned-default-metrics default\nowned-feature-metrics feature"
    );
    let owned_lane = between(
        &canaries,
        "run_owned_lane() {",
        "\n}\n\nif [ \"$OBJECT_PILOT\" -eq 0 ]; then\nwhile read -r owned_lane owned_build; do",
    );
    assert!(
        owned_lane.contains("--workload-origin owned")
            && owned_lane.contains("run -v --manifest \"$WORK/matrix-manifest.json\"")
            && owned_lane.contains("--mode metrics --pause never --duration 35")
            && !owned_lane.contains("--kill-on-timeout")
            && owned_lane.contains(
                "--observer-log \"$WORK/$owned_lane.observer.log\" --workload-log \"$WORK/$owned_lane.observer.log\""
            )
            && owned_lane.contains("\"$WORK/$owned_lane.done\" \"$WORK/$owned_lane.finish\"")
            && owned_lane.contains("python3 -I scripts/check-capture-evidence.py canary")
            && !owned_lane.contains("--workload-pid")
            && !owned_lane.contains("--generation")
            && !owned_lane.contains("wait \"$WPID\"")
            && !owned_lane.contains("signal_verified_process"),
        "owned metrics lanes must bind run argv and combined logs while retaining the child through terminal collection"
    );
    let start_lane = between(
        &canaries,
        "run_start_lane() {",
        "\n}\n\nif [ \"$OBJECT_PILOT\" -eq 0 ]; then\necho \"=== live safe START policy",
    );
    let raw_start = start_lane
        .find("sudo python3 -I scripts/capture-stopped-canary.py")
        .expect("START lanes must acquire retained records through the coordinator");
    let teardown = start_lane
        .find("signal_verified_process TERM")
        .expect("START workload teardown");
    assert!(
        raw_start < teardown
            && start_lane.contains("\"$WORK/$start_lane\".*.raw")
            && start_lane.contains("reclaim_root_output")
    );

    let induced = read("scripts/verify-induced-gaps.sh");
    for (name, caller, paths, entrypoint, acquisitions) in [
        (
            // H7 slice D: run_lane, run_start_lane, run_owned_lane plus the
            // object cell's completion and blocked acquisitions (5). Every
            // acquisition still passes both native paths over `python3 -I`.
            "canary",
            canaries.as_str(),
            "\"$TASK_STORAGE_READER\" --obj \"$TASK_STORAGE_OBJECT\"",
            "sudo python3 -I scripts/capture-stopped-canary.py",
            5,
        ),
        (
            "induced-gap",
            induced.as_str(),
            "\"$TASK_STORAGE_READER\" \"$TASK_STORAGE_OBJECT\"",
            "sudo python3 -I scripts/dump-owned-bpf-maps.py",
            2,
        ),
    ] {
        assert_eq!(
            caller
                .matches("scripts/build-task-storage-reader.sh")
                .count(),
            1,
            "{name} caller must build the reader exactly once"
        );
        assert_eq!(
            caller.matches(paths).count(),
            acquisitions,
            "{name} caller must pass both explicit native paths to every live acquisition"
        );
        assert_eq!(
            caller.matches(entrypoint).count(),
            acquisitions,
            "{name} live acquisitions must ignore ambient Python imports"
        );
    }
    assert!(
        !canaries.contains("--raw-events")
            && !canaries.contains("launch_root_recorded_process")
            && !canaries.contains("signal_verified_root_process")
            && canaries.contains("\"$WORK/$lane.done\" \"$WORK/$lane.finish\""),
        "canary lanes must use coordinator custody and the matrix DONE/FINISH handshake"
    );
    let directory = tempfile::tempdir().unwrap();
    let reader_build = directory.path().join("task-storage-reader");
    let reader_build_text = reader_build.to_str().unwrap();
    run_ok(
        "sh",
        &["scripts/build-task-storage-reader.sh", reader_build_text],
    );
    let reader = reader_build.join("dump-task-storage");
    let iterator = reader_build.join("dump-task-storage.bpf.o");
    assert!(reader.is_file() && iterator.is_file());
    let reader_test = run_ok(reader.to_str().unwrap(), &["--self-test"]);
    assert!(reader_test.contains("exact-map mutation self-test: OK"));
    assert!(reader_test.contains("resource lifecycle mutation self-test: OK"));
    let iterator_disassembly = run_ok(
        "llvm-objdump",
        &["-dr", "--print-imm-hex", iterator.to_str().unwrap()],
    );
    assert!(
        iterator_disassembly.contains("call 0x9c"),
        "iterator must use non-creating bpf_task_storage_get: {iterator_disassembly}"
    );
    assert!(
        iterator_disassembly.contains("call 0x7f"),
        "iterator must write values directly with bpf_seq_write: {iterator_disassembly}"
    );
    // The D2 seed fixture is a separate x86-64 native binary that reuses this
    // same iterator object with every program's autoload disabled; it builds
    // without a second BPF object and never teaches the reader to create maps.
    let fixture_build = directory.path().join("task-storage-canary");
    let fixture_build_text = fixture_build.to_str().unwrap();
    run_ok(
        "sh",
        &["scripts/build-task-storage-canary.sh", fixture_build_text],
    );
    let fixture = fixture_build.join("task-storage-canary");
    assert!(
        fixture.is_file() && !fixture_build.join("dump-task-storage.bpf.o").exists(),
        "the seed fixture builder must produce only the native fixture"
    );
    let fixture_test = run_ok(fixture.to_str().unwrap(), &["--self-test"]);
    for group in [
        "exact-map mutation self-test: OK",
        "seed layout self-test: OK",
        "READY document self-test: OK",
        "identity and release self-test: OK",
        "injected lifecycle self-test: OK",
    ] {
        assert!(
            fixture_test.contains(group),
            "seed fixture self-test must report {group}: {fixture_test}"
        );
    }
    let fixture_source = read("scripts/native/task-storage-canary.c");
    assert!(
        fixture_source.contains("program_set_autoload")
            && fixture_source.contains("object_next_program")
            && !fixture_source.contains("BPF_MAP_CREATE")
            && !fixture_source.contains("program_attach"),
        "the seed fixture must disable autoload for every program and attach nothing"
    );
    let builder = read("scripts/build-task-storage-canary.sh");
    assert!(
        !builder.contains("sudo") && !builder.contains("clang"),
        "the seed fixture builder must stay unprivileged and build no BPF object"
    );
    // The seed stage is isolated from every production lane: its own private
    // out-dir, never the lane work root whose surfaces the final scan reads.
    assert!(
        canaries.contains("scripts/build-task-storage-canary.sh \"$WORK/task-storage-canary\"")
            && canaries.contains("seed_dir=$WORK/task-storage-seed")
            && canaries.contains("--out-dir \"$seed_dir\"")
            && canaries.contains("python3 -I tests/python/test_task_storage_canary.py"),
        "the canary gate must build the fixture unprivileged, isolate the seed \
         out-dir, and delegate the seed suite to its checked-in entry point"
    );
    let seed_build = between(
        &canaries,
        "scripts/build-task-storage-canary.sh",
        "sudo -n true",
    );
    assert!(
        !seed_build.contains("sudo"),
        "the seed fixture must be built before the gate acquires sudo authorization"
    );
    let provider = directory.path().join("matrix-provider.so");
    let workload = directory.path().join("canary-workload");
    run_ok(
        "cc",
        &[
            "-shared",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-DPRIVACY_FIXTURE=1",
            "-o",
            provider.to_str().unwrap(),
            "crates/discover/tests/fixture/version_matrix.c",
        ],
    );
    run_ok(
        "cc",
        &[
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-o",
            workload.to_str().unwrap(),
            "scripts/fixtures/canary_workload.c",
            "-ldl",
        ],
    );
    let matrix = run_ok(
        workload.to_str().unwrap(),
        &[provider.to_str().unwrap(), "matrix"],
    );
    assert_eq!(
        matrix
            .lines()
            .filter(|line| line.ends_with(" -> 0x0"))
            .count(),
        25
    );
    assert!(matrix.contains("canary_workload matrix: all calls CKR_OK"));

    let blocked = run_ok(
        workload.to_str().unwrap(),
        &[provider.to_str().unwrap(), "blocked"],
    );
    assert!(blocked.contains("blocked hostile subset: all calls CKR_OK"));
    let faults = run_ok(
        workload.to_str().unwrap(),
        &[provider.to_str().unwrap(), "faults"],
    );
    assert!(faults.contains("blocked template faults: all calls CKR_OK"));

    // The wrapper runs three Python suites plus checker self-tests in sequence.
    // In the parallel workspace gate, the first two suites alone took 52 s;
    // the old 60 s aggregate bound interrupted the still-passing third suite.
    // Allow 60 s per suite, scaled like every SLACK hang guard; the 2 s
    // forced-cleanup grace period stays literal.
    let lanes_bound = slack_timeout(180);
    let lanes = run_ok(
        "timeout",
        &[
            "--kill-after=2s",
            &lanes_bound,
            "sh",
            "scripts/verify-canaries.sh",
            "--self-test",
        ],
    );
    assert!(lanes.contains("canary lane assertion self-test: OK"));
    assert!(lanes.contains("raw binary alias scanner self-test: OK"));
    assert!(lanes.contains("unsafe raw template oracle self-test: OK"));
    assert!(lanes.contains("raw policy oracle self-test: OK"));
    assert!(lanes.contains("full CallStart safe defaults self-test: OK"));
    assert!(lanes.contains("scan-only hostile output contract: OK"));
    assert!(lanes.contains("canary baseline matrix 1056/104/208 with 16 mixed surfaces: OK"));
    // The 15 classes below run together as one native lane, so `unittest`
    // prints a single combined "Ran N tests" summary for all of them, not one
    // per class. This floor is that combined total, not a per-class count for
    // `TargetWidthPathTests` alone — keep the name and value paired so a
    // future reader can't mistake it for the latter.
    const NATIVE_LANE_15_CLASS_AGGREGATE_FLOOR: usize = 63;
    // Each native-width lane takes about 30 s unloaded and reached its old
    // literal 60 s bound at gate load 10-14: a SLACK hang guard, so scale it.
    let native_lane_bound = slack_timeout(60);
    for bits in ["32", "64"] {
        let output = Command::new("timeout")
            .args([
                "--kill-after=2s",
                &native_lane_bound,
                "python3",
                "-I",
                "tests/python/test_canary_evidence.py",
                "--target-bits",
                bits,
                "HostileStartTests",
                "FaultStartTests",
                "RingLayoutTests",
                "OwnedMetricsOracleTests",
                "EventLayoutTests",
                "RawSafeEventTests",
                "RawDiagnosticEventTests",
                "ImportSafetyTests",
                "OwnedMapWrapperTests",
                "TaskStorageInventoryTests",
                "TaskStorageReaderTests",
                "StoppedPopulationTests",
                "FinalScannerSurfaceTests",
                "StartRingSurfaceIntegrationTests",
                "TargetWidthPathTests",
                "-v",
            ])
            .output()
            .unwrap_or_else(|error| panic!("run native canary tests for {bits}-bit: {error}"));
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success(),
            "native {bits}-bit canary tests failed: {report}"
        );
        for family in [
            "HostileStartTests",
            "FaultStartTests",
            "RingLayoutTests",
            "OwnedMetricsOracleTests",
            "EventLayoutTests",
            "RawSafeEventTests",
            "RawDiagnosticEventTests",
            "ImportSafetyTests",
            "OwnedMapWrapperTests",
            "TaskStorageInventoryTests",
            "TaskStorageReaderTests",
            "StoppedPopulationTests",
            "FinalScannerSurfaceTests",
            "StartRingSurfaceIntegrationTests",
            "TargetWidthPathTests",
        ] {
            assert!(
                report.contains(family),
                "native {bits}-bit suite missed {family}: {report}"
            );
        }
        assert_clean_python_suite(
            &report,
            "TargetWidthPathTests",
            NATIVE_LANE_15_CLASS_AGGREGATE_FLOOR,
        );

        let workload_output = Command::new("python3")
            .args([
                "-I",
                "tests/python/test_canary_workload.py",
                "--target-bits",
                bits,
                "CanaryWorkloadTests",
                "-v",
            ])
            .output()
            .unwrap_or_else(|error| panic!("run canary workload tests for {bits}-bit: {error}"));
        let workload_report = format!(
            "{}{}",
            String::from_utf8_lossy(&workload_output.stdout),
            String::from_utf8_lossy(&workload_output.stderr)
        );
        assert!(
            workload_output.status.success(),
            "native {bits}-bit workload tests failed: {workload_report}"
        );
        assert_clean_python_suite(&workload_report, "CanaryWorkloadTests", 11);
    }
    let empty = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_canary_evidence.py",
            "--target-bits",
            "64",
            "RequiredCanaryFamilyThatDoesNotExist",
        ])
        .output()
        .expect("run missing native canary selector");
    assert!(
        !empty.status.success(),
        "missing required native canary family must be nonpass"
    );
    let mut sentinels = canary_literals(&read("scripts/fixtures/canary_workload.c"));
    sentinels.extend(canary_literals(&read(
        "scripts/fixtures/privacy-stack-workload.c",
    )));
    // H7 slice D: 21 hosted families plus the object-lane CKA_VALUE decoy
    // (CANARY_OBJECT_*), covered by the scanner self-test like the rest.
    // Coverage is proven per family name: the self-test exercises each
    // family's literal internally but prints only the family, since
    // secret-shaped literals are outside the checker's upload vocabulary.
    assert_eq!(sentinels.len(), 22, "unexpected fixture sentinel inventory");
    for sentinel in sentinels {
        let family = sentinel.split('_').nth(1).expect("canary family");
        assert!(
            scanner_sentinel_line_present(&lanes, family),
            "scanner self-test omitted fixture sentinel family {family}"
        );
    }

    let dumper = run_ok(
        "python3",
        &["-I", "scripts/dump-owned-bpf-maps.py", "--self-test"],
    );
    assert!(dumper.contains("nonzero valid JSON rejected: OK"));
    assert!(dumper.contains("ordinary dump list validation: OK"));
    assert!(dumper.contains("receipt fresh write is 0600: OK"));
    assert!(dumper.contains("receipt refuses a planted symlink: OK"));
    assert!(dumper.contains("receipt breaks a planted hardlink: OK"));
    assert!(dumper.contains("receipt re-run overwrites a stale receipt: OK"));

    let harness = induced
        .split_once("#define _GNU_SOURCE\n")
        .unwrap()
        .1
        .split_once("\nEOF\n")
        .unwrap()
        .0;
    assert!(!harness.contains("BPF_MAP_FREEZE"));
    let source = directory.path().join("freeze-policy-maps.c");
    let binary = directory.path().join("freeze-policy-maps");
    fs::write(&source, format!("#define _GNU_SOURCE\n{harness}")).unwrap();
    let compiled = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&binary)
        .arg(source)
        .output()
        .expect("compile freeze harness");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let harness_test = Command::new(binary)
        .arg("--self-test")
        .output()
        .expect("run freeze predicate self-test");
    assert!(harness_test.status.success());
    assert!(
        String::from_utf8_lossy(&harness_test.stdout)
            .contains("freeze matched-result self-test: OK")
    );

    let inspector = run_ok("python3", &["scripts/check-bpf-map-defs.py", "--self-test"]);
    assert!(inspector.contains("policy inventory self-test: OK"));
    assert!(inspector.contains("malformed map definitions rejected: OK"));
}

/// The sentinel-family match is whole-line: an `INTERFACEALIAS` line
/// proves `INTERFACEALIAS` only, never its `INTERFACE` prefix.
#[test]
fn scanner_sentinel_match_is_whole_line() {
    let output = "noise\nscanner sentinel OK: INTERFACEALIAS\ntrailing";
    assert!(!scanner_sentinel_line_present(output, "INTERFACE"));
    assert!(scanner_sentinel_line_present(output, "INTERFACEALIAS"));
    assert!(!scanner_sentinel_line_present(output, "FACE"));
    let both = "scanner sentinel OK: INTERFACE\nscanner sentinel OK: INTERFACEALIAS\n";
    assert!(scanner_sentinel_line_present(both, "INTERFACE"));
    assert!(scanner_sentinel_line_present(both, "INTERFACEALIAS"));
}
