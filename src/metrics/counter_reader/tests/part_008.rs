
/// CLI-shaped counter `run`: real parsed argv → the real owned-child run
/// to `-o` JSON. The owned workload maps no provider, so the capture
/// attaches to zero endpoints; the run-specific delta under test is the
/// owned child through session preparation with a Counter policy, which
/// the profile cells never drive. The child proves it ran (marker plus
/// exact exit status) and the document proves the counter measurement
/// ran (counts collection, fresh, no functions).
#[test]
#[ignore = "requires authorized native Multi staging as root: run --counter-mode counts with an owned child to -o JSON"]
fn counter_cli_run_counts_with_owned_child_lp64() {
    let _signal_guard = crate::run::ActualSignalTestGuard::hold();
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64",
        );
        return;
    }
    let mode = CounterMode::Counts;
    let id = std::process::id();
    let out_path = std::env::temp_dir().join(format!("p11scope-counter-run-{id}.json"));
    let _cleanup = RemoveReportOnDrop(out_path.clone());
    let marker_path = counter_cli_run_marker_path(id);
    let _marker_cleanup = RemoveReportOnDrop(marker_path.clone());
    let out_text = out_path.to_string_lossy().into_owned();
    let marker_text = marker_path.to_string_lossy().into_owned();
    let script = format!("printf ran > '{marker_text}'");
    let argv = [
        "run",
        "--mode",
        "metrics",
        "--counter-mode",
        mode.name(),
        "--attach-backend",
        "multi",
        "-o",
        out_text.as_str(),
        "--",
        "/bin/sh",
        "-c",
        script.as_str(),
    ];
    let Ok(crate::cli::Command::Run(run_args)) = crate::cli::parse(argv) else {
        panic!("counter run argv must parse as an owned run");
    };
    assert_eq!(run_args.counter_mode, Some(mode));
    assert!(run_args.metrics);
    assert_eq!(
        run_args.attach_backend,
        crate::attach::BackendSelection::Multi
    );
    let policy = crate::run::capture_policy(
        run_args.kind,
        run_args.metrics,
        run_args.unsafe_requested,
        run_args.counter_mode,
        run_args.track_short_lived,
        run_args.select_endpoint.as_deref(),
    )
    .expect("counter run argv builds its policy");
    assert_eq!(policy, crate::attach::CapturePolicy::Counter(mode));
    let outcome = crate::run::run_owned(&run_args).expect("owned counter run completes");
    assert_eq!(outcome.child_exit_code, Some(0));
    assert!(!outcome.child_still_running);
    assert!(marker_path.is_file(), "the observed command never ran");
    let text = std::fs::read_to_string(&out_path).expect("-o report exists");
    let document: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(document["schema"], "p11scope/observed-profile/v3-metrics");
    assert_eq!(document["lane"], "metrics");
    assert_eq!(document["capture"]["mode"], "metrics");
    // Owned runs capture the command's tree in a dedicated cgroup,
    // so the report scope is cgroup, never the child pid.
    assert_eq!(document["capture"]["scope"], "cgroup");
    let collection = &document["evidence"]["counter_collection"];
    assert_eq!(collection["mode"], mode.name());
    assert_eq!(collection["status"], "fresh");
    assert_eq!(collection["health"]["saturated"], false);
    assert_eq!(collection["health"]["contended"], false);
    assert_eq!(collection["discontinuity"], false);
    assert!(collection["failure"].is_null());
    let functions = document["functions"].as_array().expect("functions array");
    assert!(functions.is_empty(), "zero endpoints, zero functions");
    // Non-counter twin: the same owned workload without
    // --counter-mode must reach the same verdict and kernel
    // control evidence (the counter verdict is the plain verdict).
    let twin_id = id.wrapping_add(1);
    let twin_out = std::env::temp_dir().join(format!("p11scope-counter-run-{twin_id}.json"));
    let _twin_cleanup = RemoveReportOnDrop(twin_out.clone());
    let twin_marker = counter_cli_run_marker_path(twin_id);
    let _twin_marker_cleanup = RemoveReportOnDrop(twin_marker.clone());
    let twin_out_text = twin_out.to_string_lossy().into_owned();
    let twin_marker_text = twin_marker.to_string_lossy().into_owned();
    let twin_script = format!("printf ran > '{twin_marker_text}'");
    let twin_argv = [
        "run",
        "--mode",
        "metrics",
        "--attach-backend",
        "multi",
        "-o",
        twin_out_text.as_str(),
        "--",
        "/bin/sh",
        "-c",
        twin_script.as_str(),
    ];
    let Ok(crate::cli::Command::Run(twin_args)) = crate::cli::parse(twin_argv) else {
        panic!("twin run argv must parse as an owned run");
    };
    assert_eq!(twin_args.counter_mode, None);
    let twin_outcome = crate::run::run_owned(&twin_args).expect("owned twin run completes");
    assert_eq!(twin_outcome.child_exit_code, Some(0));
    assert!(!twin_outcome.child_still_running);
    assert!(twin_marker.is_file(), "the twin command never ran");
    let twin_text = std::fs::read_to_string(&twin_out).expect("twin -o report exists");
    let twin: serde_json::Value = serde_json::from_str(&twin_text).expect("valid twin JSON");
    assert_eq!(twin["schema"], "p11scope/observed-profile/v3-metrics");
    assert_eq!(
        document["evidence"]["completeness"], twin["evidence"]["completeness"],
        "counter and plain runs must agree on completeness"
    );
    assert_eq!(
        document["evidence"]["kernel_control"], twin["evidence"]["kernel_control"],
        "counter and plain runs must agree on kernel control"
    );
    eprintln!("COUNTER_CLI_RUN child=0 functions=0 status=fresh");
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures, validated timestamps format2 object, functional kernel Multi attachment, and authorized native Multi staging"]
fn counter_bank_session_boundary_511_512_timestamps_growth_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_timestamps_growth_lp64",
        );
        return;
    }
    native_growth_population_with_backend_and_mode(
        513,
        crate::attach::AttachBackend::Multi,
        CounterMode::Timestamps,
    );
}

#[test]
#[ignore = "requires LP64 counter-bank-growth fixtures, validated latency format2 object, functional kernel Multi attachment, and authorized native Multi staging"]
fn counter_bank_session_boundary_511_512_latency_growth_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_boundary_511_512_latency_growth_lp64",
        );
        return;
    }
    native_growth_population_with_backend_and_mode(
        513,
        crate::attach::AttachBackend::Multi,
        CounterMode::Latency,
    );
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures, validated timestamps format2 object, and separate FD/memory/native admission for 8192 distinct timestamp endpoints after the boundary pilot"]
fn counter_bank_session_useful_8192_timestamps_growth_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_useful_8192_timestamps_growth_multi_lp64",
        );
        return;
    }
    native_growth_population_with_backend_and_mode(
        8192,
        crate::attach::AttachBackend::Multi,
        CounterMode::Timestamps,
    );
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures, validated latency format2 object, and separate FD/memory/native admission for 8192 distinct latency endpoints after the boundary pilot"]
fn counter_bank_session_useful_8192_latency_growth_multi_lp64() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::counter_reader::tests::counter_bank_session_useful_8192_latency_growth_multi_lp64",
        );
        return;
    }
    native_growth_population_with_backend_and_mode(
        8192,
        crate::attach::AttachBackend::Multi,
        CounterMode::Latency,
    );
}

// ---- selected-detail toggle (A2.8, R5) ----

/// Scripted cumulative sample with explicit row counts: the reader
/// seam for collector behavior across a detail window (cadence,
/// failure and replacement are all collector-side).
fn toggle_scripted(
    entered: [u64; 2],
    returned: [u64; 2],
    errors: [u64; 2],
    rvs: [[u64; 3]; 2],
) -> Scripted {
    let mut stats = BTreeMap::new();
    for (slot, ((entered, returned), errors)) in
        entered.into_iter().zip(returned).zip(errors).enumerate()
    {
        stats.insert(
            slot as u32,
            vec![
                SlotStats {
                    entered,
                    returned,
                    errors,
                    total_ns: 10 * returned,
                    max_ns: if returned == 0 { 0 } else { 10 },
                    buckets: [0; 32],
                },
                SlotStats::ZERO,
            ],
        );
    }
    let mut rv_list = Vec::new();
    for (slot, counts) in rvs.into_iter().enumerate() {
        for (rv, count) in [0, HIGH_RV, u64::MAX].into_iter().zip(counts) {
            rv_list.push((key(slot as u32, rv), [count, 0]));
        }
    }
    Scripted {
        mode: CounterMode::Counts,
        cpus: 2,
        stats,
        rvs: rv_list,
        rv_lookup: None,
        published: None,
        health: CounterHealth::default(),
        kernel: KernelEvidence::default(),
        routing: None,
        fault_bits: 0,
        fail: None,
        accesses: Cell::new(0),
        rv_reads: Cell::new(0),
        clocks: [Some(10), Some(20)],
        clock_reads: Cell::new(0),
    }
}

#[test]
fn counter_detail_two_collectors_telescope_across_window() {
    // Parent §2 collectors clause: A reads every sample, B reads a
    // sparse cadence with one injected scrape failure; after
    // settlement both telescopes equal terminal-minus-baseline, and
    // a replacement generation discontinues without cross-deltas.
    let pool = test_pool();
    let mut a = CounterCollector::new(LIMITS, pool.reserver());
    let mut b = CounterCollector::new(LIMITS, pool.reserver());
    let generation = NonZeroU64::new(7).unwrap();
    let r0 = toggle_scripted([3, 1], [5, 1], [1, 0], [[2, 1, 2], [1, 0, 0]]);
    let r1 = toggle_scripted([5, 2], [7, 2], [1, 0], [[3, 2, 2], [2, 0, 0]]);
    let r2 = toggle_scripted([8, 2], [9, 2], [2, 0], [[4, 2, 3], [2, 0, 0]]);
    let read = |sample: &Scripted, gen_id| {
        acquire(sample, gen_id, &plan(), LIMITS, &pool.reserver()).unwrap()
    };
    assert_eq!(
        a.observe(Ok(read(&r0, generation))),
        CounterObservation::Initial
    );
    assert_eq!(
        b.observe(Ok(read(&r0, generation))),
        CounterObservation::Initial
    );
    let CounterObservation::Advanced { deltas: a1, .. } = a.observe(Ok(read(&r1, generation)))
    else {
        panic!("A advances across its first span");
    };
    assert_eq!((a1[0].entered, a1[0].returned, a1[0].errors), (2, 2, 0));
    // B skips the middle sample, then fails one scrape: neither its
    // baseline nor its generation moves.
    assert_eq!(
        b.observe(Err(ReadStage::Budget)),
        CounterObservation::ReadFailed(ReadStage::Budget)
    );
    assert!(b.current().is_some(), "a failed scrape keeps its baseline");
    let CounterObservation::Advanced { deltas: a2, .. } = a.observe(Ok(read(&r2, generation)))
    else {
        panic!("A advances across its second span");
    };
    assert_eq!((a2[0].entered, a2[0].returned, a2[0].errors), (3, 2, 1));
    let CounterObservation::Advanced { deltas: b_span, .. } =
        b.observe(Ok(read(&r2, generation)))
    else {
        panic!("B advances across its skipped span");
    };
    // B skipped a read and failed a scrape, yet its single span
    // equals A's summed spans equals terminal-minus-baseline.
    for (index, delta) in b_span.iter().enumerate() {
        let pair = &a1[index];
        let latter = &a2[index];
        assert_eq!(
            (delta.entered, delta.returned, delta.errors),
            (
                pair.entered + latter.entered,
                pair.returned + latter.returned,
                pair.errors + latter.errors
            ),
            "row {index} telescopes across the skipped read"
        );
        let mut both = BTreeMap::new();
        for (rv, count) in pair.rv_counts.iter().chain(latter.rv_counts.iter()) {
            *both.entry(*rv).or_insert(0) += count;
        }
        assert_eq!(delta.rv_counts, both, "row {index} RVs telescope");
    }
    assert_eq!((b_span[0].entered, b_span[0].returned), (5, 4));
    // Session replacement: both collectors discontinue with no
    // cross-generation delta, then telescope again within the new
    // generation.
    let next = NonZeroU64::new(8).unwrap();
    let r3 = toggle_scripted([1, 0], [1, 0], [0, 0], [[1, 0, 0], [0, 0, 0]]);
    let r4 = toggle_scripted([4, 1], [3, 1], [1, 0], [[2, 1, 0], [1, 0, 0]]);
    for collector in [&mut a, &mut b] {
        assert_eq!(
            collector.observe(Ok(read(&r3, next))),
            CounterObservation::GenerationChanged {
                previous: 7,
                current: 8
            }
        );
        let CounterObservation::Advanced { deltas, .. } =
            collector.observe(Ok(read(&r4, next)))
        else {
            panic!("the new generation telescopes");
        };
        assert_eq!((deltas[0].entered, deltas[0].returned), (3, 2));
    }
}

#[test]
fn counter_detail_generation_change_reports_discontinuity_without_merge() {
    // "Never summed" at the reader seam: a detail-generation read
    // observed on a broad collector reports GenerationChanged with
    // no cross-delta; an independent detail collector telescopes on
    // its own stream. Broad and detail rows never add together.
    let pool = test_pool();
    let broad_gen = NonZeroU64::new(7).unwrap();
    let detail_gen = NonZeroU64::new(9).unwrap();
    let mut broad = CounterCollector::new(LIMITS, pool.reserver());
    let mut detail = CounterCollector::new(LIMITS, pool.reserver());
    let b0 = toggle_scripted([3, 1], [5, 1], [1, 0], [[2, 1, 2], [1, 0, 0]]);
    let b1 = toggle_scripted([5, 2], [7, 2], [1, 0], [[3, 2, 2], [2, 0, 0]]);
    let d0 = toggle_scripted([0, 0], [0, 0], [0, 0], [[0, 0, 0], [0, 0, 0]]);
    let d1 = toggle_scripted([2, 0], [2, 0], [0, 0], [[2, 0, 0], [0, 0, 0]]);
    let read = |sample: &Scripted, gen_id| {
        acquire(sample, gen_id, &plan(), LIMITS, &pool.reserver()).unwrap()
    };
    assert_eq!(
        broad.observe(Ok(read(&b0, broad_gen))),
        CounterObservation::Initial
    );
    assert_eq!(
        broad.observe(Ok(read(&d0, detail_gen))),
        CounterObservation::GenerationChanged {
            previous: 7,
            current: 9
        },
        "a detail read never merges into a broad baseline"
    );
    assert_eq!(
        detail.observe(Ok(read(&d0, detail_gen))),
        CounterObservation::Initial
    );
    let CounterObservation::Advanced { deltas, .. } = detail.observe(Ok(read(&d1, detail_gen)))
    else {
        panic!("the detail stream telescopes on its own");
    };
    assert_eq!((deltas[0].entered, deltas[0].returned), (2, 2));
    // The broad stream, continued on its own generation elsewhere,
    // still telescopes exactly (proves the streams stay separate).
    let mut broad_alone = CounterCollector::new(LIMITS, pool.reserver());
    assert_eq!(
        broad_alone.observe(Ok(read(&b0, broad_gen))),
        CounterObservation::Initial
    );
    let CounterObservation::Advanced { deltas, .. } =
        broad_alone.observe(Ok(read(&b1, broad_gen)))
    else {
        panic!("the broad stream telescopes on its own");
    };
    assert_eq!((deltas[0].entered, deltas[0].returned), (2, 2));
}

#[test]
fn growth_fd_floor_covers_retained_links_and_stage_charge() {
    assert_eq!(growth_fd_soft_floor(513), 5122);
    assert_eq!(growth_fd_soft_floor(8192), 20480);
    // The 8192-run peak: 15 prior stages retain 15360 links, the last
    // stage charges 512 * 2 + 1 + 1 = 1026 more, and session maps,
    // fixtures and pipes hold under 100.
    assert!(growth_fd_soft_floor(8192) > 15360 + 1026 + 100);
    // The 513-run first stage (1026) exceeds a small host's default
    // soft limit of 1024, which is why the cell raises it.
    assert!(growth_fd_soft_floor(513) > 1026);
}

#[test]
fn growth_fd_budget_raises_soft_only_when_short() {
    use std::cell::Cell;
    // Soft already suffices: no setrlimit call.
    let calls = Cell::new(0);
    ensure_fd_budget_with(
        1026,
        || Ok((524288, 524288)),
        |_, _| {
            calls.set(calls.get() + 1);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(calls.get(), 0);
    // Soft short, hard sufficient: raise soft only.
    let seen = Cell::new((0, 0));
    ensure_fd_budget_with(
        5122,
        || Ok((1024, 524288)),
        |soft, hard| {
            seen.set((soft, hard));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(seen.get(), (5122, 524288));
    // Hard short too: raise both (the privileged cell runs as root).
    let seen = Cell::new((0, 0));
    ensure_fd_budget_with(
        5122,
        || Ok((1024, 1024)),
        |soft, hard| {
            seen.set((soft, hard));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(seen.get(), (5122, 5122));
    // A failed raise surfaces; the cell turns it into a loud panic.
    let failed = ensure_fd_budget_with(
        5122,
        || Ok((1024, 1024)),
        |_, _| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
    );
    assert!(failed.is_err());
}

#[test]
#[ignore = "requires prebuilt LP64 growth fixtures and a kernel that rejects the counter-bank object as too complex (E2BIG at load)"]
fn counter_bank_session_verifier_complexity_refuses_clean_lp64() {
    use crate::attach::counter_banks::BankReservation;
    use std::path::PathBuf;
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let provider = PathBuf::from(
        std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_PROVIDER")
            .expect("prebuild counter-bank-growth.c with -DCOUNTER_BANK_GROWTH_PROVIDER"),
    );
    let workload = PathBuf::from(
        std::env::var_os("P11SCOPE_COUNTER_GROWTH_FIXTURE_WORKLOAD")
            .expect("prebuild counter-bank-growth.c's LP64 dlopen/pthread driver"),
    );
    let fixture = GrowthDriver::spawn(&workload, &provider);
    let cpus = aya::util::nr_cpus().unwrap();
    let pool = SemanticResourcePool::reference_limit(2 * 1024 * 1024 * 1024);
    let base = BankReservation {
        retained_bytes: 128 * 1024 * 1024,
        transient_bytes: 64 * 1024 * 1024,
        metadata_bytes: 32 * 1024 * 1024,
        file_descriptors: cpus.checked_mul(4).unwrap() + 512,
    };
    // Embedded bytes, never staged OUT_DIR files: privileged cells
    // also run from a delivered binary (CI shards, Fedora live
    // hosts), where the build directory does not exist.
    let artifact = crate::attach::counter_banks::counter_object_for_mode(CounterMode::Counts);
    let scope = crate::attach::Scope::Pid(fixture.child.id());
    match Session::prepare_counter_banks(&scope, artifact, base, &pool.reserver()) {
        Ok(_) => panic!(
            "this refusal cell runs only where the kernel rejects the counter object with E2BIG; preparation succeeded"
        ),
        Err(error) => {
            let full = format!("{error:#}");
            if full.contains("helper 181") {
                panic!(
                    "this cell needs a kernel with bpf_loop that still rejects the object; the old-kernel refusal cell owns pre-5.17 kernels: {full}"
                );
            }
            let text = error.to_string();
            assert_eq!(
                text,
                "counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)",
                "{full}"
            );
            assert!(text.len() < 512, "refusal must stay finite: {text}");
            assert!(
                !text.contains("Processed") && !text.contains("insn"),
                "no raw verifier log may survive: {text}"
            );
        }
    }
}
