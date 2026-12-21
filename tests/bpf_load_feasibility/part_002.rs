
/// Root runs the parallel-load overlap probe: K worker threads each load
/// a disjoint program subset from its own Ebpf instance behind a start
/// barrier, reporting both the contended-sum overlap ratio and the
/// honest speedup against a serial reference (baseline means when
/// P11SCOPE_FEASIBILITY_BASELINE is set, else one in-process serial
/// pass). Reports the kernel-side serialization the design must live
/// with. Nothing is attached or retained.
#[test]
#[ignore = "privileged: parallel BPF load overlap probe; run as root with --ignored --test-threads=1"]
fn parallel_load_measures_kernel_overlap() {
    const CELL: &str = "parallel_load_measures_kernel_overlap";
    require_root(CELL);
    let trials = trial_count(5);
    let id = run_id();
    let kernel = kernel_release();
    let mut sink = Sink::open(CELL);
    let _stats = StatsGuard::engage();
    let stats_label = bpf_stats_enabled().unwrap_or_else(|| "?".to_string());

    let bytes = p11scope::EBPF_OBJECT;
    assert!(!bytes.is_empty(), "Detailed object must be embedded");
    let programs = program_sections(bytes);
    assert!(
        programs.len() >= 4,
        "need at least 4 programs to split across workers"
    );
    // Longest-processing-time order from the lane's own per-program means
    // (per_program_load_times, warm multi on the dev host, kernel 7.0):
    // dealing round-robin over descending cost balances worker sums.
    // Fallback when P11SCOPE_FEASIBILITY_BASELINE is unset; other
    // hosts/kernels must pass their own baseline JSONL.
    const COST_ORDER: [&str; 20] = [
        "p11_return",
        "interface_list_worker",
        "interface_return",
        "p11_entry",
        "sched_process_exec",
        "sched_process_exit",
        "function_list_return",
        "interface_list_return",
        "function_list_entry",
        "interface_list_entry",
        "interface_entry",
        "dl_debug_state",
        "p11_inst_vma_map",
        "p11_inst_vma_unmap",
        "p11_inst_vma_copy",
        "task_newtask",
        "p11_selected_bootstrap",
        "p11_image_query",
        "p11_image_exec_release",
        "p11_selected_cgroup_migrate",
    ];
    let mut by_name: BTreeMap<&str, aya_obj::ProgramSection> = BTreeMap::new();
    for (name, section) in &programs {
        by_name.insert(name.as_str(), section.clone());
    }
    // The set equality in both branches fails loud if the object
    // gains, loses, or renames a program.
    let expected: BTreeSet<String> = by_name.keys().map(|name| name.to_string()).collect();
    let (cost_order, cost_source, baseline) = match std::env::var_os(BASELINE_ENV) {
        Some(path) => {
            let path = path.to_string_lossy().into_owned();
            let baseline = baseline_program_costs(&path, "detailed")
                .unwrap_or_else(|error| panic!("{CELL}: baseline {path}: {error}"));
            let order = order_by_cost(&baseline.programs, &expected)
                .unwrap_or_else(|error| panic!("{CELL}: baseline {path}: {error}"));
            println!(
                "{CELL}: deal order from baseline {path} ({} programs)",
                order.len()
            );
            (order, format!("baseline:{path}"), Some(baseline))
        }
        None => {
            assert_eq!(
                by_name.len(),
                COST_ORDER.len(),
                "{CELL}: Detailed program set drifted; re-derive COST_ORDER"
            );
            for name in COST_ORDER {
                assert!(
                    by_name.contains_key(name),
                    "{CELL}: Detailed program {name} missing; re-derive COST_ORDER"
                );
            }
            println!(
                "{CELL}: WARNING: {BASELINE_ENV} unset; dealing by the dev-host 7.0 const order - pass this host's per_program JSONL on other kernels"
            );
            (
                COST_ORDER.iter().map(|name| name.to_string()).collect(),
                "const-fallback-7.0".to_string(),
                None,
            )
        }
    };
    let (serial_reference_ns, serial_reference_source) = match baseline.as_ref() {
        Some(costs) => (costs.serial_reference_ns() as u64, cost_source.clone()),
        None => {
            println!(
                "{CELL}: no baseline; measuring an in-process serial reference (one full load)"
            );
            let btf = aya::Btf::from_sys_fs().expect("reference BTF must load");
            let (mut ebpf, maps_wall) = load_object_maps(bytes, &btf);
            let mut program_sum = Duration::ZERO;
            for (name, section) in &programs {
                let variant = if is_uprobe_section(section) {
                    Variant::Multi
                } else {
                    Variant::Single
                };
                program_sum += load_program_timed(&mut ebpf, name, section, variant, &btf).wall;
            }
            drop(ebpf);
            let reference = maps_wall + program_sum;
            println!(
                "{CELL}: in-process serial reference: {:.3}s",
                reference.as_secs_f64()
            );
            (reference.as_nanos() as u64, "in-process".to_string())
        }
    };
    for workers in [2usize, 4usize] {
        // LPT partition: round-robin over descending cost keeps worker
        // sums balanced (name-sorted round-robin stacked p11_return and
        // interface_list_worker on one worker, capping speedup at 1.5x).
        let deal = deal_round_robin(&cost_order, workers);
        let balance = baseline
            .as_ref()
            .and_then(|costs| worker_balance(&deal, &costs.programs));
        match balance {
            Some(ratio) => {
                println!("{CELL}: workers={workers}: baseline cost balance max/min={ratio:.2}x");
                if ratio > 1.5 {
                    println!(
                        "{CELL}: WARNING: workers={workers}: imbalanced deal ({ratio:.2}x); speedup understates kernel overlap"
                    );
                }
            }
            None if baseline.is_some() => {
                println!("{CELL}: WARNING: workers={workers}: balance unknown (zero cost sum)")
            }
            None => {}
        }
        let mut parts: Vec<Vec<(String, aya_obj::ProgramSection)>> = vec![Vec::new(); workers];
        for (worker, subset) in deal.into_iter().enumerate() {
            for name in subset {
                let section = by_name.get(name.as_str()).expect("checked above").clone();
                parts[worker].push((name, section));
            }
        }
        for trial in 0..trials {
            let barrier = Arc::new(Barrier::new(workers + 1));
            let parts = parts.clone();
            let handles: Vec<_> = parts
                .into_iter()
                .map(|subset| {
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || -> WorkerOutcome {
                        let btf_start = Instant::now();
                        let btf = aya::Btf::from_sys_fs().expect("worker BTF must load");
                        let btf_wall = btf_start.elapsed();
                        barrier.wait();
                        let start = Instant::now();
                        let (mut ebpf, maps_wall) = load_object_maps(bytes, &btf);
                        let mut rows = Vec::new();
                        for (name, section) in &subset {
                            let variant = if is_uprobe_section(section) {
                                Variant::Multi
                            } else {
                                Variant::Single
                            };
                            let row = load_program_timed(&mut ebpf, name, section, variant, &btf);
                            rows.push((
                                row.name,
                                format!("{section:?}"),
                                variant.label(),
                                row.wall,
                                row.prog_id,
                                row.verified_insns,
                            ));
                        }
                        WorkerOutcome {
                            rows,
                            maps_wall,
                            btf_wall,
                            wall: start.elapsed(),
                        }
                    })
                })
                .collect();
            barrier.wait();
            let parallel_start = Instant::now();
            let mut outcomes = Vec::new();
            for (worker, handle) in handles.into_iter().enumerate() {
                let outcome: WorkerOutcome = handle.join().unwrap_or_else(|_| {
                    panic!("{CELL}: worker {worker} panicked (trial {trial}, workers {workers})")
                });
                outcomes.push(outcome);
            }
            let parallel_wall = parallel_start.elapsed();
            let mut serial_sum = Duration::ZERO;
            let mut loaded = 0usize;
            for (worker, outcome) in outcomes.iter().enumerate() {
                for (name, section, variant, wall, prog_id, verified_insns) in &outcome.rows {
                    serial_sum += *wall;
                    loaded += 1;
                    sink.row(&serde_json::json!({
                        "cell": CELL, "run_id": id, "kernel": kernel,
                        "bpf_stats_enabled": stats_label, "object": "detailed",
                        "workers": workers, "trial": trial, "worker": worker,
                        "variant": variant, "phase": "program",
                        "name": name, "section": section,
                        "wall_ns": wall.as_nanos() as u64,
                        "prog_id": prog_id, "verified_insns": verified_insns,
                        "worker_maps_wall_ns": outcome.maps_wall.as_nanos() as u64,
                        "worker_btf_wall_ns": outcome.btf_wall.as_nanos() as u64,
                        "worker_wall_ns": outcome.wall.as_nanos() as u64,
                    }));
                }
            }
            assert_eq!(
                loaded,
                programs.len(),
                "{CELL}: every program must load exactly once across workers"
            );
            let overlap = overlap_ratio(serial_sum, parallel_wall);
            let honest = honest_speedup(serial_reference_ns, parallel_wall);
            sink.row(&serde_json::json!({
                "cell": CELL, "run_id": id, "kernel": kernel,
                "object": "detailed", "workers": workers, "trial": trial,
                "phase": "summary", "parallel_wall_ns": parallel_wall.as_nanos() as u64,
                "serial_sum_ns": serial_sum.as_nanos() as u64,
                "overlap_ratio": overlap,
                "serial_reference_ns": serial_reference_ns,
                "serial_reference_source": serial_reference_source,
                "honest_speedup": honest,
                "cost_source": cost_source, "worker_balance": balance,
            }));
            println!(
                "{CELL}: workers={workers} trial={trial}: parallel={:.3}s serial-ref={:.3}s honest={honest:.2}x overlap={overlap:.2}x",
                parallel_wall.as_secs_f64(),
                serial_reference_ns as f64 / 1e9,
            );
        }
    }
}

/// Section-dispatched single load for the cleanup twin: the same
/// loader choice as `load_program_timed` (uprobes via multi), but
/// Result-returning so the injected failure surfaces instead of
/// panicking. Skips verifier-stats reads; the twin asserts cleanup.
fn twin_load_one(
    ebpf: &mut aya::Ebpf,
    name: &str,
    section: &aya_obj::ProgramSection,
    btf: &aya::Btf,
    worker: usize,
) -> Result<(), String> {
    use aya_obj::ProgramSection::*;
    let tag = format!("worker {worker}");
    match section {
        UProbe { .. } | URetProbe { .. } => {
            let prog: &mut aya::programs::UProbe = ebpf
                .program_mut(name)
                .ok_or_else(|| format!("{tag}: program {name} missing"))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| format!("{tag}: {error}"))?;
            prog.load_multi()
                .map_err(|error| format!("{tag}: loading {name}: {error}"))?;
        }
        RawTracePoint => {
            let prog: &mut aya::programs::RawTracePoint = ebpf
                .program_mut(name)
                .ok_or_else(|| format!("{tag}: program {name} missing"))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| format!("{tag}: {error}"))?;
            prog.load()
                .map_err(|error| format!("{tag}: loading raw {name}: {error}"))?;
        }
        BtfTracePoint => {
            let prog: &mut aya::programs::BtfTracePoint = ebpf
                .program_mut(name)
                .ok_or_else(|| format!("{tag}: program {name} missing"))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| format!("{tag}: {error}"))?;
            let target = attach_target(name);
            prog.load(target, btf)
                .map_err(|error| format!("{tag}: loading BTF {name} on {target}: {error}"))?;
        }
        FEntry { .. } => {
            let prog: &mut aya::programs::FEntry = ebpf
                .program_mut(name)
                .ok_or_else(|| format!("{tag}: program {name} missing"))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| format!("{tag}: {error}"))?;
            let target = attach_target(name);
            prog.load(target, btf)
                .map_err(|error| format!("{tag}: loading fentry {name} on {target}: {error}"))?;
        }
        FExit { .. } => {
            let prog: &mut aya::programs::FExit = ebpf
                .program_mut(name)
                .ok_or_else(|| format!("{tag}: program {name} missing"))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| format!("{tag}: {error}"))?;
            let target = attach_target(name);
            prog.load(target, btf)
                .map_err(|error| format!("{tag}: loading fexit {name} on {target}: {error}"))?;
        }
        Iter { .. } => {
            let prog: &mut aya::programs::Iter = ebpf
                .program_mut(name)
                .ok_or_else(|| format!("{tag}: program {name} missing"))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| format!("{tag}: {error}"))?;
            let target = attach_target(name);
            prog.load(target, btf)
                .map_err(|error| format!("{tag}: loading iter {name} on {target}: {error}"))?;
        }
        other => {
            return Err(format!(
                "{tag}: no harness loader for section {other:?} ({name})"
            ));
        }
    }
    Ok(())
}

/// Root runs the parallel-load cleanup twin: one worker is injected a
/// missing program name, so the parallel load fails partway. The failure
/// must surface with the missing name, and every worker's Ebpf stays the
/// single cleanup owner: dropping them must return the FD count to its
/// baseline (no leaked prog/map FDs) with nothing attached or retained.
#[test]
#[ignore = "privileged: parallel-load partial-failure cleanup twin; run as root with --ignored --test-threads=1"]
fn parallel_load_partial_failure_retains_cleanup_owner() {
    const CELL: &str = "parallel_load_partial_failure_retains_cleanup_owner";
    require_root(CELL);
    let bytes = p11scope::EBPF_OBJECT;
    assert!(!bytes.is_empty(), "Detailed object must be embedded");
    let programs = program_sections(bytes);
    assert!(
        programs.len() >= 4,
        "need at least 4 programs to split across workers"
    );
    const BOGUS: &str = "definitely_missing_program";
    assert!(
        !programs.iter().any(|(name, _)| name == BOGUS),
        "injected failure name must not collide with a real program"
    );
    let baseline_fds = fd_count();
    let workers = 4usize;
    let mut parts: Vec<Vec<(String, Option<aya_obj::ProgramSection>)>> = vec![Vec::new(); workers];
    for (index, (name, section)) in programs.iter().enumerate() {
        parts[index % workers].push((name.clone(), Some(section.clone())));
    }
    // Inject the failure into worker 1 after its real programs, so it
    // loads successfully first and then fails partway.
    parts[1].push((BOGUS.to_string(), None));
    let injected_real_share = parts[1].len() - 1;
    let barrier = Arc::new(Barrier::new(workers + 1));
    let handles: Vec<_> = parts
        .into_iter()
        .enumerate()
        .map(|(worker, subset)| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || -> Result<usize, (usize, String)> {
                let btf = aya::Btf::from_sys_fs()
                    .map_err(|error| (0, format!("worker {worker} BTF: {error}")))?;
                barrier.wait();
                let (mut ebpf, _maps_wall) = load_object_maps(bytes, &btf);
                let mut loaded = 0usize;
                for (name, section) in &subset {
                    let Some(section) = section else {
                        return Err((
                            loaded,
                            format!("worker {worker}: program {name} missing from object"),
                        ));
                    };
                    if ebpf.program_mut(name).is_none() {
                        return Err((
                            loaded,
                            format!("worker {worker}: program {name} missing from object"),
                        ));
                    }
                    twin_load_one(&mut ebpf, name, section, &btf, worker)
                        .map_err(|error| (loaded, error))?;
                    loaded += 1;
                }
                Ok(loaded)
            })
        })
        .collect();
    barrier.wait();
    let mut failures = Vec::new();
    let mut total_loaded = 0usize;
    let mut injected_partial = 0usize;
    for (worker, handle) in handles.into_iter().enumerate() {
        match handle.join() {
            Ok(Ok(loaded)) => total_loaded += loaded,
            Ok(Err((partial, error))) => {
                total_loaded += partial;
                if worker == 1 {
                    injected_partial = partial;
                }
                failures.push((worker, error));
            }
            Err(_) => panic!("{CELL}: worker {worker} panicked"),
        }
    }
    // Every worker's Ebpf dropped at thread exit; FDs must be back.
    assert_eq!(
        failures.len(),
        1,
        "{CELL}: exactly the injected worker must fail, got {failures:?}"
    );
    assert_eq!(
        failures[0].0, 1,
        "{CELL}: the injected worker must be worker 1"
    );
    assert!(
        failures[0].1.contains(BOGUS),
        "{CELL}: the failure must name the missing program, got {:?}",
        failures[0].1
    );
    assert_eq!(
        injected_partial, injected_real_share,
        "{CELL}: the injected worker must load its real share before failing"
    );
    assert_eq!(
        total_loaded,
        programs.len(),
        "{CELL}: every real program must still load exactly once"
    );
    assert_eq!(
        fd_count(),
        baseline_fds,
        "{CELL}: dropping the workers must close every prog/map FD"
    );
    println!(
        "{CELL}: injected failure surfaced ({:?}); {} real programs loaded; FDs {} -> {} (no leak)",
        failures[0].1,
        total_loaded,
        baseline_fds,
        fd_count(),
    );
}

/// Splits one held object's idle RSS into the one-time shared BTF
/// share and the per-object maps/programs share. The daemon pays BTF
/// once (shared via `host_btf::shared`), so fleet projections must
/// scale only the second; saturates because RSS samples can dip.
fn split_hold_cost(baseline_rss_kb: u64, post_btf_rss_kb: u64, idle_rss_kb: u64) -> (u64, u64) {
    (
        post_btf_rss_kb.saturating_sub(baseline_rss_kb),
        idle_rss_kb.saturating_sub(post_btf_rss_kb),
    )
}

/// Root measures the resident-service cost parts on the Detailed object:
/// BTF parse, map/object creation without program loads, the serial
/// program-load sum, and the idle RSS/FD cost of one held fully-loaded
/// object (sampled, held, re-sampled, then dropped and re-sampled),
/// with the shared BTF share sampled separately so per-object
/// projections never scale it. Nothing is attached or retained.
#[test]
#[ignore = "privileged: resident-service cost parts; run as root with --ignored --test-threads=1"]
fn resident_service_cost_parts() {
    const CELL: &str = "resident_service_cost_parts";
    require_root(CELL);
    let id = run_id();
    let kernel = kernel_release();
    let mut sink = Sink::open(CELL);
    let _stats = StatsGuard::engage();
    let stats_label = bpf_stats_enabled().unwrap_or_else(|| "?".to_string());

    let bytes = p11scope::EBPF_OBJECT;
    assert!(!bytes.is_empty(), "Detailed object must be embedded");
    let programs = program_sections(bytes);
    let baseline_fds = fd_count();
    let baseline_rss = rss_kb();

    let btf_start = Instant::now();
    let btf = aya::Btf::from_sys_fs().expect("host vmlinux BTF must load");
    let btf_wall = btf_start.elapsed();
    // The daemon pays BTF once (shared), not per held object: sample
    // after BTF so the per-object delta excludes it.
    let post_btf_fds = fd_count();
    let post_btf_rss = rss_kb();

    // Per-capture floor: fresh maps/object without any program load.
    // Scoped so its map FDs close before the FD assertions below.
    let maps_only_wall = {
        let (_maps_only, maps_only_wall) = load_object_maps(bytes, &btf);
        maps_only_wall
    };

    // Full load: maps plus every program, serial, multi variant.
    let full_start = Instant::now();
    let (mut ebpf, maps_wall) = load_object_maps(bytes, &btf);
    let mut program_sum = Duration::ZERO;
    for (name, section) in &programs {
        let variant = if is_uprobe_section(section) {
            Variant::Multi
        } else {
            Variant::Single
        };
        let row = load_program_timed(&mut ebpf, name, section, variant, &btf);
        program_sum += row.wall;
    }
    let full_wall = full_start.elapsed();

    // Idle hold: the object stays loaded while RSS/FDs are sampled.
    let idle_fds = fd_count();
    let idle_rss = rss_kb();
    std::thread::sleep(Duration::from_secs(2));
    let idle_fds_late = fd_count();
    let idle_rss_late = rss_kb();
    assert_eq!(
        idle_fds, idle_fds_late,
        "{CELL}: held-object FDs must be stable across the idle hold"
    );
    drop(ebpf);
    let after_fds = fd_count();
    let after_rss = rss_kb();
    assert_eq!(
        after_fds, baseline_fds,
        "{CELL}: dropping the object must close every prog/map FD"
    );

    let (btf_rss_kb, object_rss_kb) = split_hold_cost(baseline_rss, post_btf_rss, idle_rss);
    let summary = serde_json::json!({
        "cell": CELL, "run_id": id, "kernel": kernel,
        "bpf_stats_enabled": stats_label, "object": "detailed",
        "programs": programs.len(), "phase": "summary",
        "btf_wall_ns": btf_wall.as_nanos() as u64,
        "maps_only_wall_ns": maps_only_wall.as_nanos() as u64,
        "full_wall_ns": full_wall.as_nanos() as u64,
        "maps_wall_ns": maps_wall.as_nanos() as u64,
        "program_sum_ns": program_sum.as_nanos() as u64,
        "baseline_fds": baseline_fds, "baseline_rss_kb": baseline_rss,
        "post_btf_fds": post_btf_fds, "post_btf_rss_kb": post_btf_rss,
        "btf_rss_kb": btf_rss_kb, "object_rss_kb": object_rss_kb,
        "object_fds": idle_fds.saturating_sub(post_btf_fds),
        "idle_fds": idle_fds, "idle_rss_kb": idle_rss,
        "idle_fds_late": idle_fds_late, "idle_rss_kb_late": idle_rss_late,
        "after_fds": after_fds, "after_rss_kb": after_rss,
    });
    sink.row(&summary);
    println!(
        "{CELL}: btf={:.3}s maps-only={:.3}s full={:.3}s (maps {:.3}s + programs {:.3}s); RSS {} -> {} (post-BTF) -> {} (held) -> {} kB; FDs {} -> {} -> {} -> {}",
        btf_wall.as_secs_f64(),
        maps_only_wall.as_secs_f64(),
        full_wall.as_secs_f64(),
        maps_wall.as_secs_f64(),
        program_sum.as_secs_f64(),
        baseline_rss,
        post_btf_rss,
        idle_rss,
        after_rss,
        baseline_fds,
        post_btf_fds,
        idle_fds,
        after_fds,
    );
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn fake_sysctl(initial: &str) -> (tempfile::NamedTempFile, String) {
        let mut file = tempfile::NamedTempFile::new().expect("temp sysctl");
        file.write_all(initial.as_bytes()).expect("seed sysctl");
        file.flush().expect("flush sysctl");
        let path = file.path().to_str().expect("utf8 temp path").to_string();
        (file, path)
    }

    #[test]
    fn stats_guard_restores_zero_on_drop() {
        let (_file, path) = fake_sysctl("0\n");
        {
            let _guard = StatsGuard::engage_at(&path);
            assert_eq!(read_sysctl(&path).as_deref(), Some("1"));
        }
        assert_eq!(read_sysctl(&path).as_deref(), Some("0"));
    }

    #[test]
    fn stats_guard_restores_zero_on_panic() {
        let (_file, path) = fake_sysctl("0\n");
        let result = std::panic::catch_unwind(|| {
            let _guard = StatsGuard::engage_at(&path);
            assert_eq!(read_sysctl(&path).as_deref(), Some("1"));
            panic!("injected mid-cell panic");
        });
        assert!(result.is_err(), "the injected panic must propagate");
        assert_eq!(read_sysctl(&path).as_deref(), Some("0"));
    }

    #[test]
    fn stats_guard_leaves_nonzero_alone() {
        let (_file, path) = fake_sysctl("1\n");
        {
            let _guard = StatsGuard::engage_at(&path);
            assert_eq!(read_sysctl(&path).as_deref(), Some("1"));
        }
        assert_eq!(read_sysctl(&path).as_deref(), Some("1"));
    }

    static ENV_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();

    /// Serializes tests that mutate process env and restores the prior
    /// value on drop, so parallel tests never observe a half-set var.
    struct EnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        key: &'static str,
        prior: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn hold(key: &'static str, value: Option<&str>) -> Self {
            let lock = ENV_LOCK
                .get_or_init(|| std::sync::Mutex::new(()))
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let prior = std::env::var_os(key);
            // SAFETY: the static mutex serializes every test that touches
            // process env, and no other thread in this binary reads this var.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
            Self {
                _lock: lock,
                key,
                prior,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: same serialization as `hold`; restores the pre-test value.
            unsafe {
                match self.prior.take() {
                    Some(value) => std::env::set_var(self.key, value),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    #[test]
    fn drop_caches_defaults_to_fresh_process_label() {
        let _env = EnvGuard::hold(DROP_CACHES_ENV, None);
        let mut file = tempfile::NamedTempFile::new().expect("temp sysctl");
        file.write_all(b"seed").expect("seed sysctl");
        file.flush().expect("flush sysctl");
        let path = file.path().to_str().expect("utf8 temp path");
        assert_eq!(drop_caches_for_cold_at(path), "fresh-process-first-trial");
        assert_eq!(
            fs::read_to_string(path).expect("read back").as_str(),
            "seed",
            "default path must not write"
        );
    }

    #[test]
    fn drop_caches_writes_only_with_opt_in() {
        let file = tempfile::NamedTempFile::new().expect("temp sysctl");
        let path = file.path().to_str().expect("utf8 temp path").to_string();
        {
            let _env = EnvGuard::hold(DROP_CACHES_ENV, Some("1"));
            assert_eq!(drop_caches_for_cold_at(&path), "drop_caches");
            assert_eq!(fs::read_to_string(&path).expect("read back").as_str(), "3");
        }
        for value in ["0", "yes", ""] {
            let _env = EnvGuard::hold(DROP_CACHES_ENV, Some(value));
            fs::write(&path, "seed").expect("reseed");
            assert_eq!(
                drop_caches_for_cold_at(&path),
                "fresh-process-first-trial",
                "value {value:?} must not opt in"
            );
            assert_eq!(
                fs::read_to_string(&path).expect("read back").as_str(),
                "seed"
            );
        }
    }

    #[test]
    fn drop_caches_opt_in_failure_keeps_fresh_label() {
        let _env = EnvGuard::hold(DROP_CACHES_ENV, Some("1"));
        let missing = std::env::temp_dir().join("p11scope-feasibility-no-such-dir/sysctl");
        assert_eq!(
            drop_caches_for_cold_at(missing.to_str().expect("utf8")),
            "fresh-process-first-trial"
        );
    }

    fn program_row(name: &str, variant: &str, wall_ns: u64, cold: bool) -> String {
        format!(
            r#"{{"cell":"per_program_load_times","object":"detailed","cold":{cold},"phase":"program","name":"{name}","variant":"{variant}","wall_ns":{wall_ns}}}"#
        )
    }

    fn maps_row(wall_ns: u64, cold: bool) -> String {
        format!(
            r#"{{"cell":"per_program_load_times","object":"detailed","cold":{cold},"phase":"maps","wall_ns":{wall_ns}}}"#
        )
    }

    fn write_baseline(lines: &[String]) -> (tempfile::NamedTempFile, String) {
        let mut file = tempfile::NamedTempFile::new().expect("temp baseline");
        for line in lines {
            file.write_all(line.as_bytes()).expect("write row");
            file.write_all(b"\n").expect("write newline");
        }
        file.flush().expect("flush baseline");
        let path = file.path().to_str().expect("utf8 temp path").to_string();
        (file, path)
    }

    #[test]
    fn baseline_prefers_multi_and_skips_cold() {
        let (_file, path) = write_baseline(&[
            program_row("prog-a", "multi", 100, false),
            program_row("prog-a", "multi", 200, false),
            program_row("prog-a", "single", 10, false),
            program_row("prog-a", "multi", 9999, true),
            program_row("prog-b", "single", 50, false),
            program_row("prog-b", "single", 70, false),
            maps_row(20, false),
            maps_row(30, false),
            maps_row(9999, true),
            r#"{"cell":"per_program_load_times","object":"counter-counts","cold":false,"phase":"program","name":"prog-a","variant":"multi","wall_ns":9999}"#.to_string(),
            r#"{"cell":"other_cell","object":"detailed","cold":false,"phase":"maps","wall_ns":9999}"#.to_string(),
            r#"{"cell":"per_program_load_times","object":"detailed","cold":false,"phase":"btf","wall_ns":9999}"#.to_string(),
        ]);
        let costs = baseline_program_costs(&path, "detailed").expect("parse baseline");
        assert_eq!(costs.programs.get("prog-a"), Some(&150.0));
        assert_eq!(costs.programs.get("prog-b"), Some(&60.0));
        assert_eq!(costs.maps_mean_ns, 25.0);
    }

    #[test]
    fn baseline_refuses_missing_file() {
        let error = baseline_program_costs("/nonexistent/baseline.jsonl", "detailed")
            .expect_err("missing file must fail loud");
        assert!(error.contains("read"), "unexpected: {error}");
    }

    #[test]
    fn baseline_refuses_without_warm_maps() {
        let (_file, path) = write_baseline(&[program_row("prog-a", "single", 10, false)]);
        let error = baseline_program_costs(&path, "detailed")
            .expect_err("maps-less baseline must fail loud");
        assert!(error.contains("no warm maps"), "unexpected: {error}");
    }

    #[test]
    fn baseline_refuses_bad_json() {
        let (_file, path) = write_baseline(&["{bad json".to_string()]);
        let error =
            baseline_program_costs(&path, "detailed").expect_err("corrupt line must fail loud");
        assert!(error.contains("bad JSON"), "unexpected: {error}");
    }

    #[test]
    fn order_by_cost_sorts_descending_and_checks_sets() {
        let costs = BTreeMap::from([
            ("a".to_string(), 1.0),
            ("b".to_string(), 3.0),
            ("c".to_string(), 2.0),
        ]);
        let expected = BTreeSet::from(["a".to_string(), "b".to_string(), "c".to_string()]);
        assert_eq!(
            order_by_cost(&costs, &expected).expect("exact set"),
            vec!["b".to_string(), "c".to_string(), "a".to_string()]
        );
        let wide = BTreeSet::from(["a".to_string(), "b".to_string(), "zzz".to_string()]);
        let error = order_by_cost(&costs, &wide).expect_err("missing must fail");
        assert!(error.contains("zzz"), "unexpected: {error}");
        let narrow = BTreeSet::from(["a".to_string()]);
        let error = order_by_cost(&costs, &narrow).expect_err("unknown must fail");
        assert!(error.contains("unknown"), "unexpected: {error}");
    }

    #[test]
    fn deal_round_robin_splits_descending() {
        let order: Vec<String> = (0..5).map(|index| format!("n{index}")).collect();
        assert_eq!(
            deal_round_robin(&order, 2),
            vec![
                vec!["n0".to_string(), "n2".to_string(), "n4".to_string()],
                vec!["n1".to_string(), "n3".to_string()],
            ]
        );
    }

    #[test]
    fn worker_balance_reports_ratio() {
        let costs = BTreeMap::from([("a".to_string(), 3.0), ("b".to_string(), 1.0)]);
        let parts = vec![vec!["a".to_string()], vec!["b".to_string()]];
        assert_eq!(worker_balance(&parts, &costs), Some(3.0));
        let empty: BTreeMap<String, f64> = BTreeMap::new();
        assert_eq!(worker_balance(&parts, &empty), None);
    }

    #[test]
    fn serial_reference_sums_programs_and_maps() {
        let costs = BaselineCosts {
            programs: BTreeMap::from([("a".to_string(), 1e9), ("b".to_string(), 2e9)]),
            maps_mean_ns: 0.5e9,
        };
        assert_eq!(costs.serial_reference_ns(), 3.5e9);
    }

    #[test]
    fn honest_and_overlap_ratios_differ() {
        // Contended per-program walls inflate the sum above the serial
        // reference; overlap must exceed honest on the same trial.
        let honest = honest_speedup(8_000_000_000, Duration::from_secs(4));
        let overlap = overlap_ratio(Duration::from_secs(10), Duration::from_secs(4));
        assert_eq!(honest, 2.0);
        assert_eq!(overlap, 2.5);
    }

    #[test]
    fn honest_speedup_guards_zero_wall() {
        let honest = honest_speedup(8_000_000_000, Duration::ZERO);
        assert!(honest.is_finite(), "zero wall must not yield NaN/inf");
    }

    #[test]
    fn split_hold_cost_isolates_shared_btf() {
        // Lane shape: 12.3MB process baseline, ~7MB BTF, ~12.5MB more
        // for the held maps/programs. Only the last scales per object.
        assert_eq!(split_hold_cost(12_256, 19_500, 31_792), (7_244, 12_292));
    }

    #[test]
    fn split_hold_cost_saturates_on_rss_dips() {
        assert_eq!(split_hold_cost(100, 90, 80), (0, 0));
        assert_eq!(split_hold_cost(100, 110, 105), (10, 0));
    }
}
