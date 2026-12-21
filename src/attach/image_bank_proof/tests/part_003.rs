
/// One in-flight N8 phase: cut while four threads are actively
/// calling (no barrier pause). The warmup calls land in A
/// deterministically (all complete before STARTED, the flip
/// after); the free calls split across banks wherever the flip
/// lands. Exact counts on kernels the probe clears (nothing
/// counted by both banks: any double-count would inflate the
/// exact sums, and any loss would short them), conservation
/// below. Both banks must serve some calls, proving the flip
/// landed mid-run instead of a vacuous all-A or all-B split.
fn run_inflight_phase(backend: Backend, exact: bool) {
    let tag = match backend {
        Backend::Singles => "singles",
        Backend::Multi => "multi",
    };
    let mut driver = BankProofDriver::setup(&format!("inflight-{tag}"), backend).expect("setup");
    driver.attach_entry(backend).expect("attach entry");
    driver.prepare(1).expect("prepare B");
    let total = inflight_total_calls(INFLIGHT_THREADS);
    let threads = INFLIGHT_THREADS.to_string();
    let calls = INFLIGHT_CALLS.to_string();
    let mut workers = driver
        .spawn_controlled(&["inflight", &threads, &calls])
        .expect("spawn inflight");
    workers.read_line("STARTED").expect("threads past warmup");
    driver.flip(1, 2).expect("cut mid-run");
    let output = workers.finish().expect("inflight exits");
    assert!(
        output.status.success(),
        "N8I {tag}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let final_a = driver.account(0).expect("account A");
    let final_b = driver.account(1).expect("account B");
    let final_ctl_a = driver.control(0).expect("control A");
    let final_ctl_b = driver.control(1).expect("control B");
    let burns_a = final_ctl_a.create_failures;
    let burns_b = final_ctl_b.create_failures;
    println!(
        "P11_BANK_N8I_{tag} admitted_a={} admitted_b={} completed_a={} completed_b={} live_a={} live_b={} burns_a={burns_a} burns_b={burns_b}",
        final_a.admitted,
        final_b.admitted,
        final_a.completed,
        final_b.completed,
        final_a.live,
        final_b.live
    );
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=A cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        final_a.cookie_failures,
        final_a.seed_failures,
        final_a.start_present,
        final_a.start_insert_failures,
        final_a.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    println!(
        "P11_BANK_ADMISSION_FAILURES bank=B cookie={} seed={} start_present={} insert={} errno={} seed_status={}",
        final_b.cookie_failures,
        final_b.seed_failures,
        final_b.start_present,
        final_b.start_insert_failures,
        final_b.start_insert_errno as i64,
        SEED_FAILURE_STATUS
    );
    let accounted_a = ledger_with_all_burns(final_a.admitted, burns_a, &final_a);
    let accounted_b = ledger_with_all_burns(final_b.admitted, burns_b, &final_b);
    assert!(
        accounted_a > 0 && accounted_b > 0,
        "N8I {tag} both banks served (flip landed mid-run)"
    );
    if let Some(reason) = n8_capacity_failure("A", "inflight", &final_a, &final_ctl_a) {
        panic!("{reason}");
    }
    if let Some(reason) = n8_capacity_failure("B", "inflight", &final_b, &final_ctl_b) {
        panic!("{reason}");
    }
    if exact {
        for (name, account) in [("A", &final_a), ("B", &final_b)] {
            assert_eq!(
                (
                    account.cookie_failures,
                    account.seed_failures,
                    account.start_present,
                    account.start_insert_failures,
                    account.live
                ),
                (0, 0, 0, 0, 0),
                "N8I {tag} bank {name} exact"
            );
        }
        assert_eq!(
            final_a.admitted + final_b.admitted,
            total,
            "N8I {tag} exact split across both banks"
        );
    } else {
        assert_eq!(
            accounted_a + accounted_b,
            total,
            "N8I {tag} conservation across both banks"
        );
    }
    assert_eq!(
        final_a.completed, final_a.admitted,
        "N8I {tag} every A admission completes"
    );
    assert_eq!(
        final_b.completed, final_b.admitted,
        "N8I {tag} every B admission completes"
    );
    assert_eq!(
        driver.gate(0).expect("gate A"),
        0,
        "N8I {tag} gate A balanced"
    );
    assert_eq!(
        driver.gate(1).expect("gate B"),
        0,
        "N8I {tag} gate B balanced"
    );
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N8 in-flight cut counting cell (flip while calling)"]
fn privileged_image_bank_inflight_cut_counts_once() {
    require_root();
    let multi_possible = crate::attach::multi_functional_probe().is_ok();
    let release = kernel_release();
    let exact = n8_requires_exact_count(multi_possible);
    println!(
        "P11_BANK_N8I_class multi_possible={multi_possible} kernel={release} verdict={}",
        if exact { "exact" } else { "conservation" }
    );
    run_inflight_phase(Backend::Singles, exact);
    // Multi phase, or a recorded Multi-impossible on kernels
    // without uprobe.multi links (the functional probe gates the
    // attach, never a version).
    match crate::attach::multi_functional_probe() {
        Err(reason) => {
            println!("P11_BANK_N8I_MULTI_IMPOSSIBLE reason={reason}");
        }
        Ok(()) => {
            run_inflight_phase(Backend::Multi, exact);
        }
    }
}

#[test]
#[ignore = "image-bank-proof build (P11SCOPE_IMAGE_BANK_PROOF=1) and root BPF lane; N5 per-call overhead cell (quiet lane E4)"]
fn privileged_image_bank_per_call_overhead() {
    // N5: same tree dispatcher off/on, 1 and 4 threads, 5 runs x
    // 1M completed controlled calls. Leg (a) runs the workload
    // with nothing attached; leg (b) attaches the bank entry and
    // return directly in its own load with a consistent gate
    // (dispatcher off, the traced baseline); leg (c) attaches
    // the proof dispatcher plus the same bank programs
    // (dispatcher on). Added cost is (c)-(b) per completed call;
    // the percentage divides by the production traced per-call
    // cost input (R-47). Without that input, the 250 ns diagnostic
    // remains useful but full qualification is UNQUALIFIED. Both
    // thread counts print before the cell asserts, so a failed or
    // unqualified log still shows every measured number.
    require_root();
    let release = kernel_release();
    let cpus = std::thread::available_parallelism()
        .map(|slots| slots.get())
        .unwrap_or(0);
    let multi_possible = crate::attach::multi_functional_probe().is_ok();
    let production_1 = n5_production_ns(std::env::var(N5_PRODUCTION_ENV_1).ok().as_deref());
    let production_4 = n5_production_ns(std::env::var(N5_PRODUCTION_ENV_4).ok().as_deref());
    println!(
        "P11_BANK_N5_env kernel={release} cpus={cpus} multi_possible={multi_possible} backend=multi production_ns_1={} production_ns_4={}",
        production_1
            .map(|cost| cost.to_string())
            .as_deref()
            .unwrap_or("none"),
        production_4
            .map(|cost| cost.to_string())
            .as_deref()
            .unwrap_or("none")
    );
    if !multi_possible {
        // Strict numbers apply only on uprobe_multi kernels
        // (R-21/R-22): on older kernels nothing is measured here.
        println!("P11_BANK_N5_SKIP reason=no-uprobe-multi kernel={release} cpus={cpus}");
        return;
    }
    let mut thread_pass = Vec::new();
    for threads in [1u64, 4u64] {
        let args = n5_workload_args(threads).expect("N5 threads 1 or 4");
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut leg_a = Vec::new();
        let mut leg_b = Vec::new();
        let mut leg_c = Vec::new();
        for run in 0..N5_RUNS_PER_LEG {
            let untraced =
                n5_run_untraced(&format!("n5-a-{threads}-{run}"), &arg_refs).expect("N5 leg a");
            println!(
                "P11_BANK_N5_run threads={threads} leg=a run={run} calls={} elapsed_ns={} ns_per_call={:.3}",
                N5_CALLS_PER_RUN, untraced.elapsed_ns, untraced.ns_per_call
            );
            leg_a.push(untraced.ns_per_call);
            let mut driver =
                BankProofDriver::setup(&format!("n5-b-{threads}-{run}"), Backend::Multi)
                    .expect("N5 leg b setup");
            driver
                .attach_direct_entry(Backend::Multi, 0)
                .expect("N5 leg b attach");
            // R-47: the directly attached entry releases one gate
            // ref per call without a dispatcher taking them, so
            // the leg pre-takes its run's releases up front
            // (outside the timed region) and the gate ends back
            // at 0 instead of wrapping.
            driver
                .pre_take_gate(0, N5_CALLS_PER_RUN)
                .expect("N5 leg b pre-take");
            let baseline = n5_run_traced(&driver, &arg_refs, "N5 leg b").expect("N5 leg b");
            println!(
                "P11_BANK_N5_run threads={threads} leg=b run={run} calls={} elapsed_ns={} ns_per_call={:.3} admitted={} completed={} live={} faults={} failures={} next_ticket={} gate0={} gate1={}",
                N5_CALLS_PER_RUN,
                baseline.elapsed_ns,
                baseline.ns_per_call,
                baseline.account.admitted,
                baseline.account.completed,
                baseline.account.live,
                baseline.account.faults,
                counted_admission_failures(&baseline.account),
                baseline.control.next_ticket,
                driver.gate(0).expect("N5 leg b gate A"),
                driver.gate(1).expect("N5 leg b gate B")
            );
            leg_b.push(baseline.ns_per_call);
            assert_eq!(
                driver.gate(0).expect("N5 leg b gate A"),
                0,
                "N5 leg b gate A balanced"
            );
            assert_eq!(
                driver.gate(1).expect("N5 leg b gate B"),
                0,
                "N5 leg b gate B balanced"
            );
            drop(driver);
            let mut driver =
                BankProofDriver::setup(&format!("n5-c-{threads}-{run}"), Backend::Multi)
                    .expect("N5 leg c setup");
            driver
                .attach_entry(Backend::Multi)
                .expect("N5 leg c attach");
            let dispatched = n5_run_traced(&driver, &arg_refs, "N5 leg c").expect("N5 leg c");
            println!(
                "P11_BANK_N5_run threads={threads} leg=c run={run} calls={} elapsed_ns={} ns_per_call={:.3} admitted={} completed={} live={} faults={} failures={} next_ticket={} gate0={} gate1={}",
                N5_CALLS_PER_RUN,
                dispatched.elapsed_ns,
                dispatched.ns_per_call,
                dispatched.account.admitted,
                dispatched.account.completed,
                dispatched.account.live,
                dispatched.account.faults,
                counted_admission_failures(&dispatched.account),
                dispatched.control.next_ticket,
                driver.gate(0).expect("N5 leg c gate A"),
                driver.gate(1).expect("N5 leg c gate B")
            );
            leg_c.push(dispatched.ns_per_call);
            assert_eq!(
                driver.gate(0).expect("N5 leg c gate A"),
                0,
                "N5 leg c gate A balanced"
            );
            assert_eq!(
                driver.gate(1).expect("N5 leg c gate B"),
                0,
                "N5 leg c gate B balanced"
            );
            drop(driver);
        }
        let added: Vec<f64> = leg_c
            .iter()
            .zip(leg_b.iter())
            .map(|(on, off)| n5_added(*on, *off))
            .collect();
        // Informational continuity with the pre-R-47 baseline:
        // the traced cost (b)-(a) and the added ratio over it.
        // Neither gates: the 15% denominator is the production
        // traced per-call cost input.
        let traced: Vec<f64> = leg_b
            .iter()
            .zip(leg_a.iter())
            .map(|(baseline, untraced)| baseline - untraced)
            .collect();
        let traced_pct: Vec<f64> = (0..N5_RUNS_PER_LEG)
            .filter_map(|run| n5_run_pct(leg_a[run], leg_b[run], leg_c[run]))
            .collect();
        println!(
            "P11_BANK_N5_traced threads={threads} median_traced_ns={:.3} median_pct_over_traced={}",
            n5_median(&traced).expect("five traced runs"),
            n5_median(&traced_pct)
                .map(|pct| format!("{pct:.3}"))
                .as_deref()
                .unwrap_or("none")
        );
        let production = if threads == 1 {
            production_1
        } else {
            production_4
        };
        let verdict = match production {
            Some(denominator) => {
                let pct: Vec<f64> = added
                    .iter()
                    .map(|added| {
                        n5_run_pct_production(*added, denominator)
                            .expect("N5 production denominator positive")
                    })
                    .collect();
                n5_verdict(&added, &pct)
            }
            None => {
                println!(
                    "P11_BANK_N5_pct threads={threads} status=not-computed reason=no-production-input"
                );
                n5_verdict_ns_only(&added)
            }
        };
        println!(
            "P11_BANK_N5_verdict threads={threads} runs={} calls={} median_a_ns={:.3} median_b_ns={:.3} median_c_ns={:.3} median_added_ns={:.3} min_added_ns={:.3} max_added_ns={:.3} median_pct={:.3} min_pct={:.3} max_pct={:.3} production_ns={} absolute={} qualification={} verdict={}",
            N5_RUNS_PER_LEG,
            N5_CALLS_PER_RUN,
            n5_median(&leg_a).expect("five untraced runs"),
            n5_median(&leg_b).expect("five baseline runs"),
            n5_median(&leg_c).expect("five dispatched runs"),
            verdict.median_added_ns,
            verdict.min_added_ns,
            verdict.max_added_ns,
            verdict.median_pct,
            verdict.min_pct,
            verdict.max_pct,
            production
                .map(|cost| cost.to_string())
                .as_deref()
                .unwrap_or("none"),
            if verdict.absolute_pass {
                "PASS"
            } else {
                "FAIL"
            },
            if production.is_some() {
                "full"
            } else {
                "absolute-only"
            },
            n5_verdict_label(&verdict)
        );
        thread_pass.push((threads, verdict.pass));
    }
    for (threads, pass) in thread_pass {
        assert!(
            pass,
            "N5 threads={threads}: full qualification requires both added and production percentage gates (see P11_BANK_N5_verdict)"
        );
    }
}

#[test]
fn verifier_tail_keeps_last_60_lines() {
    let log: String = (0..100)
        .map(|line| format!("line {line:03}"))
        .collect::<Vec<_>>()
        .join("\n");
    let tail = super::verifier_tail(&log);
    let kept: Vec<_> = tail.lines().collect();
    assert_eq!(kept.len(), 60, "tail keeps exactly 60 lines");
    assert_eq!(kept[0], "line 040", "tail starts at the 41st line");
    assert_eq!(kept[59], "line 099", "tail ends at the reason");
    assert!(
        !tail.contains("line 000"),
        "head stays out of the refusal line"
    );
}

#[test]
fn verifier_tail_keeps_short_logs_whole() {
    let tail = super::verifier_tail("only\ntwo");
    assert_eq!(tail, "only\ntwo", "short logs pass through whole");
}

fn short_controlled_child() -> ControlledChild {
    // Shell builtins keep this one direct owned child: EOF ends the
    // held phase, while release has distinct output and exit status.
    let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'HELD\\n'; if IFS= read -r reply; then printf 'OUT:%s\\n' \"$reply\"; printf 'ERR:finished\\n' >&2; exit 17; fi; exit 19",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .die_with_parent()
            .spawn()
            .expect("spawn one short controlled child");
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut controlled = ControlledChild {
        child,
        stdin: Some(stdin),
        stdout,
        pending: Vec::new(),
    };
    controlled.read_line("HELD").expect("child reaches hold");
    controlled
}

fn assert_owned_child_reaped(pid: u32) {
    let mut status = 0;
    // SAFETY: pid names the direct child this test owned. If a
    // regression left it unreaped, this also reaps it before failing;
    // closing its only control pipe makes the short child exit on EOF.
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
    let error = std::io::Error::last_os_error();
    assert_eq!(
        waited, -1,
        "owned child {pid} was not reaped by cleanup: waitpid={waited}, status={status}"
    );
    assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "owned child PID is absent immediately after cleanup"
    );
}

#[test]
fn controlled_child_early_drop_reaps_held_child() {
    let held = short_controlled_child();
    let pid = held.pid();
    drop(held);
    assert_owned_child_reaped(pid);
}

#[test]
fn controlled_child_panic_unwind_reaps_held_child() {
    let held = short_controlled_child();
    let pid = held.pid();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = held;
        panic!("controlled child cleanup unwind");
    }));
    assert!(outcome.is_err(), "controlled panic unwinds");
    assert_owned_child_reaped(pid);
}

#[test]
fn controlled_child_finish_preserves_output_and_reaped_status() {
    let mut held = short_controlled_child();
    let pid = held.pid();
    held.release().expect("release held child");
    let output = held.finish().expect("finish released child");
    assert_eq!(output.status.code(), Some(17), "normal wait status");
    assert_eq!(output.stdout, b"OUT:go\n", "remaining stdout retained");
    assert_eq!(output.stderr, b"ERR:finished\n", "stderr retained");
    assert_owned_child_reaped(pid);
}

static FAKE_UNMOUNT_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static FAKE_UNMOUNT_LAST: std::sync::Mutex<PathBuf> = std::sync::Mutex::new(PathBuf::new());
static GUARD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn record_unmount(point: &Path) {
    FAKE_UNMOUNT_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    *FAKE_UNMOUNT_LAST.lock().expect("fake unmount lock") = point.to_path_buf();
}

#[test]
fn bpffs_guard_unmounts_on_drop() {
    let _serial = GUARD_TEST_LOCK.lock().expect("guard test lock");
    let before = FAKE_UNMOUNT_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let point = std::env::temp_dir().join("p11-bank-guard-drop");
    let guard = super::BpffsGuard::armed_with(point.clone(), record_unmount);
    assert_eq!(guard.point(), point.as_path(), "guard names its mount");
    drop(guard);
    let after = FAKE_UNMOUNT_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(after, before + 1, "drop runs the mount op once");
    assert_eq!(
        *FAKE_UNMOUNT_LAST.lock().expect("fake unmount lock"),
        point,
        "drop unmounts the guarded point"
    );
}

#[test]
fn bpffs_guard_unmounts_on_panic() {
    let _serial = GUARD_TEST_LOCK.lock().expect("guard test lock");
    let before = FAKE_UNMOUNT_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let point = std::env::temp_dir().join("p11-bank-guard-panic");
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = super::BpffsGuard::armed_with(point, record_unmount);
        panic!("controlled setup panic");
    }));
    assert!(outcome.is_err(), "controlled panic unwinds");
    let after = FAKE_UNMOUNT_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(after, before + 1, "panic unwind runs the mount op once");
}

#[test]
fn elf_symbol_address_matches_readelf() {
    let dir = std::env::temp_dir().join(format!("p11-bank-elf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("elf test dir");
    let fixture = super::compile_fixture(&dir).expect("compile fixture");
    let value = elf_symbol_address(&fixture, 0, super::TARGET_SYMBOL).expect("symbol address");
    let output = std::process::Command::new("readelf")
        .args(["-sW"])
        .arg(&fixture)
        .output()
        .expect("readelf runs");
    assert!(output.status.success(), "readelf succeeds");
    let text = String::from_utf8_lossy(&output.stdout);
    let mut want = None;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.last() == Some(&super::TARGET_SYMBOL) {
            want = Some(u64::from_str_radix(fields[1], 16).expect("hex value"));
        }
    }
    let want = want.expect("readelf names the target");
    assert_eq!(value, want, "harness symbol value matches readelf");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof_object_dispatchers_call_scalar_select() {
    let bytes = super::proof_object_bytes().expect("proof object present");
    let edges = super::call_edges(&bytes).expect("call edges");
    for root in ["p11_bank_disp_enter", "p11_bank_disp_enter_multi"] {
        let mut callees = edges.get(root).cloned().unwrap_or_default();
        callees.sort();
        // The argument-free release core folds into the root; select
        // stays the one outlined call, and no context crosses it.
        assert_eq!(
            callees,
            ["p11_bank_select"],
            "{root} calls exactly the scalar select core"
        );
    }
    let object = aya_obj::Object::parse(&bytes).expect("parse proof object");
    for function in object.functions.values() {
        assert!(
            !function.name.starts_with("p11_bank_dispatch_"),
            "no stale context-taking dispatch core: {}",
            function.name
        );
    }
    // The real N3 computation runs unprivileged on the same object.
    let depths = super::stack_depths(&bytes).expect("stack scan");
    for root in [
        "p11_bank_disp_enter",
        "p11_bank_disp_enter_multi",
        "p11_bank_disp_birth",
    ] {
        assert!(
            depths[root] <= 64,
            "N3 {root} dispatcher chain {} exceeds 64",
            depths[root]
        );
    }
    for root in ["p11_bank_entry_a", "p11_bank_entry_b"] {
        assert!(
            depths[root] <= 448,
            "N3 {root} bank chain {} exceeds 448",
            depths[root]
        );
    }
}

#[test]
fn proof_query_cover_lookup_keys_are_wide() {
    // Every bpf_map_lookup_elem (helper 1) key slot in the
    // dual-bank query cover must be initialized by a 64-bit
    // store -- except the ACCOUNT bank index, the one u32-keyed
    // lookup. A 32-bit store leaves the high key word as stack
    // garbage, so the affected lookup silently matches nothing
    // whenever that garbage is nonzero.
    let bytes = super::proof_object_bytes().expect("proof object present");
    let object = aya_obj::Object::parse(&bytes).expect("parse proof object");
    let function = object
        .functions
        .values()
        .find(|function| function.name == "p11_bank_query_cover")
        .expect("query cover function");
    let insns = &function.instructions;
    // Key slot per helper-1 call: walk back to `r2 = r10` plus
    // `r2 += -off` (stack offsets are negative, which skips
    // counter increments sharing the same opcode).
    let mut slots = Vec::new();
    for (index, insn) in insns.iter().enumerate() {
        if insn.code != 0x85 || insn.imm != 1 {
            continue;
        }
        let mut found = None;
        let mut cursor = index;
        while cursor > 0 && index - cursor <= 8 {
            cursor -= 1;
            let prev = &insns[cursor];
            if prev.code == 0x07 && prev.dst_reg() == 2 && prev.imm < 0 {
                found = Some(-prev.imm);
                break;
            }
        }
        slots.push(found.expect("lookup key materialized via r2 += -off"));
    }
    assert!(
        slots.len() >= 2,
        "query cover reads CTL then row 0 first: {slots:?}"
    );
    let wide = |store: &aya_obj::generated::bpf_insn, slot: i32| {
        mem_store_width(store, slot) == Some(0x18)
    };
    assert!(
        insns.iter().any(|store| wide(store, slots[1])),
        "row-0 key slot {} has no 64-bit store",
        slots[1]
    );
    let mut distinct = slots.clone();
    distinct.sort_unstable();
    distinct.dedup();
    let mut narrow = Vec::new();
    for slot in &distinct {
        if insns.iter().any(|store| wide(store, *slot)) {
            continue;
        }
        assert!(
            insns
                .iter()
                .any(|store| mem_store_width(store, *slot).is_some()),
            "key slot {slot} has no store at all (backtrack wrong?)"
        );
        narrow.push(*slot);
    }
    assert_eq!(
        narrow.len(),
        1,
        "exactly one u32 key slot (ACCOUNT bank index); narrow={narrow:?} all={distinct:?}"
    );
}

#[test]
fn elf_symbol_address_uses_load_bias() {
    // The fixture is PIE: st_value is a link-time virtual
    // address, but the r-x mapping starts one page in (file
    // offset 0x1000). The harness must subtract the mapping
    // offset (load bias); mapping base plus st_value lands
    // exactly one page too high.
    use std::io::BufRead;
    let dir = std::env::temp_dir().join(format!("p11-bank-bias-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("bias test dir");
    let fixture = super::compile_fixture(&dir).expect("compile fixture");
    let mut child = Command::new(&fixture)
        .arg("hold")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .die_with_parent()
        .spawn()
        .expect("spawn hold");
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.as_mut().expect("piped stdout"))
        .read_line(&mut line)
        .expect("read ENTERED");
    assert_eq!(line.trim_end(), "ENTERED", "holder reaches the target");
    let pid = child.id();
    let bias = fixture_load_bias(pid, &fixture).expect("load bias");
    let harness = elf_symbol_address(&fixture, bias, super::TARGET_SYMBOL).expect("symbol");
    // Independent oracle: readelf LOAD segments plus the live
    // mapping offset straight from /proc/PID/maps.
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("maps");
    let want = fixture.to_string_lossy().into_owned();
    let mut mapping = None;
    for text in maps.lines() {
        let fields: Vec<_> = text.split_whitespace().collect();
        if fields.len() >= 6 && fields[1].starts_with("r-x") && fields[5] == want {
            let start = fields[0].split('-').next().expect("range start");
            mapping = Some((
                u64::from_str_radix(start, 16).expect("hex base"),
                u64::from_str_radix(fields[2], 16).expect("hex offset"),
            ));
            break;
        }
    }
    let (map_base, map_offset) = mapping.expect("live r-x fixture mapping");
    assert_eq!(map_base, bias + map_offset, "oracle reads the same mapping");
    assert_ne!(
        map_offset, 0,
        "the offset path is exercised (else this test is vacuous)"
    );
    let segments = Command::new("readelf")
        .args(["-lW"])
        .arg(&fixture)
        .output()
        .expect("readelf runs");
    assert!(segments.status.success(), "readelf -lW succeeds");
    let mut text_segment = None;
    for text in String::from_utf8_lossy(&segments.stdout).lines() {
        let fields: Vec<_> = text.split_whitespace().collect();
        if fields.first() == Some(&"LOAD") && fields.contains(&"R") && fields.contains(&"E") {
            let hex = |field: &str| {
                u64::from_str_radix(field.trim_start_matches("0x"), 16).expect("hex field")
            };
            text_segment = Some((hex(fields[1]), hex(fields[2]), hex(fields[4])));
            break;
        }
    }
    let (seg_off, seg_virt, seg_filesiz) = text_segment.expect("readelf names the text LOAD");
    let symbols = Command::new("readelf")
        .args(["-sW"])
        .arg(&fixture)
        .output()
        .expect("readelf runs");
    assert!(symbols.status.success(), "readelf -sW succeeds");
    let mut value = None;
    for text in String::from_utf8_lossy(&symbols.stdout).lines() {
        let fields: Vec<_> = text.split_whitespace().collect();
        if fields.last() == Some(&super::TARGET_SYMBOL) {
            value = Some(
                u64::from_str_radix(fields[1].trim_start_matches("0x"), 16).expect("hex value"),
            );
        }
    }
    let st_value = value.expect("readelf names the target");
    assert!(
        seg_virt <= st_value && st_value < seg_virt + seg_filesiz,
        "the target lives in the text LOAD"
    );
    let symbol_file_off = st_value - seg_virt + seg_off;
    let oracle = map_base + symbol_file_off - map_offset;
    assert_eq!(
        harness, oracle,
        "harness symbol equals the segment-aware oracle"
    );
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(b"go\n")
        .expect("release");
    let status = child.wait().expect("wait");
    assert!(status.success(), "holder exits cleanly");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fork_births_spend_runner_plus_children() {
    // 100 forked children plus the fork-runner's own birth.
    assert_eq!(super::fork_birth_tickets(1, 100), 102);
    assert_eq!(
        super::fork_birth_tickets(0, 0),
        1,
        "even an empty fork run is born"
    );
}

#[test]
fn quota_unavailable_counts_runner_birth() {
    assert_eq!(super::quota_unavailable_after(7, 100), 108);
}

#[test]
fn fixture_fork_modes_clone_exact_children() {
    // Independent pin of the N12 process model: `fork N`
    // performs exactly N clones (no threads, no hidden
    // double-fork), so the kernel cell must observe N + 1
    // births: the children plus the runner itself.
    let dir = std::env::temp_dir().join(format!("p11-bank-clone-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("clone test dir");
    let fixture = super::compile_fixture(&dir).expect("compile fixture");
    for (mode, count) in [("fork", 3), ("callfork", 2)] {
        let trace = dir.join(format!("{mode}.trace"));
        let status = Command::new("strace")
            .args(["-f", "-e", "trace=clone,clone3", "-o"])
            .arg(&trace)
            .arg(&fixture)
            .arg(mode)
            .arg(count.to_string())
            .status()
            .expect("strace runs (required for the birth-model pin)");
        assert!(status.success(), "{mode} {count} exits cleanly");
        let text = std::fs::read_to_string(&trace).expect("trace written");
        let calls: Vec<_> = text
            .lines()
            .filter(|line| line.contains(" clone(") || line.contains(" clone3("))
            .collect();
        assert_eq!(calls.len(), count, "{mode} {count} clones exactly {count}");
        for call in &calls {
            assert!(
                !call.contains("CLONE_THREAD"),
                "{mode} births are non-thread: {call}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shared_pin_maps_include_both_query_maps() {
    // Multi-load query runs in the bank load but publishes in
    // shared: both IMAGE_QUERY_REQUESTS and IMAGE_QUERY_CTL must
    // be shared-pinned, or the bank load sees a zeroed control
    // (generation 0) and its cover returns 1 (EAGAIN) on the
    // first visit.
    assert!(
        super::SHARED_PIN_MAPS.contains(&"IMAGE_QUERY_REQUESTS"),
        "requests map is shared"
    );
    assert!(
        super::SHARED_PIN_MAPS.contains(&"IMAGE_QUERY_CTL"),
        "query control is shared (bank-load runs read it)"
    );
}

#[test]
fn n4_tables_budget_covers_measured_kernels() {
    // Controller r3-8-input memlock at worst state (both banks
    // full): host 7.0 and guest 6.6 report buckets+header via
    // htab_map_mem_usage, 5.15 reports the static footprint.
    let budget = super::n4_second_bank_tables_budget();
    assert!(
        1704832 + 1442688 <= budget,
        "host 7.0 tables fit the plan budget"
    );
    assert!(
        1704960 + 1442816 <= budget,
        "guest 6.6 tables fit the plan budget"
    );
    assert!(
        524288 + 262144 <= budget,
        "guest 5.15 tables fit the plan budget"
    );
    let host_tables = 1704832u64 + 1442688;
    let old_budget = 88u64 * 16384 + 72 * 16384;
    assert!(
        host_tables > old_budget,
        "the old per-element-only budget fails on host (non-vacuous)"
    );
}

#[test]
fn ambient_births_counts_excess_only() {
    assert_eq!(super::ambient_births(101, 101), Some(0));
    assert_eq!(super::ambient_births(103, 101), Some(2));
    assert_eq!(
        super::ambient_births(100, 101),
        None,
        "a shortfall is a test-owned miss, never negative ambient"
    );
}

#[test]
fn n7_burns_keep_ledger_exact() {
    // Host r3-8-input: admitted 262143 + 1 B = 262144; one counted
    // burn (task-storage creation failure under load) keeps the
    // 262145 ledger exact, mirroring N6's successful+burned.
    assert_eq!(super::n7_ledger_with_burns(262144, 1), 262145);
    assert_eq!(super::n7_ledger_with_burns(262145, 0), 262145);
}
