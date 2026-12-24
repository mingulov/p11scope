
/// 257 native owners through the real growth path, run in the
/// `owner-growth-257` worker with its owned-pidfd accounting.
fn grow_native_owners_to_257() {
    // 257 owned sleepers: the pids behind 257 native owners through the
    // real `open_inventory_owner` growth path.
    let mut children = Vec::new();
    for _ in 0..257 {
        children.push(
            std::process::Command::new("sleep")
                .arg("120")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
    }
    struct Reaper(Vec<std::process::Child>);
    impl Drop for Reaper {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let _reaper = Reaper(children);
    let pids: Vec<u32> = _reaper.0.iter().map(|child| child.id()).collect();
    let owned: BTreeSet<u32> = pids.iter().copied().collect();
    let mut harness = harness();
    let mut guard = AcceptAllImages;
    // Owned-FD accounting, measured never assumed: this private
    // worker owns its fd table, and the census counts only pidfds for
    // these 257 sleepers, so foreign pipes/sockets/eventfds — and
    // pidfds for other pids — cannot move the needle. The first owner
    // establishes the unit cost (one pin fd where the kernel offers
    // pidfds, zero where it falls back), and the remaining 256 must
    // cost exactly 256× that unit — retained by design, never leaked
    // beyond it.
    let now = harness.now_ns();
    let before = count_owned_pidfds_floor(&owned);
    harness.source().spawn(pids[0], 5000);
    let first = harness
        .coordinator_mut()
        .test_open_native_owner(pids[0], owner_image(pids[0]), &mut guard, now)
        .unwrap();
    let unit = count_owned_pidfds_floor(&owned).saturating_sub(before);
    assert!(unit <= 1, "one owner retains at most one fd, got {unit}");
    for (index, pid) in pids.iter().enumerate().skip(1) {
        harness.source().spawn(*pid, 5000 + index as u64);
        harness
            .coordinator_mut()
            .test_open_native_owner(*pid, owner_image(*pid), &mut guard, now)
            .unwrap();
    }
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        before + 257 * unit,
        "257 owners retain exactly the accounted pins"
    );
    assert!(harness.coordinator().owner_of(first).is_some());
    harness.advance(10);
    // One shared module for all 257 callers: 257 native edges.
    let now = harness.now_ns();
    for pid in &pids {
        let caller = harness.coordinator().adapter().live_id(*pid).unwrap();
        harness.coordinator_mut().registry_mut().note_mapping(
            caller,
            *pid,
            scale_module_info(0, 4),
            now,
        );
    }
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 257,
            modules: 1,
            edges: 257,
            endpoints: 4,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(0),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    for caller in document["callers"].as_array().unwrap() {
        assert_eq!(
            caller["image"]["authority"], "native_exact",
            "every grown caller carries native authority",
        );
    }
}

/// Direct pidfd_open for the census classifier below, mirroring
/// `crate::process`'s private opener. `None` where the kernel lacks
/// pidfds (the fallback shape).
fn pidfd_open_test(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: Linux pidfd_open takes scalar pid/flags, returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if fd < 0 {
        return None;
    }
    // SAFETY: the syscall returned a live fd this test owns.
    Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[test]
fn system_sweep_releases_its_pidfd_pins_on_drop() {
    // The owned-pidfd census runs in private workers because concurrent
    // system sweeps transiently pin every live process, ours included.
    // This is the release side of that premise: a real system-scope
    // discovery pins the fresh sleepers while its engine lives, and
    // dropping the engine returns the census to zero. Private worker: no
    // other sweep can pin these sleepers here.
    isolated_workload("system-sweep-release");
}

/// The system-sweep release workload, run in the `system-sweep-release`
/// worker.
fn system_sweep_releases_its_pins() {
    // The sleepers outlive the worker's own limit: a scan of a busy machine
    // took 38 s, and sleepers of 30 s had ended before the check.
    let mut reapers = Vec::new();
    for _ in 0..2 {
        reapers.push(ChildReaper(
            std::process::Command::new("sleep")
                .arg("300")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .unwrap(),
        ));
    }
    let owned: BTreeSet<u32> = reapers.iter().map(|reaper| reaper.0.id()).collect();
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        0,
        "nothing pins the fresh sleepers yet"
    );
    let live = std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
        })
        .count();
    let args = crate::cli::CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::System,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        // Under-cap: the sweep admits every live process, both sleepers
        // included, with headroom for processes born meanwhile.
        max_scan_pids: Some(live + 256),
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: crate::attach::BackendSelection::default(),
        count_internal_calls: false,
    };
    let engine =
        crate::discovery::engine::Engine::discover(&args, &crate::attach::Scope::System, None)
            .expect("system-scope discovery");
    let held = count_owned_pidfds_floor(&owned);
    assert!(
        held >= owned.len(),
        "the live system engine pins every fresh sleeper (non-vacuous premise), held {held}"
    );
    drop(engine);
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        0,
        "a dropped system engine releases every pin it took"
    );
}

#[test]
fn owned_pidfd_census_counts_only_owned_pidfds() {
    // The owned-pidfd census observes /proc/self/fd: it runs in a
    // private worker, never beside concurrent lib tests.
    isolated_workload("pidfd-census");
}

/// The owned-pidfd classifier, run in the `pidfd-census` worker.
/// Two owned sleepers behind the census; nothing else in this private
/// process pins them, so the owned count is exactly what this workload
/// opens itself.
fn owned_pidfd_census_classifier() {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    let mut reapers = Vec::new();
    for _ in 0..2 {
        reapers.push(ChildReaper(
            std::process::Command::new("sleep")
                .arg("300")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .unwrap(),
        ));
    }
    let owned: BTreeSet<u32> = reapers.iter().map(|reaper| reaper.0.id()).collect();
    assert_eq!(owned.len(), 2);
    assert_eq!(
        count_owned_pidfds(&owned),
        0,
        "nothing pins the fresh sleepers yet"
    );
    // Foreign FD shapes never move the owned needle: a pipe, a
    // socketpair, and an eventfd stay open for the rest of the test.
    let mut pipe_fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe(pipe_fds.as_mut_ptr()) },
        0,
        "pipe opens"
    );
    // SAFETY: `pipe` returned two live fds this test owns.
    let (_pipe_read, _pipe_write) = unsafe {
        (
            OwnedFd::from_raw_fd(pipe_fds[0]),
            OwnedFd::from_raw_fd(pipe_fds[1]),
        )
    };
    let mut sock_fds = [0; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sock_fds.as_mut_ptr()) },
        0,
        "socketpair opens"
    );
    // SAFETY: `socketpair` returned two live fds this test owns.
    let (_sock_a, _sock_b) = unsafe {
        (
            OwnedFd::from_raw_fd(sock_fds[0]),
            OwnedFd::from_raw_fd(sock_fds[1]),
        )
    };
    let eventfd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    assert!(eventfd >= 0, "eventfd opens");
    // SAFETY: `eventfd` returned a live fd this test owns.
    let _event = unsafe { OwnedFd::from_raw_fd(eventfd) };
    assert_eq!(
        count_owned_pidfds(&owned),
        0,
        "foreign pipes/sockets/eventfds are not owned pidfds"
    );
    match pidfd_open_test(std::process::id()) {
        None => {
            // No pidfd_open on this kernel: the fallback shape pins the
            // census at zero — nothing can count as an owned pidfd.
            assert_eq!(count_owned_pidfds(&owned), 0);
        }
        Some(foreign) => {
            assert_eq!(
                count_owned_pidfds(&owned),
                0,
                "a pidfd for a foreign pid is not owned"
            );
            let first = pidfd_open_test(*owned.iter().next().unwrap())
                .expect("an owned pid opens where self did");
            assert_eq!(
                count_owned_pidfds(&owned),
                1,
                "a pidfd for an owned pid counts exactly once"
            );
            drop(first);
            assert_eq!(
                count_owned_pidfds(&owned),
                0,
                "closing the pin releases the count"
            );
            drop(foreign);
        }
    }
    assert_eq!(count_owned_pidfds(&owned), 0);
}

/// The attach path at t7 scale is privileged-only: these cells run the
/// real attach preparation at N endpoints (the BPF load fails loudly
/// with EPERM outside the privileged lane) and then prove the inventory
/// projection renders the exact caller/module/edge counts at the same
/// cardinality. Controller lanes run them; implementer lanes record
/// them unrun.
fn attach_projection(n: u64, callers: usize, modules: usize, first_pid: u32) {
    let budget = InventoryBudget::new(n, 8 * n).expect("8N inventory payload");
    assert_eq!(budget.payload_bytes(), 8 * n);
    let prepared = crate::attach::PreparedInventory::prepare(
        Scope::System,
        budget,
        crate::attach::AttachBackend::Multi,
        false,
    )
    .expect("the privileged lane prepares inventory attach at scale");
    assert_eq!(
        prepared.endpoint_capacity().get(),
        n as u32,
        "attach prepared exactly N endpoints"
    );
    drop(prepared);
    let spec = ScaleSpec {
        name: "attach-projection",
        callers,
        modules,
        edges_per_caller: modules,
        endpoints_per_module: 4,
        first_pid,
    };
    assert_eq!(spec.layout().len() as u64, n);
    let mut harness = harness();
    harness.stage_scale(&spec);
    harness.commit();
    let document = harness.render();
    assert_ledger(&document, &spec.expected_ledger());
    assert_settled(&document, 0);
}

#[test]
#[ignore = "controller lane: privileged BPF load plus attach-scale projection at 4097 endpoints"]
fn privileged_inventory_attach_projection_n4097() {
    attach_projection(4097, 17, 241, 30_000);
}

#[test]
#[ignore = "controller lane: privileged BPF load plus attach-scale projection at 6530 endpoints"]
fn privileged_inventory_attach_projection_n6530() {
    attach_projection(6530, 10, 653, 31_000);
}

#[test]
#[ignore = "controller lane: privileged BPF load plus attach-scale projection at 8192 endpoints"]
fn privileged_inventory_attach_projection_n8192() {
    attach_projection(8192, 32, 256, 32_000);
}

// ---------------------------------------------------------------------------
// A3: one combined workload beyond 6530 edges.
// ---------------------------------------------------------------------------

#[test]
fn combined_workload_beyond_6530_edges_with_exact_ledger() {
    // 200 × 40 = 8000 (caller, module) edges: the inventory-level
    // counterpart of the attach-level 6530 union — same number family,
    // both sides proven, no unit conflation.
    let spec = ScaleSpec {
        name: "beyond-6530",
        callers: 200,
        modules: 40,
        edges_per_caller: 40,
        endpoints_per_module: 16,
        first_pid: 40_000,
    };
    assert_eq!(spec.layout().len(), 8000);
    let mut harness = harness();
    harness.stage_scale(&spec);
    harness.commit();
    let document = harness.render();
    let ledger = spec.expected_ledger();
    assert_eq!(
        (
            ledger.callers,
            ledger.modules,
            ledger.edges,
            ledger.endpoints
        ),
        (200, 40, 8000, 640)
    );
    assert_ledger(&document, &ledger);
    assert_settled(&document, 0);
}

// ---------------------------------------------------------------------------
// B: separate budgets, named refusal, evidence intact.
// ---------------------------------------------------------------------------

/// One scripted module with full admission control, for budget tests.
fn module_info(index: usize, admission: AdmissionState, endpoints: Option<usize>) -> ModuleInfo {
    let path = format!("/budget/b{index}.so");
    ModuleInfo {
        path: path.clone(),
        key: ModuleKey::physical(
            8,
            2,
            200_000 + index as u64,
            Some(format!("bsha{index:06}")),
            &path,
        ),
        double_loaded: false,
        build_id: None,
        identity_source: Some("workload".into()),
        admission,
        admission_class: Some("exact".into()),
        admission_endpoints: endpoints,
        admission_reasons: Vec::new(),
    }
}

#[test]
fn separate_budgets_refuse_by_name_without_erasing_evidence() {
    // Caller budget: 4 retained, the 5th refused at admission.
    let mut callers = limited(4, 64, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "budget-callers",
        callers: 4,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 60_000,
    };
    callers.stage_scale(&spec);
    callers.commit();
    let now = callers.now_ns();
    callers.source().spawn(60_004, 1111);
    let observed: BTreeSet<u32> = [60_004].into_iter().collect();
    let events = callers.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    callers
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    callers.commit();
    let document = callers.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 4,
            modules: 1,
            edges: 4,
            endpoints: 4,
            callers_refused: 1,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    assert_eq!(document["budgets"]["callers"]["limit"], 4);
    let gap = &document["gaps"][0];
    assert_eq!(gap["budget"]["resource"], "callers");
    assert_eq!(gap["budget"]["limit"], 4);
    assert_eq!(gap["budget"]["requested"], 5);
    // The text summary carries the refusal too.
    let text = crate::inventory::render_text_with_verbosity(
        callers.coordinator(),
        "workload",
        0,
        now,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains("(budget callers: limit 4, requested 5)"),
        "text refusal names resource, limit, requested:\n{text}"
    );

    // Module budget: 2 retained, the 3rd refused.
    let mut modules = limited(64, 2, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "budget-modules",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 61_000,
    };
    modules.stage_scale(&spec);
    modules.commit();
    let now = modules.now_ns();
    let caller = modules.coordinator().adapter().live_id(61_000).unwrap();
    modules.coordinator_mut().registry_mut().note_mapping(
        caller,
        61_000,
        module_info(2, AdmissionState::Admitted, Some(4)),
        now,
    );
    modules.commit();
    let document = modules.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 2,
            edges: 2,
            endpoints: 8,
            callers_refused: 0,
            modules_refused: 1,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    assert_eq!(document["gaps"][0]["budget"]["resource"], "modules");

    // Edge budget: 2 retained, the 3rd refused (module budget has room).
    let mut edges = limited(64, 64, 2, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "budget-edges",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 62_000,
    };
    edges.stage_scale(&spec);
    edges.commit();
    let now = edges.now_ns();
    let caller = edges.coordinator().adapter().live_id(62_000).unwrap();
    edges.coordinator_mut().registry_mut().note_mapping(
        caller,
        62_000,
        module_info(7, AdmissionState::Admitted, Some(4)),
        now,
    );
    edges.commit();
    let document = edges.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 3,
            edges: 2,
            endpoints: 12,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 1,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    assert_eq!(document["gaps"][0]["budget"]["resource"], "edges");
    assert_eq!(document["gaps"][0]["budget"]["requested"], 3);

    // Endpoint budget: 10 retained, a module costing past it refused
    // while the retained catalog and its edges stay.
    let mut endpoints = limited(64, 64, 64, 64, 10, 64);
    let spec = ScaleSpec {
        name: "budget-endpoints",
        callers: 1,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 63_000,
    };
    endpoints.stage_scale(&spec);
    endpoints.commit();
    let now = endpoints.now_ns();
    let caller = endpoints.coordinator().adapter().live_id(63_000).unwrap();
    endpoints.coordinator_mut().registry_mut().note_mapping(
        caller,
        63_000,
        module_info(9, AdmissionState::Admitted, Some(4)),
        now,
    );
    endpoints.commit();
    let document = endpoints.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 2,
            edges: 2,
            endpoints: 8,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 1,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    let gap = &document["gaps"][0];
    assert_eq!(gap["subject"], "endpoint budget exhausted");
    assert_eq!(gap["budget"]["resource"], "endpoints");
    assert_eq!(gap["budget"]["limit"], 10);
    assert_eq!(gap["budget"]["requested"], 12);
    assert_eq!(document["budgets"]["endpoints"]["occupied"], 8);

    // Every budget row carries its own limit, occupancy, and loss
    // counter — including the withheld semantic budget and the
    // retained-history row.
    assert_eq!(document["budgets"]["semantic_state"]["limit"], 64);
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 0);
    assert_eq!(document["budgets"]["semantic_state"]["status"], "withheld");
    assert_eq!(document["budgets"]["semantic_state"]["unknown_edges"], 2);
    assert_eq!(
        document["budgets"]["counters"]["cap"],
        18446744073709551615u64
    );
    assert_eq!(document["budgets"]["counters"]["observed_edges"], 0);
    assert_eq!(document["budgets"]["counters"]["saturated_edges"], 0);
    assert_eq!(document["budgets"]["retained_history"]["limit"], 64);
    assert_eq!(document["budgets"]["retained_history"]["retained"], 1);
    assert_eq!(document["budgets"]["retained_history"]["suppressed"], 0);
}

#[test]
fn endpoint_census_charges_only_admitted_modules() {
    let mut harness = limited(64, 64, 64, 64, 100, 64);
    let now = harness.now_ns();
    let registry = harness.coordinator_mut().registry_mut();
    // Refused, unresolved, and count-less admitted modules cost nothing.
    registry.note_mapping(
        CallerId(0),
        50,
        module_info(0, AdmissionState::Refused, Some(50)),
        now,
    );
    registry.note_mapping(
        CallerId(1),
        51,
        module_info(1, AdmissionState::Unresolved, Some(60)),
        now,
    );
    registry.note_mapping(
        CallerId(2),
        52,
        module_info(2, AdmissionState::Admitted, None),
        now,
    );
    registry.note_mapping(
        CallerId(3),
        53,
        module_info(3, AdmissionState::Admitted, Some(30)),
        now,
    );
    registry.note_mapping(
        CallerId(4),
        54,
        module_info(4, AdmissionState::Admitted, Some(40)),
        now,
    );
    harness.commit();
    assert_eq!(harness.coordinator().registry().endpoints_total(), 70);
    // 70 + 40 exceeds the 100 census: the new module refuses with a
    // named gap and the retained five stay.
    let now = harness.now_ns();
    harness.coordinator_mut().registry_mut().note_mapping(
        CallerId(5),
        55,
        module_info(5, AdmissionState::Admitted, Some(40)),
        now,
    );
    harness.commit();
    let registry = harness.coordinator().registry();
    assert_eq!(registry.endpoints_total(), 70);
    assert_eq!(registry.module_count(), 5);
    assert_eq!(registry.endpoints_refused(), 1);
    // No render here: these CallerIds were never adapter-admitted (the
    // census rule is registry-level), and the renderer asserts every
    // edge endpoint resolves. The budgets row itself renders in the
    // budget test above.
    assert_eq!(registry.gaps().len(), 1);
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "endpoint budget exhausted");
    let refusal = gap.budget.expect("the refusal names its budget");
    assert_eq!(
        (refusal.resource, refusal.limit, refusal.requested),
        ("endpoints", 100, 110)
    );
}

#[test]
fn counter_saturation_renders_nonzero_in_budgets_census() {
    let mut harness = limited(64, 64, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "counter-saturation",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 63_500,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // One observed batch at the cap: the counter saturates through the
    // normal budgets path, and the census renders it nonzero.
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(63_500).unwrap();
    let key = harness
        .coordinator()
        .registry()
        .modules()
        .next()
        .unwrap()
        .key
        .clone();
    harness
        .coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &key, u64::MAX, now);
    harness.commit();
    let document = harness.render();
    assert_ledger(&document, &spec.expected_ledger());
    assert_settled(&document, 0);
    assert_eq!(document["budgets"]["counters"]["observed_edges"], 1);
    assert_eq!(document["budgets"]["counters"]["saturated_edges"], 1);
    assert_eq!(document["edges"][0]["entries"]["count"], u64::MAX);
    assert_eq!(document["edges"][0]["entries"]["saturated"], true);
}

#[test]
fn refusal_preserves_previously_observed_entry_counts() {
    // One caller, one module, one edge with observed use — then a
    // second caller overflows the caller budget. The refusal names its
    // budget while the frozen entry count stays intact.
    let mut harness = limited(1, 64, 64, 64, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "use-preservation",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 63_600,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(63_600).unwrap();
    let key = harness
        .coordinator()
        .registry()
        .modules()
        .next()
        .unwrap()
        .key
        .clone();
    harness
        .coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &key, 5, now);
    harness.commit();
    // Overflow the caller budget: the second pid refuses at admission
    // while the first stays live (both observed, so no exit).
    let now = harness.now_ns();
    harness.source().spawn(63_601, 2222);
    let observed: BTreeSet<u32> = [63_600, 63_601].into_iter().collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 1);
    match &events[0] {
        CallerEvent::AdmitFailed { pid, budget, .. } => {
            assert_eq!(*pid, 63_601);
            let refusal = budget.expect("caller overflow names its budget");
            assert_eq!(
                (refusal.resource, refusal.limit, refusal.requested),
                ("callers", 1, 2)
            );
        }
        other => panic!("expected a budget refusal, got {other:?}"),
    }
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1,
            modules: 1,
            edges: 1,
            endpoints: 4,
            callers_refused: 1,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    // Use-preservation: the staged entry count survived the refusal.
    assert_eq!(document["edges"][0]["entries"]["count"], 5);
    assert_eq!(document["gaps"][0]["budget"]["resource"], "callers");
}

// ---------------------------------------------------------------------------
// C: failure injection with exact loss accounting and terminal settlement.
// ---------------------------------------------------------------------------

#[test]
fn admission_failures_gap_exactly_with_zero_fd_delta() {
    isolated_workload("admission");
}
