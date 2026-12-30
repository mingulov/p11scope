
/// Admission/growth failure injection, callable from the test above
/// and from the RSS worker.
fn inject_admission_failures() {
    let scope = FdScope::open("admission failure injection");
    let mut harness = harness();
    let now = harness.now_ns();
    for pid in 7000..7008 {
        harness.source().spawn(pid, 1000 + pid as u64);
    }
    for pid in [7001, 7003, 7005] {
        harness.source().set_fail_open(pid, true);
    }
    let observed: BTreeSet<u32> = (7000..7008).collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 8);
    let failed: Vec<&CallerEvent> = events
        .iter()
        .filter(|event| matches!(event, CallerEvent::AdmitFailed { .. }))
        .collect();
    assert_eq!(failed.len(), 3);
    for event in &failed {
        match event {
            CallerEvent::AdmitFailed { reason, budget, .. } => {
                assert!(reason.contains("injected admission failure"), "{reason}");
                assert_eq!(*budget, None, "pin failures carry no budget");
            }
            other => panic!("expected AdmitFailed, got {other:?}"),
        }
    }
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    // The injection clears: the failed three admit on the next pass.
    for pid in [7001, 7003, 7005] {
        harness.source().set_fail_open(pid, false);
    }
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    assert_eq!(events.len(), 3);
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.commit();
    scope.assert_delta(0);
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 8,
            modules: 0,
            edges: 0,
            endpoints: 0,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            // The three failures of one pass aggregate into one counted
            // gap (C1b ruling 4), naming the first.
            gaps: Some(1),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    let gap = &document["gaps"][0];
    assert_eq!(gap["subject"], "caller admission failed");
    assert_eq!(gap["pid"], serde_json::Value::Null);
    assert!(
        gap["reason"]
            .as_str()
            .unwrap()
            .starts_with("3 pids could not be admitted this pass; first: pid 7001: "),
        "{gap}"
    );
    assert_eq!(gap["budget"], serde_json::Value::Null);
}

#[test]
fn native_owner_growth_failure_accounts_loss_exactly() {
    // The owned-pidfd census observes /proc/self/fd: it runs in a
    // private worker, never beside concurrent lib tests.
    isolated_workload("owner-growth-failure");
}

/// Native-owner growth-path failure injection, run in the
/// `owner-growth-failure` worker with its owned-pidfd accounting.
fn inject_native_owner_growth_failure() {
    fn some_image(pid: u32) -> Option<BoundImage> {
        Some(owner_image(pid))
    }
    // One owned sleeper behind a real scan pass: BPF-style image
    // identity exists for it, but the guard refuses exact authority,
    // so `open_inventory_owner` fails through the production path.
    let _reaper = ChildReaper(
        std::process::Command::new("sleep")
            .arg("300")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pid = _reaper.0.id();
    let owned: BTreeSet<u32> = [pid].into_iter().collect();
    // Pin shape, measured never assumed: on pidfd kernels the admitted
    // caller retains one pidfd; on fallback kernels it retains none.
    // The failed growth must retain nothing either way, so the owned
    // census after the scan is exactly the caller's pin.
    let probe = crate::process::PidPin::open(pid).expect("the owned sleeper pins");
    let pin_holds_fd = probe.pidfd().is_ok();
    drop(probe);
    let before = count_owned_pidfds_floor(&owned);
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let t0 = crate::discovery::caller_registry::now_ns();
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::OwnerImages(some_image),
            u64::MAX,
            t0,
        )
        .unwrap();
    assert_eq!(report.scanned, 1);
    assert_eq!(report.native_callers, 0, "growth failed: no native caller");
    assert_eq!(report.scan_callers, 1, "the scan lane still admits the pid");
    coordinator.commit_batch(false).unwrap();
    assert_eq!(
        count_owned_pidfds_floor(&owned),
        before + usize::from(pin_holds_fd),
        "the scan retains exactly the admitted caller's pin; the failed growth retains nothing"
    );
    let document = crate::inventory::render_json(&coordinator, "workload", t0, t0, 1);
    // Exact loss accounting: one gap names the failed growth with the
    // pid and the open error; the scan-lane incarnation carries on
    // with scan-pinned authority and no retained owner.
    let growth_gaps: Vec<&serde_json::Value> = document["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|gap| gap["subject"] == "native inventory owner unavailable")
        .collect();
    assert_eq!(
        growth_gaps.len(),
        1,
        "one growth-failure gap: {}",
        document["gaps"]
    );
    assert_eq!(growth_gaps[0]["pid"], pid);
    assert!(
        growth_gaps[0]["reason"]
            .as_str()
            .unwrap()
            .contains("inventory exact-image authority unavailable or changed"),
        "the gap carries the open error: {}",
        growth_gaps[0]["reason"]
    );
    assert!(growth_gaps[0]["budget"].is_null());
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert_eq!(document["callers"][0]["lifecycle"], "mapped");
    assert_eq!(
        document["callers"][0]["image"]["authority"], "scan_pinned",
        "growth failure falls back to scan-lane authority"
    );
    let caller = coordinator.adapter().live_id(pid).unwrap();
    assert!(
        coordinator.owner_of(caller).is_none(),
        "the failed growth retains no owner"
    );
    assert_eq!(document["gaps_suppressed"], 0);
    assert_settled(&document, 0);
    // The bad-image shape, direct: a zero task cookie cannot construct an
    // expected image, so the growth path never sees it.
    assert!(BoundImage::scripted(owner_domain(), 0, 7).is_none());
}

#[test]
fn provider_mutation_mid_run_splits_module_instances() {
    isolated_workload("mutation");
}

#[test]
fn provider_mutation_without_getter_retains_no_uninitialized_table_pins() {
    isolated_workload("mutation-uninitialized");
}

/// The same mutation under `--module`: the hinted rescan examines only
/// mappings that match the hint, so it mints no complete-scan receipt
/// and the gone v1 instance reads uncertain with the reason named,
/// never ended and "unloaded" (docs/known-limitations.md).
#[test]
fn provider_mutation_under_a_module_hint_reads_the_gone_instance_uncertain() {
    isolated_workload("mutation-hinted");
}

/// Provider-mutation injection (dlclose/dlopen of a changed `.so`),
/// callable from the test above and from the RSS worker. Unhinted, as
/// a default `inventory` run: the complete rescan mints the
/// complete-scan receipt that makes the gone instance's absence final.
fn inject_provider_mutation() {
    inject_provider_mutation_case(true, false);
}

fn inject_provider_mutation_case(invoke_getter: bool, hinted: bool) {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let owned_dir = tempfile::Builder::new()
        .prefix("workload-mutate-")
        .tempdir_in(base)
        .unwrap();
    let dir = owned_dir.path();
    println!("WORKLOAD_MUTATION_DIR {}", dir.display());
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let v1 = gcc(
        dir,
        "mut-v1.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let v2 = gcc(
        dir,
        "mut-v2.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=41"],
        &[],
    );
    let driver = gcc(
        dir,
        "mutate-driver",
        &manifest.join("tests/fixtures/inventory-mutate-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    // The provider path the driver maps; v1 bytes first.
    let prov = dir.join("mut-prov.so");
    std::fs::copy(&v1, &prov).unwrap();
    let ready = dir.join("mut.ready");
    let go = dir.join("mut.go");
    let done = dir.join("mut.done");
    let mut command = std::process::Command::new(&driver);
    if !invoke_getter {
        command.arg("--map-only");
    }
    let child = command
        .arg("--ready")
        .arg(&ready)
        .arg("--go")
        .arg(&go)
        .arg("--done")
        .arg(&done)
        .arg(&prov)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let driver_pid = child.id();
    let reaper = ChildReaper(child);
    wait_for(&ready, "mutate ready");
    assert!(
        std::fs::read_to_string(&ready)
            .unwrap()
            .contains(if invoke_getter {
                "getter_calls=1"
            } else {
                "getter_calls=0"
            })
    );
    let coordinator_scope = FdScope::open("provider mutation coordinator lifetime");
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(driver_pid),
        HookRegistry::builtin(),
        if hinted {
            vec![prov.clone()]
        } else {
            Vec::new()
        },
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let t0 = crate::discovery::caller_registry::now_ns();
    coordinator
        .scan_pass(
            &InventoryScope::Pid(driver_pid),
            None,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            u64::MAX,
            t0,
        )
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    // The reclaim worker drops pass transients asynchronously; the FD
    // census below races it without this quiescence.
    assert!(
        coordinator.wait_reclaim_idle(std::time::Duration::from_secs(10)),
        "the reclaim worker drains its handoffs"
    );
    // Atomic replace plus the driver's dlclose/dlopen: the same path
    // resolves to a new physical instance. The retained old pin acquires
    // a deleted-path annotation; settle that intentional change before
    // measuring the scan. The outer scope still checks its full lifetime.
    std::fs::copy(&v2, dir.join("mut-prov.staging")).unwrap();
    std::fs::rename(dir.join("mut-prov.staging"), &prov).unwrap();
    std::fs::write(&go, "go\n").unwrap();
    wait_for(&done, "mutate done");
    assert!(
        std::fs::read_to_string(&done)
            .unwrap()
            .contains(if invoke_getter {
                "getter_calls=2"
            } else {
                "getter_calls=0"
            })
    );
    let scope = FdScope::open("provider mutation second pass");
    let t1 = crate::discovery::caller_registry::now_ns();
    coordinator
        .scan_pass(
            &InventoryScope::Pid(driver_pid),
            None,
            &mut UnavailableImageGuard,
            &mut crate::discovery::native_binding::ScanOnlyIdentity,
            u64::MAX,
            t1,
        )
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    // The reclaim worker drops pass transients asynchronously; the FD
    // census below races it without this quiescence.
    assert!(
        coordinator.wait_reclaim_idle(std::time::Duration::from_secs(10)),
        "the reclaim worker drains its handoffs"
    );
    // A second provider generation adds one coordinator-owned pin. Account
    // for its exact new inode rather than allowing arbitrary FD growth;
    // assert_delta also preserves every baseline pin, including the old one.
    let after = FdScope::open("provider mutation retained pins");
    let added: Vec<_> = after
        .before
        .iter()
        .filter(|(fd, _)| !scope.before.contains_key(fd))
        .collect();
    if !invoke_getter {
        assert!(
            added.is_empty(),
            "uninitialized tables add no retained pins"
        );
        scope.assert_delta(0);
        assert_eq!(coordinator.attach_set().len(), 0);
        drop(coordinator);
        coordinator_scope.assert_delta(0);
        drop(reaper);
        assert_workload_worker_reaped(driver_pid);
        return;
    }
    assert_eq!(added.len(), 1, "only the new provider pin is retained");
    let new_pin = added[0].1;
    use std::os::unix::fs::MetadataExt as _;
    let expected = std::fs::metadata(&prov).unwrap();
    let old_link = PathBuf::from(format!("{} (deleted)", prov.display()));
    assert!(scope.before.values().any(|old| {
        old.link == old_link && (old.dev, old.ino) != (expected.dev(), expected.ino())
    }));
    assert_eq!(new_pin.link, prov);
    assert_eq!(
        (
            new_pin.dev,
            new_pin.ino,
            new_pin.mode,
            new_pin.rdev,
            new_pin.pidfd_target,
        ),
        (
            expected.dev(),
            expected.ino(),
            expected.mode(),
            expected.rdev(),
            None,
        ),
        "the added FD pins the replacement provider inode"
    );
    scope.assert_delta(1);
    let document = crate::inventory::render_json(&coordinator, "workload", t0, t1, 2);
    assert_settled(&document, 0);
    // One pid, one incarnation, still mapped: dlclose/dlopen is not exec.
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert_eq!(
        document["callers"][0]["pid"].as_u64().unwrap(),
        u64::from(driver_pid)
    );
    assert_eq!(document["callers"][0]["lifecycle"], "mapped");
    let caller_id = document["callers"][0]["id"].as_str().unwrap().to_string();
    // Two physical instances under one path: the mutation split them.
    let prov_str = prov.to_string_lossy().into_owned();
    let ours: Vec<&serde_json::Value> = document["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|module| {
            module["paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path.as_str().unwrap() == prov_str)
        })
        .collect();
    assert_eq!(ours.len(), 2, "one path, two instances");
    assert_ne!(ours[0]["id"], ours[1]["id"]);
    assert_ne!(
        ours[0]["identity"]["sha256"], ours[1]["identity"]["sha256"],
        "v1 and v2 bytes differ"
    );
    let edge_for = |module: &str| {
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|edge| edge["caller"] == caller_id && edge["module"] == module)
            .unwrap()
            .clone()
    };
    // v2 is the instance the rescan re-observed; v1 is the gone one.
    let (old, new) = if edge_for(ours[1]["id"].as_str().unwrap())["mapping"]["state"] == "mapped" {
        (ours[0], ours[1])
    } else {
        (ours[1], ours[0])
    };
    assert_eq!(new["lifecycle"], "mapped");
    let old_edge = edge_for(old["id"].as_str().unwrap());
    let new_edge = edge_for(new["id"].as_str().unwrap());
    assert_eq!(new_edge["mapping"]["state"], "mapped");
    assert_eq!(new_edge["entries"]["count"], 0);
    if hinted {
        // The hinted rescan did not examine every mapping: no receipt,
        // so v1's absence stays uncertain with its reason named.
        assert_ne!(old["lifecycle"], "unloaded", "{old}");
        assert_ne!(old["unloaded_observed"], true, "{old}");
        assert_eq!(old_edge["mapping"]["state"], "uncertain", "{old_edge}");
        assert!(
            old_edge["mapping"]["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("incomplete scan")),
            "{old_edge}"
        );
    } else {
        // The complete rescan proved v1 gone (sticky unload) while v2 maps.
        assert_eq!(old["lifecycle"], "unloaded");
        assert_eq!(old["unloaded_observed"], true);
        assert_eq!(old_edge["mapping"]["state"], "ended");
        assert_eq!(old_edge["mapping"]["interruptions"], 1);
        assert!(old_edge["mapping"]["reason"].is_string());
    }
    drop(coordinator);
    coordinator_scope.assert_delta(0);
    drop(reaper);
    assert_workload_worker_reaped(driver_pid);
}

#[test]
fn discovery_loss_marks_uncertain_with_exact_gaps() {
    isolated_workload("discovery-loss");
}

/// Event/discovery-loss injection, callable from the test above and
/// from the RSS worker.
fn inject_discovery_loss() {
    let scope = FdScope::open("discovery loss injection");
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "loss",
        callers: 4,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 70_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // Event loss before the discovery loss: a usage batch for an edge
    // that was never mapped drops with its own gap.
    let now = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(70_000).unwrap();
    let ghost = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 9, 999), Some("ghost".into()));
    harness
        .coordinator_mut()
        .registry_mut()
        .note_counted_use(None, caller, &ghost, 5, now, now, 0);
    harness.commit();
    // Discovery loss: a pass with no observation behind it. Live
    // callers stay live; their edges turn uncertain — neither
    // confirmed nor refuted.
    let report = harness.observe_loss("injected discovery loss");
    assert_eq!(report.scanned, 0);
    scope.assert_delta(0);
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 4,
            modules: 2,
            edges: 8,
            endpoints: 8,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(2),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    assert_eq!(document["observation"]["passes"], 3);
    for edge in document["edges"].as_array().unwrap() {
        assert_eq!(edge["mapping"]["state"], "uncertain");
    }
    let subjects: Vec<&str> = document["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["subject"].as_str().unwrap())
        .collect();
    assert_eq!(
        subjects,
        [
            "usage coverage without mapping evidence",
            "one look at the programs failed"
        ]
    );
}

#[test]
fn caller_churn_storm_settles_with_exact_ledger() {
    isolated_workload("churn");
}

/// Caller churn (spawn/exit storm), callable from the test above and
/// from the RSS worker. RSS itself is bounded by the worker's isolated
/// peak, never by an in-process delta (RSS is process-global and the
/// suite runs parallel).
fn run_churn_storm() {
    let scope = FdScope::open("caller churn storm");
    let mut harness = harness();
    // 128 pids × 8 generations: a spawn/exit storm with PID reuse.
    let spec = ChurnSpec {
        pids: 128,
        generations: 8,
        modules: 16,
        first_pid: 80_000,
    };
    let (admitted, events) = harness.run_churn(&spec);
    assert_eq!(admitted, 1024, "every generation admits every pid");
    let exits = events
        .iter()
        .filter(|event| matches!(event, CallerEvent::Exited { .. }))
        .count();
    assert_eq!(exits, 1024, "every incarnation retires exactly once");
    scope.assert_delta(0);
    let document = harness.render();
    assert_ledger(
        &document,
        &Ledger {
            callers: 1024,
            modules: 16,
            edges: 1024,
            endpoints: 64,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(0),
            gaps_suppressed: 0,
        },
    );
    assert_settled(&document, 0);
    // Terminal settlement, every record: all 1024 retired with reasons,
    // all 1024 edges ended with reasons, modules unknown (a dead
    // caller's absence proves no unload).
    for caller in document["callers"].as_array().unwrap() {
        assert_eq!(caller["lifecycle"], "exited");
        assert_eq!(caller["retired"], true);
    }
    for edge in document["edges"].as_array().unwrap() {
        assert_eq!(edge["mapping"]["state"], "ended");
    }
    for module in document["modules"].as_array().unwrap() {
        assert_eq!(module["lifecycle"], "unknown");
    }
}

#[test]
fn interrupted_shutdown_drops_the_batch_whole_never_partial() {
    isolated_workload("shutdown");
}

/// Interrupted-shutdown injection (coordinator dropped mid-batch),
/// callable from the test above and from the RSS worker.
fn interrupt_shutdown() {
    let scope = FdScope::open("interrupted shutdown");
    // Stage a batch and render before the commit: adapter admissions are
    // live, but every staged registry fact is invisible.
    let spec = ScaleSpec {
        name: "interrupted",
        callers: 8,
        modules: 4,
        edges_per_caller: 2,
        endpoints_per_module: 4,
        first_pid: 90_000,
    };
    let mut doomed = harness();
    doomed.stage_scale(&spec);
    let pre = doomed.render();
    assert_eq!(pre["callers"].as_array().unwrap().len(), 8);
    assert_eq!(pre["modules"].as_array().unwrap().len(), 0);
    assert_eq!(pre["edges"].as_array().unwrap().len(), 0);
    // The coordinator drops mid-batch: 16 staged mappings, zero
    // published. Recovery is a deterministic re-run, and the replay's
    // applied count is the exact loss accounting of the dropped batch.
    drop(doomed);
    let mut replay = harness();
    replay.stage_scale(&spec);
    let receipt = replay.commit();
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    assert_eq!(receipt.registry_applied, 16, "the dropped batch staged 16");
    scope.assert_delta(0);
    let document = replay.render();
    assert_ledger(&document, &spec.expected_ledger());
    assert_settled(&document, 0);
}

// ---------------------------------------------------------------------------
// D: honest history — retention caps, eviction markers, never silent.
// ---------------------------------------------------------------------------

#[test]
fn retention_overflow_marks_eviction_never_silent_completeness() {
    use crate::discovery::caller_registry::RegistryGap;
    let mut harness = limited(64, 64, 64, 1024, 1 << 20, 64);
    let spec = ScaleSpec {
        name: "retention",
        callers: 3,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 95_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // Three edges, three mapping truths: ended (complete evidence),
    // uncertain (truncated observation), mapped (live evidence).
    let now = harness.now_ns();
    harness.source().kill(95_000);
    let observed: BTreeSet<u32> = [95_001, 95_002].into_iter().collect();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    let middle = harness.coordinator().adapter().live_id(95_001).unwrap();
    harness
        .coordinator_mut()
        .registry_mut()
        .note_member_unscanned(middle);
    // Overflow gap retention: 1500 staged into a 1024 bound.
    for index in 0..1500 {
        harness
            .coordinator_mut()
            .registry_mut()
            .record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("retention probe {index}"),
                reason: "the retention test overflows the gap bound on purpose".into(),
                budget: None,
                units: None,
            });
    }
    harness.commit();
    let document = harness.render();
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1024, "retention caps at the bound");
    assert_eq!(document["gaps_suppressed"], 476, "476 evicted, exactly");
    assert_eq!(document["budgets"]["retained_history"]["retained"], 1024,);
    assert_eq!(document["budgets"]["retained_history"]["suppressed"], 476,);
    assert_settled(&document, 476);
    let text = crate::inventory::render_text_with_verbosity(
        harness.coordinator(),
        "workload",
        0,
        now,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains("more gaps not shown: 476"),
        "the text summary marks the eviction:\n{text}"
    );
    // No silent completeness claim: no key anywhere names completeness.
    fn assert_no_completeness(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    assert!(
                        key != "complete" && key != "completeness",
                        "no completeness claim key"
                    );
                    assert_no_completeness(child);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    assert_no_completeness(item);
                }
            }
            _ => {}
        }
    }
    assert_no_completeness(&document);
    // Observed-complete vs truncated vs unknown, in one document.
    let states: BTreeSet<&str> = document["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["mapping"]["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        ["ended", "mapped", "uncertain"].into_iter().collect()
    );
    for edge in document["edges"].as_array().unwrap() {
        assert_eq!(
            edge["entries"]["observation"],
            "unknown (usage observation unavailable)"
        );
        assert_eq!(edge["semantics"], "unknown (semantic capture withheld)");
    }
}

// ---------------------------------------------------------------------------
// C: one isolated RSS bound for every in-crate injection.
// ---------------------------------------------------------------------------

/// Stated peak-RSS bound for the whole injection battery (admission
/// failures, discovery loss, interrupted shutdown, provider mutation,
/// and the 1024-incarnation churn storm) in one isolated process.
/// Measured at ~38 MiB (test binary baseline plus the battery); the
/// 256 MiB bound leaves headroom for allocator and platform variance
/// while still catching runaway growth.
const INJECTION_RSS_BOUND_BYTES: u64 = 256 << 20;

/// RSS worker: re-runs every in-crate injection body in one isolated
/// process and prints its peak RSS. A no-op in normal suite runs (the
/// env gate is set only by the parent test's re-exec); the bodies'
/// own assertions re-verify the ledgers in isolation as a bonus.
#[test]
fn workload_rss_worker() {
    if std::env::var_os("P11SCOPE_WORKLOAD_RSS_WORKER").is_none() {
        return;
    }
    inject_admission_failures();
    inject_discovery_loss();
    interrupt_shutdown();
    inject_provider_mutation();
    run_churn_storm();
    println!("WORKLOAD_RSS_HWM_BYTES {}", peak_rss_bytes());
}

#[test]
fn injected_workloads_stay_within_rss_bound() {
    let output = run_workload_worker("rss", std::time::Duration::from_secs(60));
    assert_workload_worker_reaped(output.pid);
    let stdout = output
        .result
        .expect("the RSS worker runs every injection green");
    let hwm: u64 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("WORKLOAD_RSS_HWM_BYTES ")?.parse().ok())
        .expect("the worker prints its peak RSS");
    assert!(
        hwm < INJECTION_RSS_BOUND_BYTES,
        "injection battery peak RSS {hwm} bytes stays within {INJECTION_RSS_BOUND_BYTES}"
    );
}

// ---------------------------------------------------------------------------
// C-H3: one isolated RSS cell for the H3 combined workload.
// ---------------------------------------------------------------------------

/// Stated peak-RSS bound for the H3 combined workload cell
/// (sparse-4096 instances plus churned mechanisms/presentations,
/// pending/replay, and H7–H9 output) in one isolated process. Same
/// empirical 256 MiB gate as the injection battery, as its own const
/// so the two gates evolve independently. Never a production cap.
const H3_COMBINED_RSS_BOUND_BYTES: u64 = 256 << 20;
