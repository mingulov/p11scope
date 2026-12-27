
/// D3 site table: both pass transients (the applied catalog and a
/// lowering the scan seal does not retain) reach the reclaim worker
/// through the non-waiting handoff, never an inline or joined drop.
#[test]
fn pass_transients_reach_the_reclaim_worker() {
    let empty = crate::inventory::ReclaimCounts::default();
    let mut applied = coordinator();
    let pid = std::process::id();
    let mut catalog = applied.collector(
        InventoryScope::Pid(pid),
        None,
        scopekit_cgroup::walk::CollectionProgress::new(),
    )()
    .unwrap();
    catalog.lowering = None;
    assert_eq!(applied.scan_pass.pass_reclaim.counts(), empty);
    applied.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut ScanOnlyIdentity,
        u64::MAX,
        crate::discovery::caller_registry::now_ns(),
    );
    assert_eq!(
        applied.scan_pass.pass_reclaim.counts(),
        crate::inventory::ReclaimCounts { handed: 1, ..empty },
        "the applied catalog reaches the worker"
    );
    let mut lowered = coordinator();
    lowered.absorb_lowering(Some(crate::inspect_system::CatalogLowering {
        plan: crate::plan::AttachPlan::from_slots(Vec::new()),
        pins: crate::discovery::identity::PinnedObjects::empty(),
        modules: Vec::new(),
    }));
    assert_eq!(
        lowered.scan_pass.pass_reclaim.counts(),
        crate::inventory::ReclaimCounts { handed: 1, ..empty },
        "an unretained lowering reaches the worker"
    );
}

/// N2: a stalled pass-heap reclaim (the worker stuck behind a
/// blocked close) discloses one named scope gap with the typed
/// counts at the terminal commit; a healthy reclaim discloses
/// nothing.
#[test]
fn reclaim_stall_discloses_typed_counts_at_terminal_commit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;
    const WATCHDOG: Duration = Duration::from_secs(10);
    // Healthy twin: no stall, no gap.
    let mut healthy = coordinator();
    assert!(!healthy.disclose_reclaim_stall());
    healthy.registry_mut().publish();
    assert!(
        healthy
            .registry()
            .gaps()
            .iter()
            .all(|gap| gap.subject != "pass-heap reclaim stalled"),
        "a healthy reclaim discloses nothing"
    );
    // A drop that blocks until released, like a close on a
    // stopped FUSE daemon. It counts when done.
    struct Blocking {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
        dropped: Arc<AtomicUsize>,
    }
    impl Drop for Blocking {
        fn drop(&mut self) {
            let _ = self.entered.send(());
            let _ = self.release.recv_timeout(WATCHDOG);
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
    let dropped = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered) = mpsc::channel();
    let (release_tx, release) = mpsc::channel();
    let mut coordinator = coordinator();
    coordinator.scan_pass.pass_reclaim.hand_off(Blocking {
        entered: entered_tx,
        release,
        dropped: Arc::clone(&dropped),
    });
    entered
        .recv_timeout(WATCHDOG)
        .expect("the worker took the stuck value");
    // Fill the worker's queue, then hand one more value to the
    // busy worker (bounded: the queue depth stays an
    // implementation detail).
    let mut hands = 0u64;
    for _ in 0..16 {
        coordinator.scan_pass.pass_reclaim.hand_off(0u8);
        hands += 1;
        if coordinator.reclaim_counts().worker_busy > 0 {
            break;
        }
    }
    assert_eq!(
        coordinator.reclaim_counts(),
        crate::inventory::ReclaimCounts {
            worker_busy: 1,
            held: 1,
            handed: hands,
            unavailable: 0,
        },
        "the typed counts name the stall"
    );
    assert!(coordinator.disclose_reclaim_stall());
    coordinator.registry_mut().publish();
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "pass-heap reclaim stalled")
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    assert_eq!(
        gaps,
        vec![(
            "pass-heap reclaim stalled".to_string(),
            "1 handoff found the reclaim worker busy; 1 transient held (a file close is \
                 blocked, e.g. on a stopped FUSE daemon)"
                .to_string(),
        )],
        "the stall gap carries the typed counts"
    );
    release_tx.send(()).expect("the stuck drop still waits");
    let end = std::time::Instant::now() + WATCHDOG;
    while dropped.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "the worker reclaims on release"
    );
}

/// N2: the stall reason pluralizes both counts.
#[test]
fn reclaim_stall_reason_pluralizes_counts() {
    use crate::inventory::ReclaimCounts;
    let reason = |worker_busy: u64, held: usize, unavailable: u64| {
        super::counts::reasons::reclaim_stall_reason(ReclaimCounts {
            worker_busy,
            held,
            handed: 0,
            unavailable,
        })
    };
    assert_eq!(
        reason(1, 1, 0),
        "1 handoff found the reclaim worker busy; 1 transient held (a file close is \
             blocked, e.g. on a stopped FUSE daemon)"
    );
    assert_eq!(
        reason(3, 2, 0),
        "3 handoffs found the reclaim worker busy; 2 transients held (a file close is \
             blocked, e.g. on a stopped FUSE daemon)"
    );
    assert_eq!(
        reason(0, 2, 1),
        "0 handoffs found the reclaim worker busy; 2 transients held (a file close is \
             blocked, e.g. on a stopped FUSE daemon); 1 service retained custody without a \
             running worker"
    );
    assert_eq!(
        reason(1, 3, 2),
        "1 handoff found the reclaim worker busy; 3 transients held (a file close is \
             blocked, e.g. on a stopped FUSE daemon); 2 services retained custody without a \
             running worker"
    );
}

/// A catalog applied directly (the production inventory route, beside
/// the `scan_pass` twin above) opens a fresh teardown-deferral window
/// even when the coordinator engine's budget is spent: same catalog
/// entry, through the direct caller. The fixture process stays alive,
/// so no real teardown wait runs and the snapshot is exact.
#[test]
fn direct_catalog_owner_scan_gets_fresh_teardown_budget_after_spent() {
    use std::time::Duration;
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let catalog = coordinator.collector(
        InventoryScope::Pid(pid),
        None,
        scopekit_cgroup::walk::CollectionProgress::new(),
    )()
    .unwrap();
    coordinator.engine.teardown_deferral =
        super::super::TeardownDeferralBudget::with_remaining(Duration::ZERO);
    let report = coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut ScanOnlyIdentity,
        u64::MAX,
        crate::discovery::caller_registry::now_ns(),
    );
    assert_eq!(report.scan_callers, 1, "the pass ran the owner scan");
    assert_eq!(
        coordinator.engine.teardown_deferral.remaining(),
        super::super::TeardownDeferralBudget::new().remaining(),
        "the owner scan sees a fresh budget, not the spent one"
    );
}

/// The legacy pass job publishes its worker's completed steps: the
/// sink the job carries must reach the worker's budget, or a
/// past-deadline wait cannot tell progress from a wedge.
#[test]
fn pid_collection_job_publishes_worker_progress() {
    let coordinator = coordinator();
    let pid = std::process::id();
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let catalog =
        coordinator.collector(InventoryScope::Pid(pid), None, progress.clone())().unwrap();
    assert!(!catalog.processes.is_empty());
    assert!(
        progress.get() > 0,
        "the job must publish its worker's completed steps"
    );
}

/// The identity-system pass job publishes through the same sink:
/// installing it in `collector_with_identity` is what the wait reads.
#[test]
fn identity_system_collection_job_publishes_worker_progress() {
    let coordinator = coordinator();
    let checks = crate::inspect_system::ScriptedIdentityChecks::refuse(
        crate::inspect_system::IdentityUnavailable::NumberingMismatch,
    );
    let shared = std::sync::Arc::new(std::sync::Mutex::new(
        crate::inspect_system::IdentityRunShared::new(
            crate::cli::IdentityBackendSelection::Auto,
            Box::new(checks),
        ),
    ));
    let progress = scopekit_cgroup::walk::CollectionProgress::new();
    let catalog = coordinator.collector_with_identity(
        InventoryScope::System,
        Some(1),
        shared,
        false,
        progress.clone(),
    )()
    .unwrap();
    assert!(!catalog.processes.is_empty());
    assert!(
        progress.get() > 0,
        "the identity job must publish its worker's completed steps"
    );
}

#[test]
fn unavailable_guard_falls_back_to_scan_lane_with_an_authority_gap() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut UnavailableImageGuard,
            &mut ScanOnlyIdentity,
            u64::MAX,
            crate::discovery::caller_registry::now_ns(),
        )
        .unwrap();
    assert_eq!(report.native_callers, 0);
    assert_eq!(report.scan_callers, 1);
    let caller = coordinator.adapter().live_id(pid).unwrap();
    assert_eq!(
        coordinator.adapter().record(caller).unwrap().authority,
        ImageAuthority::ScanPinned
    );
    assert!(coordinator.owner_of(caller).is_none());
    coordinator.commit_batch(false).unwrap();
    assert!(
        coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "exact image authority unavailable"),
        "scan-lane fallback must record why: {:?}",
        coordinator.registry().gaps()
    );
}

#[test]
fn cold_owner_refusal_preserves_scan_pinned_counter_target() {
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use scopekit_procfs::maps::{MapIndex, parse_maps};

    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    let maps =
        parse_maps(&std::fs::read(format!("/proc/{pid}/task/{}/maps", group.tids[0])).unwrap())
            .unwrap();
    let index = MapIndex::new(&maps).unwrap();
    let mapping = index.containing(group.callback_address).unwrap();
    let callback_offset = mapping.file_offset + group.callback_address - mapping.start;
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        vec![group.program.clone()],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut FixtureImages,
            &mut OwnerImages(fixture_image),
            u64::MAX,
            crate::discovery::caller_registry::now_ns(),
        )
        .unwrap();
    assert_eq!(report.native_callers, 0);
    assert_eq!(report.scan_callers, 1);
    let caller = coordinator.adapter().live_id(pid).unwrap();
    assert_eq!(
        coordinator.adapter().record(caller).unwrap().authority,
        ImageAuthority::ScanPinned
    );
    assert!(coordinator.owner_of(caller).is_none());
    let endpoint = coordinator
        .attach_set
        .endpoints()
        .find(|endpoint| {
            endpoint.file_offset == callback_offset
                && coordinator
                    .attach_set
                    .target(endpoint.object)
                    .is_some_and(|target| std::path::Path::new(target.path()) == group.program)
        })
        .expect("the actual sparse-provider callback remains a counter target");
    assert!(
        coordinator
            .attach_set
            .target(endpoint.object)
            .unwrap()
            .check_unchanged()
            .unwrap()
    );
    coordinator.commit_batch(false).unwrap();
    assert!(
        coordinator
            .registry()
            .edges()
            .any(|edge| edge.caller == caller)
    );
    assert!(coordinator.registry().gaps().iter().any(|gap| {
        gap.pid == Some(pid)
            && gap.subject == "native inventory owner unavailable"
            && gap.reason.contains("warm-only")
    }));
    group.call_three();
}

#[test]
fn commit_revalidates_after_prepare_and_refuses_changed_images() {
    struct FlipGuard {
        exact: Cell<bool>,
    }
    impl ImageGuard for FlipGuard {
        fn check(&mut self, _: &ProcessView, _: BoundImage) -> ImageCheck {
            if self.exact.get() {
                ImageCheck::Exact
            } else {
                ImageCheck::Changed
            }
        }
    }
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let image = fixture_image(pid).unwrap();
    let mut guard = FlipGuard {
        exact: Cell::new(true),
    };
    let owner = coordinator
        .engine
        .open_inventory_owner(pid, image, &mut guard)
        .unwrap();
    let lease = coordinator.engine.acquire_inventory_scan(owner).unwrap();
    let window = coordinator
        .engine
        .budget
        .begin_window(WindowId::new(0), u64::MAX)
        .unwrap();
    let checkpoint = coordinator
        .engine
        .budget
        .checkpoint(window.clone())
        .unwrap();
    let receipt = coordinator
        .engine
        .scan_inventory_owner(&lease, &mut guard)
        .unwrap();
    coordinator.engine.budget.finish_scan(checkpoint).unwrap();
    coordinator.engine.budget.finish_window(window).unwrap();
    coordinator.engine.release_inventory_scan(&lease).unwrap();
    let prepared = coordinator
        .engine
        .prepare_inventory_reconciliation(receipt, &mut guard)
        .unwrap();
    // Asynchronous gap: the image changes after preparation. I3
    // revalidates at commit and refuses; existing claims are retained.
    guard.exact.set(false);
    let modules_before = coordinator.engine.publish.modules.len();
    assert!(
        coordinator
            .engine
            .commit_inventory_reconciliation(prepared, &mut guard)
            .is_err()
    );
    assert_eq!(coordinator.engine.publish.modules.len(), modules_before);
    assert_eq!(
        coordinator
            .engine
            .inventory_owner_epochs(owner)
            .unwrap()
            .image_state,
        ImageCheck::Changed
    );
}

#[test]
fn expired_deadline_defers_and_keeps_the_refresh_pending() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut FixtureImages,
            &mut OwnerImages(fixture_image),
            1,
            1_000_000,
        )
        .unwrap();
    assert_eq!(report.native_callers, 1);
    let caller = coordinator.adapter().live_id(pid).unwrap();
    let owner = coordinator.owner_of(caller).unwrap();
    // No commit ran: the refresh request stays pending for the next
    // pass with a fresh deadline.
    let epochs = coordinator.engine.inventory_owner_epochs(owner).unwrap();
    assert_eq!(epochs.requested, 1);
    assert_eq!(epochs.serviced, 0);
    assert_ne!(epochs.dirty, 0);
    coordinator.commit_batch(false).unwrap();
    assert!(
        coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "native inventory scan failed" && gap.reason.contains("defer")
        }),
        "deferral must surface as a gap: {:?}",
        coordinator.registry().gaps()
    );
}

#[test]
fn empty_pass_reconciles_exits_without_a_scan() {
    use crate::discovery::caller_registry::CallerLifecycle;
    use std::process::{Command, Stdio};

    struct Exiter(std::process::Child);
    impl Drop for Exiter {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // An owned sleeper, reaped before the empty pass: the pin dies
    // and the pid names nothing, so lifecycle needs no scan.
    let child = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut exiter = Exiter(child);
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let now = crate::discovery::caller_registry::now_ns();
    let mut observed = BTreeSet::new();
    observed.insert(pid);
    let events =
        coordinator
            .adapter_mut()
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, now);
    assert_eq!(events.len(), 1);
    let caller = coordinator.adapter().live_id(pid).unwrap();
    exiter.0.kill().unwrap();
    exiter.0.wait().unwrap();
    let report = coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut ScanOnlyIdentity,
        "boom",
        now + 1,
    );
    assert_eq!(report.scanned, 0);
    assert!(report.events.iter().any(|event| matches!(
        event,
        CallerEvent::Exited { id, .. } if *id == caller
    )));
    coordinator.commit_batch(false).unwrap();
    let record = coordinator.adapter().record(caller).unwrap();
    assert_eq!(record.lifecycle, CallerLifecycle::Exited);
    assert!(record.retired);
    assert!(
        coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "scan pass produced no observation" && gap.reason == "boom"),
        "empty passes gap their reason: {:?}",
        coordinator.registry().gaps()
    );
}

#[test]
fn batch_publishes_registry_edges_synchronously_with_the_return() {
    // Sibling: scripted_entries_flow_from_a_scan_built_edge_through_commit_to_json
    // pins the same batch boundary for entry counts through render_json.
    let mut coordinator = coordinator();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        CallerId(0),
        50,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator
        .registry_mut()
        .note_counted_use(None, CallerId(0), &key, 3, 110, 110, 0);
    // Invisible before the batch returns.
    assert!(coordinator.registry().module_id_for(&key).is_none());
    let tails_before = coordinator.engine.publish.tail_publishes;
    let receipt = coordinator.commit_batch(false).unwrap();
    // Visible after: the batch return already carries the arrival,
    // on both revisions at once.
    let id = coordinator.registry().module_id_for(&key).unwrap();
    let edge = coordinator.registry().edge(CallerId(0), id).unwrap();
    assert_eq!(edge.entry_count, 3);
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    assert_eq!(receipt.engine_facts, receipt.engine_published);
    assert!(coordinator.engine.publish.tail_publishes > tails_before || receipt.engine_facts > 1);
}

#[test]
fn scripted_entries_flow_from_a_scan_built_edge_through_commit_to_json() {
    // Sibling: batch_publishes_registry_edges_synchronously_with_the_return
    // pins the same batch boundary for mapping edges.
    use crate::discovery::caller_registry::{MAX_EDGE_ENTRY_COUNT, ModuleId};

    fn rendered_edge(
        document: &serde_json::Value,
        caller: CallerId,
        module: ModuleId,
    ) -> &serde_json::Value {
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|edge| edge["caller"] == caller.label() && edge["module"] == module.label())
            .unwrap()
    }

    // Owned fixture, E1-style: a driver child mapping a version-matrix
    // provider. Hints name the provider, so the scan lane projects the
    // edge deterministically (empty hints only keep objects exporting a
    // registry symbol, which a bare self scan has none of).
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("coordinator-entry-flow");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let provider = gcc(
        &dir,
        "f1-p1.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let driver = gcc(
        &dir,
        "f1-driver",
        &manifest.join("tests/fixtures/catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let ready = dir.join("A.ready");
    let child = std::process::Command::new(&driver)
        .arg("--ready")
        .arg(&ready)
        .arg(&provider)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let driver_pid = child.id();
    let _reaper = ChildReaper(child);
    wait_ready(&ready);
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(driver_pid),
        HookRegistry::builtin(),
        vec![provider.clone()],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let started = crate::discovery::caller_registry::now_ns();
    let scope = format!("pid:{driver_pid}");
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(driver_pid),
            None,
            &mut UnavailableImageGuard,
            &mut ScanOnlyIdentity,
            u64::MAX,
            started,
        )
        .unwrap();
    assert_eq!(report.scanned, 1);
    assert_eq!(report.scan_callers, 1);
    coordinator.commit_batch(false).unwrap();
    let caller = coordinator.adapter().live_id(driver_pid).unwrap();
    // The edge under test is scan-built: the pass projected it, so no
    // hand-staged mapping stands in for the staging path.
    let provider_name = provider.file_name().unwrap().to_string_lossy().into_owned();
    let module = coordinator
        .registry()
        .edges()
        .filter(|edge| edge.caller == caller)
        .map(|edge| edge.module)
        .find(|module| {
            coordinator
                .registry()
                .module(*module)
                .is_some_and(|record| {
                    record
                        .paths
                        .iter()
                        .any(|path| path.contains(&provider_name))
                })
        })
        .expect("the hinted scan maps the fixture provider");
    let key = coordinator.registry().module(module).unwrap().key.clone();

    // Scripted entries (+ in-flight) stage behind the batch boundary:
    // the pre-commit render still shows the quiet edge.
    let t1 = started.saturating_add(10);
    coordinator
        .registry_mut()
        .note_counted_use(None, caller, &key, 7, t1, t1, 0);
    coordinator.registry_mut().force_in_flight(caller, &key);
    let staged = crate::inventory::render_json(&coordinator, &scope, started, t1, 1);
    assert_eq!(
        rendered_edge(&staged, caller, module)["entries"]["count"],
        0
    );
    let receipt = coordinator.commit_batch(false).unwrap();
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    let document = crate::inventory::render_json(&coordinator, &scope, started, t1, 1);
    let edge = rendered_edge(&document, caller, module);
    assert_eq!(edge["entries"]["count"], 7);
    assert_eq!(edge["entries"]["observation"], "observed");
    assert!(edge["entries"]["in_flight"].as_bool().unwrap());
    assert_eq!(edge["entries"]["saturated"], false);
    assert_eq!(edge["entries"]["last_seen_ns"], t1);

    // A read of MAX - 1, then one of MAX: the count stops at the cap
    // with the saturation flag set while recency keeps advancing.
    let t2 = t1 + 10;
    let t3 = t2 + 10;
    coordinator
        .registry_mut()
        .note_counted_use(None, caller, &key, MAX_EDGE_ENTRY_COUNT - 1, t2, t2, 0);
    coordinator
        .registry_mut()
        .note_counted_use(None, caller, &key, MAX_EDGE_ENTRY_COUNT, t3, t3, 0);
    let receipt = coordinator.commit_batch(false).unwrap();
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    let document = crate::inventory::render_json(&coordinator, &scope, started, t3, 1);
    let edge = rendered_edge(&document, caller, module);
    assert_eq!(edge["entries"]["count"], u64::MAX);
    assert!(edge["entries"]["saturated"].as_bool().unwrap());
    assert_eq!(edge["entries"]["observation"], "observed");
    assert_eq!(edge["entries"]["last_seen_ns"], t3);
    assert_eq!(edge["entries"]["first_seen_ns"], t1);
    assert!(edge["entries"]["in_flight"].as_bool().unwrap());
}

#[test]
fn scan_passes_feed_the_attach_set_once_under_the_inventory_budget() {
    // Owned fixture: a driver child mapping the NSS-shaped provider,
    // whose 8 interface-linked tables of 68 distinct targets are 544
    // endpoints — past the Detailed 512-slot ceiling, inside the
    // 4096-endpoint Inventory budget.
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("coordinator-attach-set");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let provider = gcc(
        &dir,
        "as-nss.so",
        &manifest.join("tests/fixtures/catalog-nss/provider.c"),
        &[
            "-std=c11", "-O0", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        ],
        &[],
    );
    let driver = gcc(
        &dir,
        "as-driver",
        &manifest.join("tests/fixtures/catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let ready = dir.join("A.ready");
    let child = std::process::Command::new(&driver)
        .arg("--ready")
        .arg(&ready)
        .arg(&provider)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let driver_pid = child.id();
    let _reaper = ChildReaper(child);
    wait_ready(&ready);
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(driver_pid),
        HookRegistry::builtin(),
        vec![provider.clone()],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    for pass in 0..2u64 {
        coordinator
            .scan_pass(
                &InventoryScope::Pid(driver_pid),
                None,
                &mut UnavailableImageGuard,
                &mut ScanOnlyIdentity,
                u64::MAX,
                crate::discovery::caller_registry::now_ns(),
            )
            .unwrap();
        coordinator.commit_batch(false).unwrap();
        let delta = coordinator.take_target_delta();
        if pass == 0 {
            assert_eq!(
                delta
                    .endpoints
                    .iter()
                    .map(|endpoint| endpoint.id.0)
                    .collect::<Vec<_>>(),
                (0..544).collect::<Vec<u32>>()
            );
            assert_eq!(delta.objects.len(), 1, "one physical provider object");
        } else {
            assert!(delta.is_empty(), "a rescan adds nothing: {delta:?}");
        }
        assert_eq!(coordinator.attach_set().len(), 544);
    }
    let provider_name = provider.file_name().unwrap().to_string_lossy().into_owned();
    let record = coordinator
        .registry()
        .modules()
        .find(|module| {
            module
                .paths
                .iter()
                .any(|path| path.ends_with(&provider_name))
        })
        .expect("the hinted scan maps the fixture provider");
    assert_eq!(record.admission, AdmissionState::Admitted);
    assert_eq!(record.admission_endpoints, Some(544));
    assert!(record.admission_reasons.is_empty());
    assert!(
        !coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject.starts_with("inventory attach")),
        "{:?}",
        coordinator.registry().gaps()
    );
}
