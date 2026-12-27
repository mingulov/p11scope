
// Only the native query is scripted. This never purports to read the
// host's task-storage identity map or qualify a running capture.
struct FixtureImages;

/// One stable scripted domain for this module's fixture images; a
/// fresh domain per call would break equality for the wrong reason.
fn fixture_domain() -> NativeDomainId {
    static DOMAIN: std::sync::OnceLock<NativeDomainId> = std::sync::OnceLock::new();
    *DOMAIN.get_or_init(NativeDomainId::mint)
}

fn fixture_image(pid: u32) -> Option<BoundImage> {
    BoundImage::scripted(fixture_domain(), u64::from(pid) + 1, 7)
}

fn hint_miss_note(pid: u32, subject: &str) -> crate::inspect_system::PidGap {
    crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: subject.into(),
        reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.into(),
        generic: false,
        repeats: 1,
    }
}

#[test]
fn hint_misses_for_matched_hints_collapse_to_no_gap() {
    // Three deep-scanned views, 121 operator hints; the workload view
    // maps every hint (no miss notes), the other two map none: 242
    // per-view miss notes must collapse to nothing, or the gap store
    // drowns (~49k suppressed gaps at system scale) and hides real loss.
    let examining: BTreeSet<u32> = [1, 2, 7].into_iter().collect();
    let object_paths: BTreeSet<&str> = BTreeSet::new();
    let mut notes = Vec::new();
    for view in [1u32, 2] {
        for hint in 0..121 {
            notes.push(hint_miss_note(
                view,
                &format!("/providers/provider-{hint:03}.so"),
            ));
        }
    }
    notes.push(crate::inspect_system::PidGap {
        pid: Some(7),
        subject: "/providers/provider-000.so".into(),
        reason: "matched a --module hint; no function table was found".into(),
        generic: false,
        repeats: 1,
    });
    let collapsed = collapse_hint_misses(&examining, &object_paths, &notes);
    assert_eq!(collapsed.len(), 1, "only the non-hint note survives");
    assert_eq!(collapsed[0].pid, Some(7));
}

/// A library that a scan found mapped is no longer "not mapped", though its
/// users may have ended before the registry got a row for it.
#[test]
fn a_hint_a_scan_found_mapped_counts_as_seen() {
    let coordinator = InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    assert!(!coordinator.hint_was_seen("/opt/seen.so"));
    coordinator
        .engine
        .budget
        .module_sightings()
        .used(std::path::Path::new("/opt/seen.so"));
    assert!(coordinator.hint_was_seen("/opt/seen.so"));
    assert!(!coordinator.hint_was_seen("/opt/typo.so"));
}

#[test]
fn hint_matched_nowhere_collapses_to_one_scope_gap() {
    // A hint missed in every examining view is owed one scope-level
    // answer, not one gap per view.
    let examining: BTreeSet<u32> = [1, 2].into_iter().collect();
    let object_paths: BTreeSet<&str> = BTreeSet::new();
    let notes = vec![
        hint_miss_note(1, "/opt/typo.so"),
        hint_miss_note(2, "/opt/typo.so"),
    ];
    let collapsed = collapse_hint_misses(&examining, &object_paths, &notes);
    assert_eq!(collapsed.len(), 1);
    assert_eq!(collapsed[0].pid, None);
    assert_eq!(collapsed[0].subject, "/opt/typo.so");
    assert_eq!(
        collapsed[0].reason,
        crate::discovery::scan::HINT_NOT_MAPPED_REASON
    );
}

#[test]
fn hint_silent_inventoried_view_does_not_mask_unmatched_hint() {
    // System-scope shape: inventoried is {1, 2, 3} with pid 3 a
    // hint-silent view (kernel thread: Scanned with no hint-miss
    // notes, never evaluated hints), so examining is {1, 2}. A hint
    // missed in every examining view still owes one pid-less scope
    // gap; silence is not a match.
    let examining: BTreeSet<u32> = [1, 2].into_iter().collect();
    let object_paths: BTreeSet<&str> = BTreeSet::new();
    let notes = vec![
        hint_miss_note(1, "/opt/typo.so"),
        hint_miss_note(2, "/opt/typo.so"),
    ];
    let collapsed = collapse_hint_misses(&examining, &object_paths, &notes);
    assert_eq!(collapsed.len(), 1, "silent pid 3 must not mask the miss");
    assert_eq!(collapsed[0].pid, None);
    assert_eq!(collapsed[0].subject, "/opt/typo.so");
    assert_eq!(
        collapsed[0].reason,
        crate::discovery::scan::HINT_NOT_MAPPED_REASON
    );
}

/// A catalog whose three members shape the examining projection:
/// pids 1 and 2 examined hints and missed `subject` in both views;
/// pid 3 is a hint-silent Scanned view (kernel thread shape) with the
/// given flag. No objects: only the miss collapse is under test.
fn examining_catalog(pid3_examined: bool) -> crate::inspect_system::Catalog {
    use crate::inspect_system::{MemberStatus, ProcessRecord};
    let mut catalog = capture_catalog(
        &crate::discovery::identity::PinnedObjects::empty(),
        &[],
        1,
        None,
    );
    let application = || {
        crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        )
    };
    let member = |pid: u32, hints_examined: bool| ProcessRecord {
        application: application(),
        complete_scan: None,
        hints_examined,
        pid,
        status: MemberStatus::Scanned,
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: None,
    };
    catalog.processes = vec![member(1, true), member(2, true), member(3, pid3_examined)];
    catalog.notes = vec![
        hint_miss_note(1, "/opt/typo.so"),
        hint_miss_note(2, "/opt/typo.so"),
    ];
    catalog
}

#[test]
fn silent_unexamined_view_does_not_mask_unmatched_hint() {
    // The projection behind the collapse: examining is {1, 2} (pid 3
    // never evaluated hints), so a hint missed in both examining
    // views still owes one pid-less scope gap.
    let catalog = examining_catalog(false);
    let mut coordinator = coordinator();
    coordinator.project_catalog(&catalog, &BTreeMap::new(), 60);
    coordinator.registry.publish();
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "/opt/typo.so")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "silent pid 3 must not mask the miss: {:?}",
        coordinator.registry.gaps()
    );
    assert_eq!(gaps[0].pid, None);
    assert_eq!(
        gaps[0].reason,
        crate::discovery::scan::HINT_NOT_MAPPED_REASON
    );
}

#[test]
fn silent_examined_view_matches_its_hint() {
    // Healthy twin: pid 3 examined hints and reports no miss, so its
    // silence is a match and no scope gap is owed.
    let catalog = examining_catalog(true);
    let mut coordinator = coordinator();
    coordinator.project_catalog(&catalog, &BTreeMap::new(), 60);
    coordinator.registry.publish();
    assert!(
        coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.subject != "/opt/typo.so"),
        "an examining view's silence is a match: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn hint_matched_by_maps_identity_collapses_to_no_gap() {
    // A hint no deep scan matched but maps identity attributed (a
    // catalog object carries its path) is mapped: drop the miss notes.
    let examining: BTreeSet<u32> = [1].into_iter().collect();
    let object_paths: BTreeSet<&str> = ["/opt/pinned.so"].into_iter().collect();
    let notes = vec![hint_miss_note(1, "/opt/pinned.so")];
    let collapsed = collapse_hint_misses(&examining, &object_paths, &notes);
    assert!(collapsed.is_empty(), "maps-matched hint is mapped");
}

impl ImageGuard for FixtureImages {
    fn check(&mut self, view: &ProcessView, expected: BoundImage) -> ImageCheck {
        assert_eq!(expected, fixture_image(view.pid()).unwrap());
        ImageCheck::Exact
    }
}

pub(super) fn coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

/// N3 wiring twin: the coordinator wires the registry pool to its
/// engine, so retained views park mount-table reads against it.
#[test]
fn coordinator_grants_its_engine_mount_table_parking() {
    let coordinator = coordinator();
    assert!(
        coordinator.engine.mount_park_reserver_for_test(),
        "the coordinator sets the engine's park reserver"
    );
}

/// A poisoned identity lock still yields its summary: the worker died
/// holding it (nothing to wait for), so output recovers the state with
/// no gap instead of refusing.
#[test]
fn identity_snapshot_recovers_a_poisoned_lock_without_a_gap() {
    let mut coordinator = coordinator();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(
        crate::inspect_system::IdentityRunShared::new(
            crate::cli::IdentityBackendSelection::Auto,
            Box::new(crate::inspect_system::LiveIdentityChecks),
        ),
    ));
    let poisoned = std::sync::Arc::clone(&shared);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = poisoned.lock().unwrap();
        panic!("poison the identity lock");
    }));
    let snapshot = coordinator.snapshot_identity_summary(&shared);
    assert!(
        snapshot.is_some_and(|summary| matches!(
            summary.backend,
            crate::inspect_system::IdentityBackend::Userspace
        )),
        "the recovered state still snapshots"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .is_empty(),
        "no gap when the summary recovered"
    );
}

/// The retained decoder snapshot defaults to unknown; each note
/// overwrites, so the tails always read the last released lane.
#[test]
fn joint_decoder_diagnosis_defaults_to_unknown_until_noted() {
    let mut coordinator = coordinator();
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        None,
        "no release yet means unknown"
    );
    coordinator.note_joint_decoder_malformed(Some(0));
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(0),
        "a healthy zero retains exactly"
    );
    coordinator.note_joint_decoder_malformed(Some(3));
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(3),
        "a later release overwrites the earlier lane"
    );
    coordinator.note_joint_decoder_malformed(None);
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        None,
        "a drain-less release honestly clears back to unknown"
    );
}

/// The run's `--key-sizes` request reaches the Joint key-use
/// reducer: off-mode lengths drop with `size_inference_off`,
/// never silently and never as absent evidence.
#[test]
fn key_sizes_request_reaches_joint_keyuse_reducer() {
    let mut coordinator = coordinator();
    assert!(coordinator.registry().keyuse_for_test().key_sizes_enabled());
    coordinator.set_key_sizes_requested(false);
    assert!(
        !coordinator.registry().keyuse_for_test().key_sizes_enabled(),
        "off-mode reaches the reducer"
    );
    coordinator.set_key_sizes_requested(true);
    assert!(coordinator.registry().keyuse_for_test().key_sizes_enabled());
}

/// The sizes-unavailable latch reaches the Joint key-use
/// reducer: admission stops and the unavailable reason governs.
#[test]
fn key_sizes_unavailable_reaches_joint_keyuse_reducer() {
    let mut coordinator = coordinator();
    coordinator.set_key_sizes_requested(true);
    coordinator.note_key_sizes_unavailable();
    assert!(
        !coordinator.registry().keyuse_for_test().key_sizes_enabled(),
        "unavailable stops admission like off-mode"
    );
    assert!(
        coordinator
            .registry()
            .keyuse_for_test()
            .key_sizes_unavailable(),
        "the unavailable latch reaches the reducer"
    );
}

#[test]
fn coordinator_memory_snapshot_carries_owned_rows() {
    let mut coordinator = coordinator();
    // The baseline is gated on diagnostics (Minor 1): the test
    // process runs without `-v`, so construction leaves it None.
    // Set it explicitly to pin the wire shape with a baseline
    // present (the gating itself is pinned by the helper twin in
    // `memory_counters`).
    coordinator.memory_line.memory_baseline_rss_kb = crate::memory_counters::baseline_rss_if_diagnostics(true);
    assert!(coordinator.memory_line.memory_baseline_rss_kb.is_some());
    // One adapter admission with the live test process moves R1.
    let pid = std::process::id();
    coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 10)
        .unwrap();
    let snapshot = coordinator.memory_snapshot(61);
    let line = snapshot.format_line();
    // The wire shape pins the assembly: command, owned rows
    // present, unowned rows N/A. Rows are compact `[len, bytes]`
    // tuples (item 4: the object form exceeds the 4096-byte
    // pipe atomic-write limit at budget caps).
    let json = line
        .strip_prefix(crate::memory_counters::MEMORY_LINE_PREFIX)
        .expect("memory prefix");
    let value: serde_json::Value = serde_json::from_str(json).expect("valid json");
    assert_eq!(value["command"], "inventory");
    assert_eq!(value["elapsed_secs"], 61);
    assert_eq!(value["r1_adapter_callers"][0], 1);
    assert_eq!(value["r1_adapter_incarnations"][0], 1);
    assert_eq!(value["r1_adapter_live_by_pid"][0], 1);
    // The admission has not published: the R2 tables are present
    // but empty (R2 movement is pinned in the registry tests).
    assert_eq!(value["r2_registry_callers"][0], 0);
    assert!(value["r6"]["losses"][0].is_number());
    assert!(value["r2_modules_by_key"][0].is_number());
    assert!(value["r2_gap_index"][0].is_number());
    assert!(value["r3_edge_detached"][0].is_number());
    assert!(value["r3_mech_pool_used_bytes"].is_number());
    assert!(value["r4_model_sessions"][0].is_number());
    assert!(value["r4_domains"][0].is_number());
    assert!(value["r4_instances"][0].is_number());
    assert!(value["r4_deferred_pending"][0].is_number());
    assert!(value["r4_deferred_detached"][0].is_number());
    assert!(value["r4_deferred_releases"][0].is_number());
    assert!(value["r4_recently_pruned"][0].is_number());
    assert!(value["r4_gaps"][0].is_number());
    assert!(value["r6"]["selection_inventory"][0].is_number());
    assert!(value["r6"]["selection_surfaces"][0].is_number());
    assert!(value["r6"]["manifest_selection_ordinals"][0].is_number());
    assert!(value["r6"]["selections"][0].is_number());
    assert!(value["r6"]["standard_exports"][0].is_number());
    assert!(value["floor_discovery_baseline_kb"].is_number());
    assert!(value["r5_seal_value_bytes"].is_null());
    assert!(value["r7_param_combos"].is_null());
    assert!(value["r7_by_module"].is_null());
    assert!(value["r9_tasks"].is_null());
    assert!(value["r11_caller_reasons_outer"].is_null());
    assert_eq!(value["r11_overflowed"], false);
    assert_eq!(value["r11_folded_lines"], 0);
    assert_eq!(value["r11_folded_rows"], 0);
    // And the typed twin parses it back identically.
    let parsed = crate::memory_counters::MemorySnapshot::parse_line(&line).expect("line parses");
    assert_eq!(parsed, snapshot);
}

/// Two-view retirement population behind the coordinator's Engine for
/// the graph-pool twins: the retiring view owns one absorbed pin and
/// one reconciled module, while only the retained module feeds the
/// plan — so the retiring view removes no slots and its graph closes
/// without a native carrier. The T4 seed leaves one retirement intent
/// plus one leader-exit assessment, as a reaped exit would; the view
/// stays live, so Intake disposes the intent as unproven while the
/// pre-seeded pending retirement drives the Selection copy. Returns
/// the coordinator, the retiring view, and the shared pin file (kept
/// alive for the absorbed pins' paths).
fn collected_graph_pool_engine() -> (
    InventoryCoordinator<OsProcessSource>,
    crate::process::ProcessViewId,
    tempfile::NamedTempFile,
) {
    use crate::discovery::identity::test_fixture;
    use crate::discovery::identity::{PinnedObjects, reconcile_scanned_modules};
    use crate::process::{ProcessView, ProcessViewId};
    use scopekit_procfs::maps::{Device, ObjectKey};

    let mut coordinator = coordinator();
    let view = ProcessViewId::for_test(coordinator.engine.view_table.ids.next());
    let retained = ProcessViewId::for_test(coordinator.engine.view_table.ids.next() + 1);
    coordinator.engine.view_table.ids.set_next(coordinator.engine.view_table.ids.next() + 2);
    let shared_file = tempfile::NamedTempFile::new().expect("a shared pin file");
    std::fs::write(shared_file.path(), vec![0x7fu8; 8192]).expect("pin bytes");
    let shared_path = shared_file.path().to_path_buf();
    let shared_path_text = shared_path.to_str().expect("a utf-8 pin path").to_string();
    let mut pins = PinnedObjects::empty();
    let mut keys = Vec::new();
    for (slot, id) in [(0u64, view), (1, retained)] {
        let key = ObjectKey {
            device: Device {
                major: 8,
                minor: slot,
            },
            inode: 1000 + slot,
        };
        let absorbed = pins.absorb(test_fixture::real_scan_pin(
            &shared_path,
            Some(key),
            slot,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ));
        assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        // Production scan pins file ownership with the entry; the
        // twin rows below re-bind through it.
        test_fixture::record_scan_ownership(&mut pins, id, key, &shared_path_text);
        keys.push((key, id));
    }
    let scanned: Vec<crate::discovery::scan::ScannedModule> = keys
        .iter()
        .map(|(key, id)| {
            let mut module = test_fixture::module(*key);
            module.view = *id;
            module.path.clone_from(&shared_path_text);
            module.tables[0].entries[0]
                .object_path
                .clone_from(&shared_path_text);
            module
        })
        .collect();
    let (reconciled, _collapsed, lost) = reconcile_scanned_modules(&scanned, &mut pins);
    assert!(lost.is_empty(), "both twin rows reconcile");
    assert_eq!(reconciled.len(), 2);
    // Only the retained module feeds the plan: the retiring view owns
    // pins but no slots, so its graph closes without native work.
    let retained_module = reconciled
        .iter()
        .find(|module| module.scanned.view == retained)
        .expect("the retained module reconciled")
        .clone();
    coordinator.engine.publish.pinned = pins;
    coordinator.engine.publish.modules = reconciled;
    coordinator.engine.publish.plan =
        crate::plan::build_from_reconciled_modules(std::slice::from_ref(&retained_module));
    coordinator.engine.bind_plan_module_ids_for_test();
    // A plain engine behind the coordinator transport: the overwritten
    // Detailed plan must not meet the inventory constructor's state.
    coordinator.engine.inventory = None;
    coordinator
        .engine
        .view_table.views
        .push(ProcessView::open(view, std::process::id()).expect("a live process view"));
    coordinator.seed_collected_finish_work_for_test(view);
    assert!(coordinator.engine.retire.pending_retirements.insert(view));
    (coordinator, view, shared_file)
}

/// Empty discovery drain at Q for the fixture transport: no records,
/// nothing staged, so transport is at Q on the first credit and the
/// Finish exercises only Engine work.
struct CollectedFinishTransport {
    producers: crate::attach::SessionDrainProducers,
    observer: crate::attach::CollectedFinishQObserverForTest,
    staged: crate::attach::DiscoveryStage,
    q: crate::attach::CollectedFinishQ,
}

fn collected_finish_transport_at_q() -> CollectedFinishTransport {
    use crate::attach::capture::NativeDomainId;
    use crate::events::{EventDrain, EventsDomain, ScriptedRecords};

    let events = EventsDomain::test_standin(0x51);
    let producers = crate::attach::SessionDrainProducers::test_pair(
        NativeDomainId::try_mint().expect("a native test domain"),
        events.clone(),
    );
    let observer = crate::attach::CollectedFinishQObserverForTest::with_discovery_bytes(
        &producers,
        Vec::<Vec<u8>>::new(),
    );
    let drain = EventDrain::over_domain(ScriptedRecords::records(Vec::<Vec<u8>>::new(), 0), events);
    observer.request_stop();
    let q = observer
        .observe(&producers, None, &drain)
        .expect("Q observation reads the original rings")
        .expect("STOP with no records mints Q");
    CollectedFinishTransport {
        producers,
        observer,
        staged: crate::attach::DiscoveryStage::default(),
        q,
    }
}

#[test]
fn collected_graph_charges_dedicated_pool_not_registry() {
    let (mut coordinator, view, _shared) = collected_graph_pool_engine();
    let mut transport = collected_finish_transport_at_q();
    let registry_before = coordinator.registry().semantic_resource_snapshot();
    let pool_baseline = coordinator
        .engine
        .graph.collected_graph_pool
        .snapshot()
        .charged_bytes;
    let mut drained = false;
    let mut failed = false;
    for _ in 0..600 {
        let outcome = coordinator
            .service_collected_finish_discovery(
                &transport.q,
                &transport.producers,
                transport.observer.discovery_drain_mut(),
                &mut transport.staged,
                1,
            )
            .expect("the fixture transport serves the seeded work");
        failed = outcome.failed;
        if !outcome.backlog {
            drained = true;
            break;
        }
    }
    assert!(drained, "one graph drains through the fixture transport");
    assert!(!failed, "the lane does not fail");
    assert_eq!(coordinator.engine.graph.collected_graphs_created, 1);
    assert!(coordinator.engine.retire.pending_retirements.is_empty());
    assert!(coordinator.engine.collected_graph_refused().is_none());
    assert_eq!(coordinator.engine.graph.collected_graph_reclaim_forgotten, 0);
    assert!(
        coordinator
            .engine
            .view_table.views
            .iter()
            .any(|owner| owner.id() == view),
        "the unproven live view stays"
    );
    assert!(
        coordinator.engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery lifecycle"
                && skip.reason.starts_with("1 retirements not proven")
        }),
        "the live intent disposes as unproven"
    );
    assert_eq!(
        coordinator.registry().semantic_resource_snapshot(),
        registry_before,
        "the graph charges no registry byte"
    );
    assert!(
        coordinator
            .engine
            .graph.collected_graph_pool
            .snapshot()
            .peak_charged_bytes
            > pool_baseline,
        "the graph pool paid the copy"
    );
}

#[test]
fn collected_graph_pool_refusal_fails_lane_without_registry_refusal() {
    let (mut coordinator, _view, _shared) = collected_graph_pool_engine();
    let mut transport = collected_finish_transport_at_q();
    let registry_before = coordinator.registry().semantic_resource_snapshot();
    // The graph pool pays nothing beyond its baseline, so the
    // barrier's box reservation refuses before any graph work.
    let pool_baseline = coordinator
        .engine
        .graph.collected_graph_pool
        .snapshot()
        .charged_bytes;
    coordinator
        .engine
        .graph.collected_graph_pool
        .reference_set_limit(pool_baseline);
    let mut refused = false;
    let mut failed = false;
    for _ in 0..64 {
        let outcome = coordinator
            .service_collected_finish_discovery(
                &transport.q,
                &transport.producers,
                transport.observer.discovery_drain_mut(),
                &mut transport.staged,
                1,
            )
            .expect("a refused graph stays contained");
        failed = outcome.failed;
        if coordinator.engine.collected_graph_refused().is_some() {
            refused = true;
            break;
        }
    }
    assert!(refused, "the box refuses against the baseline limit");
    assert_eq!(
        coordinator.engine.collected_graph_refused(),
        Some("terminal graph refused before native mutation")
    );
    assert_eq!(coordinator.engine.graph.collected_graphs_created, 0);
    assert!(coordinator.engine.graph.collected_graph.is_none());
    assert!(failed, "the lane reports the refusal");
    assert!(
        coordinator.engine.graph.collected_graph_pool.snapshot().refused >= 1,
        "the graph pool counts the refusal"
    );
    assert_eq!(
        coordinator.registry().semantic_resource_snapshot(),
        registry_before,
        "no registry byte moves on a graph-pool refusal"
    );
}

/// The source holds real OS custody but refuses to share it with a first
/// Detailed owner. Known H0 custody must remain independently reusable.
struct RefusingSharedCustodySource {
    attempted: std::rc::Rc<Cell<usize>>,
}

impl ProcessSource for RefusingSharedCustodySource {
    type Pin = crate::process::PidPin;

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        OsProcessSource.open(pid)
    }
    fn life(&self, pin: &Self::Pin) -> crate::process::Life { crate::process::Life::for_test({
        OsProcessSource.proven_running(pin)
    }) }
    fn start_time(&self, pid: u32) -> Option<u64> {
        OsProcessSource.start_time(pid)
    }
    fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
        OsProcessSource.exe_identity(pid)
    }
    fn gone(&self, pid: u32) -> bool {
        OsProcessSource.gone(pid)
    }
    fn proven_exited(&self, pid: u32) -> bool {
        OsProcessSource.proven_exited(pid)
    }
    fn leader_proven_live(&self, pid: u32, pin: &Self::Pin) -> bool {
        OsProcessSource.leader_proven_live(pid, pin)
    }
    fn shared_semantic_custody(
        &self,
        _pin: &Arc<Self::Pin>,
    ) -> Option<Arc<crate::process::PidPin>> {
        self.attempted.set(self.attempted.get() + 1);
        None
    }
    fn semantic_custody_ref<'pin>(
        &self,
        pin: &'pin Self::Pin,
    ) -> Option<&'pin crate::process::PidPin> {
        Some(pin)
    }
}

#[test]
fn known_semantic_custody_survives_shared_source_refusal_but_first_admission_does_not() {
    let pid = std::process::id();
    let attempted = std::rc::Rc::new(Cell::new(0));
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        RefusingSharedCustodySource {
            attempted: attempted.clone(),
        },
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 1)
        .unwrap();
    let domain = NativeDomainId::mint();

    assert!(
        coordinator
            .prepare_legacy_semantic_candidate(caller, domain)
            .is_none(),
        "first owner admission requires actual shared original custody"
    );
    assert_eq!(attempted.get(), 1);

    let original = Arc::new(
        coordinator
            .adapter
            .live_pin(pid)
            .unwrap()
            .1
            .try_clone()
            .unwrap(),
    );
    coordinator
        .semantic_bindings
        .insert_for_test(semantics::SemanticCallerBinding::scripted(
            caller,
            ModuleKey::Unidentified {
                path: "/clone-refusal/provider.so".into(),
            },
            domain,
            ImageIdentity {
                task_cookie: 7,
                exec_id: 0,
            },
            original.clone(),
        ))
        .unwrap();
    let candidate = coordinator
        .prepare_legacy_semantic_candidate(caller, domain)
        .expect("known original owner custody must not need a second pidfd");
    assert!(Arc::ptr_eq(&candidate.pin(), &original));
    assert_eq!(
        attempted.get(),
        1,
        "known custody must skip another custody acquisition"
    );
}

/// Heap-built cgroup-scope coordinator over `dir` (H6 slice 2
/// oracles): coverage begins here, like `cgroup_os_scene`.
fn boxed_cgroup_coordinator(
    dir: &std::path::Path,
    providers: Vec<PathBuf>,
) -> Box<InventoryCoordinator<OsProcessSource>> {
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(dir).unwrap(),
        HookRegistry::builtin(),
        providers,
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    Box::new(coordinator)
}

/// Heap-built PID-scope coordinator (H6 slice 2 oracles): see
/// `NativeScene::boxed` for why multi-scene oracles box.
fn boxed_os_coordinator(pid: u32) -> Box<InventoryCoordinator<OsProcessSource>> {
    Box::new(
        InventoryCoordinator::new(
            Scope::Pid(pid),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap(),
    )
}

#[test]
fn inventory_selected_budget_reaches_plan_and_attach_set() {
    for n in [1, 4097, 6531, 8192] {
        let budget = crate::capacity::inventory_endpoint_budget(Some(n)).unwrap();
        let selected = InventoryCoordinator::new_with_budget(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
            budget,
        )
        .unwrap();
        assert_eq!(selected.attach_set().budget(), budget);
        assert_eq!(
            selected.engine.plan().admission_policy(),
            crate::plan::AdmissionPolicy::Inventory(budget)
        );
    }
    let default = coordinator();
    let budget = crate::capacity::inventory_endpoint_budget(None).unwrap();
    assert_eq!(default.attach_set().budget(), budget);
    assert_eq!(
        default.engine.plan().admission_policy(),
        crate::plan::AdmissionPolicy::Inventory(budget)
    );
}

#[test]
fn set_prearm_pinning_records_combined_budget_usage() {
    // Packet 6.13 round-3 (re-audit finding 3): retaining pre-arm pins
    // records their real object/byte usage for the manifest-side
    // charge — in production setter order and reversed.
    let dir = tempfile::tempdir().unwrap();
    for prearm_first in [false, true] {
        let a = dir.path().join(format!("prearm-{prearm_first}-a.so"));
        let b = dir.path().join(format!("prearm-{prearm_first}-b.so"));
        std::fs::copy("/bin/sh", &a).unwrap();
        std::fs::copy("/bin/sh", &b).unwrap();
        let proved = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
            &[a, b],
            &[],
            None,
            0,
            0,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .expect("two real pre-arm proven objects");
        assert_eq!(proved.proved.len(), 2);
        let mut coordinator = InventoryCoordinator::new_with_budget(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
            crate::capacity::inventory_endpoint_budget(None).unwrap(),
        )
        .unwrap();
        assert_eq!(coordinator.prearm_prior(), (0, 0));
        if prearm_first {
            coordinator.set_prearm_pinning(proved);
            coordinator.set_manifests(Vec::new());
        } else {
            coordinator.set_manifests(Vec::new());
            coordinator.set_prearm_pinning(proved);
        }
        let usage = (
            coordinator
                .prearm_watch.prearm
                .as_ref()
                .expect("pre-arm retained")
                .pins
                .pinned()
                .count(),
            coordinator
                .prearm_watch.prearm
                .as_ref()
                .expect("pre-arm retained")
                .pins
                .pinned_object_bytes(),
        );
        assert_eq!(usage.0, 2);
        assert_eq!(coordinator.prearm_prior(), usage);
        assert_eq!(
            coordinator.semantic_prearm_prior(),
            usage,
            "the semantic reader charges the same retained usage"
        );
    }
}

/// Pre-arm activation fixture: a real provider .so exporting two
/// standard-name functions (proved) and defining one standard-name data
/// word (no export under ruling A: in neither list, never attached).
pub(super) fn prearm_provider_with_proved_exports(d: &std::path::Path, name: &str) -> PathBuf {
    let src = d.join(format!("{name}.c"));
    std::fs::write(
        &src,
        "unsigned long C_Initialize(void *p){(void)p;return 0;}\n\
             unsigned long C_GetFunctionList(void *l){(void)l;return 0;}\n\
             unsigned long C_Finalize = 1;\n",
    )
    .unwrap();
    let so = d.join(format!("{name}.so"));
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    so
}
