
/// An NSS-shaped gcc fixture: `C_GetFunctionList` tail-calls
/// `NSC_GetFunctionList`, the static v2.40 table's ordinal 0 points to
/// `NSC_GetFunctionList`, and a `"PKCS 11"` interface triple names the
/// table (the standard name, so the triple decodes `exact_standard`).
fn loaded_twin_provider() -> (
    LoadedSeedProvider,
    ProcessView,
    ScannedModule,
    PinnedObjects,
) {
    let dir = tempfile::tempdir().unwrap();
    let library = dir.path().join("twin-provider.so");
    let source = dir.path().join("twin-provider.c");
    let runner_source = dir.path().join("twin-runner.c");
    let runner = dir.path().join("twin-runner");
    std::fs::write(
        &source,
        r#"
#include <stddef.h>
int NSC_GetFunctionList(void **out);
static struct {
    unsigned char version[2];
    void *functions[68];
} twin_table __attribute__((used)) = {
    {2,40}, {[0] = (void *)NSC_GetFunctionList}
};
static struct {
    const char *name;
    void *table;
    unsigned long flags;
} twin_interface __attribute__((used)) = {"PKCS 11", &twin_table, 0};
__attribute__((visibility("default"), noinline))
int NSC_GetFunctionList(void **out) {
    if (out != NULL) *out = &twin_table;
    return 0;
}
__attribute__((visibility("default"), noinline))
int C_GetFunctionList(void **out) {
    return NSC_GetFunctionList(out);
}
__attribute__((visibility("default"), noinline))
int C_GetInterfaceList(void *out, unsigned long *count) {
    if (out != NULL) *(void **)out = NULL;
    if (count != NULL) *count = 0;
    return 0;
}
__attribute__((visibility("default"), noinline))
int C_GetInterface(const char *name, void *version, void **out, unsigned long flags) {
    (void)name;
    (void)version;
    (void)flags;
    if (out != NULL) *out = &twin_interface;
    return 0;
}
"#,
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        &runner_source,
        r#"
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 2;
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) return 3;
    if (argc == 3) {
        FILE *ready = fopen(argv[2], "w");
        if (ready == NULL) return 4;
        if (fputs("READY\n", ready) < 0 || fclose(ready) != 0) return 4;
    }
    for (;;) pause();
    dlclose(handle);
    return 0;
}
"#,
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .arg("-o")
            .arg(&runner)
            .arg(&runner_source)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let child = std::process::Command::new(&runner)
        .arg(&library)
        .die_with_parent()
        .spawn()
        .unwrap();
    let fixture = LoadedSeedProvider {
        child,
        peers: Vec::new(),
        _dir: dir,
    };
    let view = ProcessView::open(ProcessViewId::for_test(0), fixture.child.id()).unwrap();
    let mut mapped = None;
    for _ in 0..200 {
        let maps =
            parse_maps(&std::fs::read(format!("/proc/{}/maps", fixture.child.id())).unwrap())
                .unwrap();
        let map_index = MapIndex::new(&maps).expect("the loaded child maps snapshot is valid");
        mapped = maps
            .iter()
            .find_map(|mapping| match map_index.resolve(mapping.start) {
                Resolved::File {
                    path: MappedPath::Usable(path),
                    ..
                } if path == library => Some((mapping.clone(), path)),
                _ => None,
            });
        if mapped.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let (mapping, mapped_path) = mapped.expect("the loaded twin provider is mapped");
    let mut exec_mapped = false;
    for _ in 0..500 {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", fixture.child.id())).unwrap();
        if maps_have_executable_image(&maps, &library) {
            exec_mapped = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(exec_mapped, "the loaded twin provider is executable-mapped");
    let module = mapped_object(&view, &mapping, &mapped_path);
    let pins = pin_test_module(&view, &module);
    (fixture, view, module, pins)
}

/// Scenario twin: the NSS trampoline's paired function-list returns —
/// `C_GetFunctionList` tail-calling `NSC_GetFunctionList`, both returning
/// the same table — dispatched through production dispatch. Pending
/// before the returns, published after.
#[test]
fn nss_trampoline_twin_pending_until_paired_returns_dispatched() {
    let (fixture, view, mut module, pins) = loaded_twin_provider();
    let pid = view.pid();
    module.exports = vec![
        "C_GetFunctionList".into(),
        "NSC_GetFunctionList".into(),
        "C_GetInterfaceList".into(),
        "C_GetInterface".into(),
    ];
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    let candidate = engine
        .live_candidate(pins, vec![module], Vec::new())
        .unwrap();
    let mut session = ScriptedSession::default();
    session.dynamic_attach_reports_added = true;
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    engine
        .arm_loader_or_partial(
            0,
            &mut session,
            &mut additions_allowed,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(additions_allowed);
    engine.attach_initial_exports(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    // Function-list returns travel `process_export_record` (attributed by
    // pid and symbol through the retained view), never the selection
    // bindings, which are the interface path's only.
    let hooks = HookRegistry::builtin();
    let c_id = hooks.id("C_GetFunctionList").unwrap();
    let nsc_id = hooks.id("NSC_GetFunctionList").unwrap();
    // Seed via a production RT_ADD scan plus drain, as in the E-setup:
    // the route and the export attach place no seed by themselves.
    session.counters.loader_hits = 2;
    let context = engine.loader_registry.ids_for_view(ProcessViewId::for_test(0))[0];
    let spec = engine
        .loader_registry
        .context(context)
        .unwrap()
        .spec
        .clone();
    let loader_mapping = spec.mapping.as_ref().unwrap();
    let mut scan = loader_record_for(context, pid);
    scan.table_ptr = loader_mapping.start + (spec.hook.file_offset - loader_mapping.file_offset);
    scan.hook_ts_ns = engine.view_table.views[0].admitted_ns();
    engine.update_counter_snapshot(&session).unwrap();
    scan.announced_count = 1;
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record: scan,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(
        engine.publish.plan.provisional_objects().count(),
        1,
        "the binding scan seeds the twin provider"
    );
    let mut consistent = scan;
    consistent.announced_count = 0;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(consistent)))].into();
    engine.frame.frame_work_budget_ns = u64::MAX;
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(
        engine.loader.pending_loader_scans.is_empty(),
        "the drain retires the deferred scan"
    );
    assert!(
        engine.owned_publication_pending(pid),
        "the seed is pending before the paired returns"
    );
    let provider = engine.publish.pinned.summary(engine.publish.modules[0].object).unwrap();
    let file = engine.publish.pinned.file_for(engine.publish.modules[0].object).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let table_offset = snapshot
        .defined_symbol("twin_table")
        .unwrap()
        .unwrap()
        .file_offset;
    let nsc_offset = snapshot
        .defined_symbol("NSC_GetFunctionList")
        .unwrap()
        .unwrap()
        .file_offset;
    let maps = parse_maps(&std::fs::read(format!("/proc/{}/maps", pid)).unwrap()).unwrap();
    let slide = |offset: u64| {
        let mapping = maps
            .iter()
            .find(|mapping| {
                ObjectKey::of(mapping) == provider.key
                    && offset
                        .checked_sub(mapping.file_offset)
                        .is_some_and(|delta| delta < mapping.end - mapping.start)
            })
            .unwrap();
        mapping.start + offset - mapping.file_offset
    };
    let table_address = slide(table_offset);
    let nsc_address = slide(nsc_offset);
    // The trampoline double return: both getters return the same table.
    for symbol_id in [c_id, nsc_id] {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
        record.symbol_id = symbol_id;
        record.pid_tgid = u64::from(pid) << 32;
        record.table_ptr = table_address;
        record.version_major = 2;
        record.version_minor = 40;
        record.pointers_attempted = 68;
        record.completed_prefix = 68;
        record.usable_n = 68;
        record.pointers[0] = nsc_address;
        assert!(
            valid_discovery_record(&record),
            "the paired return carries a real address"
        );
        let outcome = engine
            .dispatch_discovery_record(
                QueuedDiscoveryRecord {
                    record,
                    terminal_owner: None,
                    terminal_exports: Vec::new(),
                },
                &mut session,
                &mut true,
                &mut PendingViewRetirements::new(),
                &mut BTreeSet::new(),
                &mut Vec::new(),
            )
            .unwrap();
        assert_eq!(outcome, DiscoveryRecordOutcome::applied(true, true));
    }
    let published = engine
        .publish.modules
        .iter()
        .find_map(|module| {
            module
                .scanned
                .tables
                .iter()
                .position(|table| table.address == table_address && table.live_return)
                .map(|index| (&module.scanned, index))
        })
        .expect("the paired returns publish the table live");
    assert_eq!(published.0.tables[published.1].version, (2, 40));
    assert_eq!(
        published.0.tables[published.1].entries[0].file_offset, nsc_offset,
        "ordinal 0 points to NSC_GetFunctionList"
    );
    let linked = published
        .0
        .interfaces
        .iter()
        .find(|interface| {
            interface.table == Some(published.1) && interface.name_class == "exact_standard"
        })
        .expect("the PKCS 11 triple links the published table through production decode");
    assert_eq!(linked.name_lossy.as_deref(), Some("PKCS 11"));
    assert_eq!(linked.name_private.as_deref(), Some(b"PKCS 11".as_slice()));
    assert_eq!(linked.flags, 0);
    assert!(
        !table_has_only_opaque_interfaces(published.1, &published.0.interfaces),
        "the linked table is not opaque-only"
    );
    assert!(
        !engine.owned_publication_pending(pid),
        "the paired returns end the pending state"
    );
    drop(fixture);
}
fn attached_selection_route() -> (
    LoadedSeedProvider,
    Engine,
    ScriptedSession,
    SelectionBindingFact,
) {
    let (fixture, mut engine, mut session) = initial_export_route();
    session.dynamic_attach_reports_added = true;
    engine.attach_initial_exports(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    let binding = *engine.selection.selection_bindings.values().next().unwrap();
    (fixture, engine, session, binding)
}
/// v0.7.2 metrics disclosure: gap-bearing engines for the metrics
/// scope-row tests — a plain system engine with three descendant
/// gaps, an owned-run cgroup twin with the same gap count, and a
/// quiet system twin with none. The gaps are set directly (the live
/// ledger paths that count them are pinned by their own tests); the
/// row tests own the projection from gaps to disclosure.
pub(crate) fn metrics_scope_gap_engines() -> (Engine, Engine, Engine) {
    let mut gapped = Engine::empty();
    gapped.inputs.scope = Scope::System;
    gapped.unseen.note_end_without_time();
    gapped.unseen.note_end_without_time();
    gapped.cgroup.read_late = 1;
    let mut owned = Engine::empty();
    owned.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    owned.owned_run.owned_run_pid = Some(4242);
    owned.unseen.note_end_without_time();
    owned.unseen.note_end_without_time();
    owned.cgroup.read_late = 1;
    let mut quiet = Engine::empty();
    quiet.inputs.scope = Scope::System;
    (gapped, owned, quiet)
}
/// The all-admitted twin: two descendant gaps, both admitted (and
/// scanned) mid-run. No short-lived mapper went unobserved, so the
/// metrics scope row owes nothing, while the verdict still gates on
/// the gaps (pre-admission life is unobserved).
pub(crate) fn metrics_scope_all_admitted_engine() -> Engine {
    let mut admitted = Engine::empty();
    admitted.inputs.scope = Scope::System;
    admitted.cgroup.read_late = 2;
    admitted
}

pub(crate) fn selection_output_engines() -> (Engine, Engine) {
    let (_fixture, mut clean, _session, binding) = attached_selection_route();
    clean
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .coverage = SelectionCoverageState::OwnedClosed(NonZeroU64::new(1).unwrap());
    let (_fixture, mut truncated, _session, binding) = attached_selection_route();
    for flags in 0..=MAX_LIVE_SELECTION_TUPLES {
        truncated.publish.capture_facts.record_selection(
            LiveSelectionTuple {
                module: binding.provider,
                request: SelectionRequest {
                    name: SelectionNameClass::Null,
                    version: SelectionVersionClass::Null,
                    flags: flags as u64,
                },
                rv: 1,
                result: None,
                inventory_matches: vec![],
                authority: SelectionAuthority::None,
                count: 1,
            },
            false,
        );
    }
    (clean, truncated)
}
fn selection_only_table(
    engine: &Engine,
    binding: SelectionBindingFact,
    table_file_offset: u64,
    entries: &[(&'static str, u64)],
    null_entries: Vec<&'static str>,
) -> ScannedTable {
    let summary = engine.publish.pinned.summary(binding.object).unwrap();
    let path = engine
        .publish.modules
        .iter()
        .find(|module| module.object == binding.object)
        .unwrap()
        .scanned
        .path
        .clone();
    ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: entries
            .iter()
            .map(|(name, file_offset)| ScannedEntry {
                name,
                object: summary.key,
                object_path: path.clone(),
                file_offset: *file_offset,
            })
            .collect(),
        null_entries,
        unpinned: Vec::new(),
        address: 0,
        file_offset: Some(table_file_offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }
}
fn manifest_selection_evidence(
    version: Version,
    resolved: &[(&str, u64)],
) -> p11scope_manifest::manifest::SelectionEvidence {
    use p11scope_manifest::manifest::{
        SelectionAcquisition, SelectionAuthority, SelectionEvidence, SelectionNameClass,
        SelectionQuery, SelectionRequest, SelectionTable, SelectionVersionClass,
    };

    let functions = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .chain(
            (version.minor == 2)
                .then_some(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
                .into_iter()
                .flatten(),
        )
        .map(|field| FunctionRecord {
            name: field.name.into(),
            resolution: resolved
                .iter()
                .find(|(name, _)| *name == field.name)
                .map_or(Resolution::NullPointer, |(_, file_offset)| {
                    Resolution::Resolved {
                        object: 0,
                        file_offset: *file_offset,
                    }
                }),
        })
        .collect();
    let mut queries = Vec::new();
    for selector in 0..5 {
        for flags in 0..=1 {
            let (name, result_version) = match selector {
                0 => (SelectionNameClass::Null, SelectionVersionClass::Null),
                1 => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::Null,
                ),
                2 => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::V3_0,
                ),
                3 => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::V3_1,
                ),
                _ => (
                    SelectionNameClass::ExactStandard,
                    SelectionVersionClass::V3_2,
                ),
            };
            let request = SelectionRequest {
                name,
                version: result_version,
                flags,
            };
            queries.push(
                if selector == version.minor.saturating_add(2) && flags == 0 {
                    SelectionQuery {
                        selector,
                        request,
                        rv: 0,
                        result: Some(request),
                        inventory_matches: Vec::new(),
                        selection_table: Some(0),
                        authority: SelectionAuthority::SelectionCountOnly,
                        helper_failure: None,
                    }
                } else {
                    SelectionQuery {
                        selector,
                        request,
                        rv: 1,
                        result: None,
                        inventory_matches: Vec::new(),
                        selection_table: None,
                        authority: SelectionAuthority::None,
                        helper_failure: None,
                    }
                },
            );
        }
    }
    SelectionEvidence {
        acquisition: SelectionAcquisition::Queried,
        queries,
        tables: vec![SelectionTable {
            id: 0,
            version,
            walk: WalkOutcome::Full,
            functions,
            semantic_authorized: false,
        }],
        selection_truncated: false,
    }
}
fn evidence_verdict(
    plan: &plan::AttachPlan,
    pinned: &PinnedObjects,
    counters: &DiscoveryCounters,
) -> render::Evidence {
    let mut evidence = render::Evidence {
        table_entries: plan.entries_seen,
        slots: plan.slots.len(),
        active_slots: plan.active_slot_count(),
        attached_probes: 0,
        attach_failures: Vec::new(),
        kept_hooks: vec![],
        aliased: plan
            .slots
            .iter()
            .filter(|slot| slot.aliased)
            .map(|slot| slot.names.clone())
            .collect(),
        skipped: plan
            .skipped
            .iter()
            .map(render::capture_skipped_out)
            .collect(),
        discovery_retry_classes: BTreeMap::new(),
        pin_omission_notes: vec![],
        child_programs_not_included: None,
        calls_behind_doubts: None,
        calls_before_hooks: None,
        semantic_unverified_slots: plan
            .slots
            .iter()
            .filter(|slot| !slot.semantic_authorized)
            .count(),
        in_flight_at_end: 0,
        surfaces: plan.surfaces.clone(),
        vendor_interfaces: plan.vendor_interfaces,
        interface_list: plan.interface_list.clone(),
        event_loss: 0,
        coverage_retired_slots: 0,
        start_insert_failures: 0,
        unmatched_returns: 0,
        rv_update_failures: 0,
        abi_refusals: 0,
        nest_suppressed: 0,
        nest_untracked: 0,
        cgroup_scope_failures: 0,
        semantic_capture_failures: 0,
        unregistered_mechanisms: 0,
        unpublished_mechanisms: 0,
        template_tail_failures: 0,
        process_tracking_fallbacks: 0,
        process_tracking_failures: 0,
        process_tracking_evictions: 0,
        state_reconciliations: 0,
        session_cancel_ambiguities: 0,
        session_cancel_unknown_flags: 0,
        operation_state_imports: 0,
        auth_state_ambiguities: 0,
        async_target_failures: 0,
        async_orphans: 0,
        async_duplicates: 0,
        async_evictions: 0,
        fork_state_ambiguities: 0,
        semantic_key_budget: crate::semantics::MAX_STATE_KEYS,
        semantic_state_drops: 0,
        mechanism_id_overflow: 0,
        unregistered_standard_layout_mechanisms: 0,
        standard_layout_slots: 0,
        standard_layout_evidence: Vec::new(),
        semantic_history_drops: 0,
        pending_at_end: 0,
        malformed_records: 0,
        orphan_ops: 0,
        unmatched_closes: 0,
        shape_decode_failures: 0,
        shape_decode_total_failures: 0,
        templates_truncated: false,
        attach_gap_ms: None,
        pause: "none",
        pause_attempts: 0,
        pause_confirmed: 0,
        pause_partial: 0,
        pause_unavailable: 0,
        pause_engine_incomplete_retirements: 0,
        pause_refused: None,
        snapshot_failure: None,
        child_still_running: None,
        run_tree_handed_back: None,
        ring_accounting: render::RingAccountingEvidence::unknown(),
        discovery_ring_loss: 0,
        discovery_state_failures: 0,
        discovery_read_failures: 0,
        discovery_truncated: 0,
        task_uprobe_link_losses: 0,
        kernel_control: Default::default(),
        loader_discovery: render::LoaderDiscovery::default(),
        interface_selection: render::InterfaceSelection::default(),
        attach_mechanisms: vec![],
        attach_backend: Default::default(),
        object_capture: render::ObjectCaptureEvidence::for_build(false),
        exit_rescans: Default::default(),
        unseen: Default::default(),
        watched_late: Vec::new(),
        counted_until_ns: None,
        sealed_ns: None,
        read_late: 0,
        member_stop_attached: 0,
        member_stop_unattached: 0,
        multi_rebuild_gaps: 0,
        learned_staged_files: 0,
        learned_event_loss: 0,
        learned_cap_skipped: 0,
        learned_proof_gaps: 0,
        gap_exe_hints: None,
        target_exec_hints: None,
        unprotected_live_windows: 0,
        module_unresolved_slots: 0,
        module_unresolved_counted_slots: None,
        provider_changed: false,
        discovery: discovery_evidence(
            plan,
            pinned,
            counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .0,
        scheduling: render::SchedulingEvidence::default(),
        stop_quiescence: Default::default(),
        drain_proven: false,
        verdict_detail: Default::default(),
        gap_classes: render::GapClasses::default(),
        stdout_data_sink: false,
        trace_truncated: false,
        uretprobe_override: None,
        handoff_child_pid: None,
        pid_namespace: crate::pidns::PidNamespaceEvidence::of(
            &crate::pidns::PidNumbering::agreeing(),
        ),
        p11scope_env: vec![],
        container_only_view: false,
        completeness: Default::default(),
        facts: Default::default(),
    };
    evidence.verdict();
    evidence
}
/// U-14 (owner decision 2026-09-23): a provider generation that exits and is
/// replaced must not hide the currently-attached count behind the
/// ever-growing allocation count. `slots` keeps counting every endpoint the
/// capture ever allocated, retired ones included — the append-only plan
/// never reuses a slot within a capture — while `active_slots` must report
/// only what the plan still has attached when the report is written,
/// mirroring `AttachPlan::active_slot_count`.
#[test]
fn capture_facts_reports_active_slots_separately_from_churned_allocations() {
    let mut engine = Engine::empty();
    // Generation 1: a provider with three probed endpoints.
    engine.publish.plan = plan_with(3, 0);
    // It exits: nothing pins its object any longer. Retire the way production
    // does (`engine.rs` `restore_start_publication`, generation-loss cleanup):
    // pass the plan's own slot count as `accepted_slots`, so an
    // already-accepted aggregate owner is never downgraded — the three slots
    // stay allocated, per the append-only plan.
    let accepted = engine.publish.plan.slots.len();
    engine
        .publish.plan
        .retire_unpinned_targets(&PinnedObjects::empty(), accepted);
    assert!(
        (0..3).all(|slot| !engine.publish.plan.is_active(slot)),
        "generation 1's slots must retire, not disappear"
    );
    // U-14: this is the ordinary-exit case, not churn yet — nothing has
    // replaced generation 1 at this point. A scan-only `--pid` capture whose
    // target has simply exited reports active_slots == 0 while `slots`
    // keeps the historical allocation total (contrast the manifest-backed
    // fixture in `lifecycle_completed_discovery_agreement_survives_real_child_exit`,
    // where the object stays pinned and active_slots does not drop).
    let mid_exit_facts = engine.capture_facts();
    assert_eq!(mid_exit_facts.slots, 3);
    assert_eq!(
        mid_exit_facts.active_slots, 0,
        "an ordinary exit of a scan-only target must report zero active slots"
    );

    // Generation 2 replaces it: merge a fresh rebuild plan for its own two
    // endpoints the production way (`extend_exact`, as `live_candidate`
    // does), which allocates new monotonic indices rather than reusing the
    // three retired ones and keeps the plan's own bookkeeping consistent
    // (unlike pushing `Slot`s onto `plan.slots` by hand).
    let rebuilt_slots = (0..2u64)
        .map(|offset| plan::Slot {
            index: offset as u32,
            descriptor_index: 0,
            object: PinnedObjectId(43),
            object_path: "/opt/p11-v2.so".into(),
            file_offset: offset * 8,
            names: vec!["C_Sign".into()],
            aliased: false,
            semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![plan::ModuleId(0)],
        })
        .collect();
    let mut rebuilt = plan::AttachPlan::from_slots(rebuilt_slots);
    rebuilt.modules = vec![plan::ModuleSummary {
        id: plan::ModuleId(0),
        object: PinnedObjectId(43),
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 43,
        },
        path: "/opt/p11-v2.so".into(),
        tables: vec![],
        interfaces: 0,
        source: "scan",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }];
    let delta = engine.publish.plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
        vec![3, 4],
        "generation 2 must land on fresh monotonic indices, never the retired ones"
    );

    let facts = engine.capture_facts();
    assert_eq!(
        facts.slots, 5,
        "allocated slots must include generation 1's three retired endpoints"
    );
    assert_eq!(
        facts.active_slots, 2,
        "active_slots must count only generation 2's still-attached endpoints"
    );
}
