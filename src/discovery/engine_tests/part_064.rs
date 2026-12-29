
#[test]
fn an_unpinned_entry_skip_is_bounded_in_every_capture_output() {
    let raw = Skipped {
        subject: "C_Sign".into(),
        reason: "/private/ROUND4_OBJECT_PATH_SENTINEL.so was not pinned: \
                     ROUND4_ERROR_CHAIN_SENTINEL"
            .into(),
    };
    let (mut modules, mut pinned) = pinned_owned_fixture();
    modules[0]
        .tables
        .push(crate::discovery::scan::ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![],
            null_entries: vec![],
            unpinned: vec![raw.clone()],
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        });
    let reconciled = reconcile_for_test(&modules, &mut pinned);
    let plan = plan::build_from_reconciled_modules(&reconciled);
    // Task 1.3: the injected table is unlinked, so its ordinal subject is
    // gated to `unknown` at plan lowering; the bounded reason is unchanged.
    let gated = Skipped {
        subject: "unknown".into(),
        reason: raw.reason.clone(),
    };
    assert_eq!(plan.skipped, vec![gated.clone()]);
    assert_eq!(plan.modules[0].skipped, vec![gated]);

    let (discovery, _) = discovery_evidence(
        &plan,
        &pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    let mut evidence = render::Evidence {
        table_entries: plan.entries_seen,
        slots: plan.slots.len(),
        active_slots: plan.active_slot_count(),
        attached_probes: 0,
        attach_failures: vec![],
        kept_hooks: vec![],
        aliased: vec![],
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
        semantic_unverified_slots: 0,
        in_flight_at_end: 0,
        surfaces: plan.surfaces.clone(),
        vendor_interfaces: 0,
        interface_list: "absent".into(),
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
        discovery,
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
    let profile_capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let state = semantics::State::with_policy(&plan, CapturePolicy::Allowlisted);
    let profile = render::profile_json(
        &[],
        render::VersionedEvidence::wrap(&evidence),
        &state,
        &profile_capture,
        false,
    );
    let metrics_capture = render::CaptureMeta {
        policy: CapturePolicy::AggregateOnly,
        ..profile_capture
    };
    let metrics = render::json(&[], &evidence, &metrics_capture, false);
    let trace = trace::evidence_line(&evidence, CapturePolicy::Allowlisted);

    for rendered in [
        serde_json::to_string(&profile).unwrap(),
        serde_json::to_string(&metrics).unwrap(),
        trace,
    ] {
        for sentinel in ["ROUND4_OBJECT_PATH_SENTINEL", "ROUND4_ERROR_CHAIN_SENTINEL"] {
            assert!(
                !rendered.contains(sentinel),
                "leaked {sentinel}: {rendered}"
            );
        }
    }
    for document in [profile, metrics] {
        assert_eq!(document["evidence"]["completeness"], "PARTIAL");
        assert_eq!(document["evidence"]["skipped"].as_array().unwrap().len(), 1);
        assert_eq!(
            document["evidence"]["discovery"][0]["skipped"],
            document["evidence"]["skipped"]
        );
        assert_eq!(
            document["evidence"]["skipped"][0],
            serde_json::json!({
                "name": "discovery subject",
                "reason": "discovery unavailable",
            })
        );
    }
}

/// An object the scan could not identify at all is the loss `discovery[]` cannot
/// show: the module it belonged to contributes no table, so it produces no
/// entry to skip, no attach to fail and no counter to raise. Printed and
/// dropped, it leaves a document whose every field says the capture was
/// clean while a provider went unobserved.
fn p2_refuse_then_exit(
    counters: &mut DiscoveryCounters,
) -> Result<(Vec<ScannedModule>, PinnedObjects, bool)> {
    // Custody before readiness: cat blocks on piped stdin, so it is
    // long-lived; the guard owns it across the fallible open/scan.
    let mut child = ParkedSleep::spawn_unparked(
        std::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null()),
    );
    let view = ProcessView::open(ProcessViewId::for_test(711), child.pid()).unwrap();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut CaptureWorkBudget::default(),
        counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, view, budget| {
            let outcome = crate::discovery::scan::bracket_refusal_for_test(view, budget);
            assert!(outcome.modules().is_empty());
            assert!(
                outcome
                    .skipped()
                    .iter()
                    .any(|skip| skip.reason == crate::discovery::scan::MAPPING_CHANGED_REASON)
            );
            drop(child.inner_mut().stdin.take());
            assert!(child.inner_mut().wait().unwrap().success());
            assert_eq!(view.original_exited(), Ok(true));
            Ok(outcome)
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    assert!(
        result
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("pinning process view")
    );
    result
}
#[test]
fn p2_refusal_occurrences_survive_history_and_sanitized_duplicates() {
    let (result, mut counters) = Engine::scan_retained_view_with(p2_refuse_then_exit);
    assert!(result.is_err());
    let mut distinct = counters.object_skips[0].clone();
    distinct.reason = "memory scan refused: final mapping validation unavailable".into();
    counters.object_skips.push(distinct);
    assert_eq!(counters.object_skips.len(), 2);
    let mut facts = CaptureFacts::default();
    let mut plan = plan::build_from_reconciled_modules(&[]);
    facts
        .merge_current(
            &plan,
            &PinnedObjects::empty(),
            &[],
            &[],
            &[],
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .unwrap();
    facts
        .merge_current(
            &plan,
            &PinnedObjects::empty(),
            &[],
            &[],
            &[],
            &DiscoveryCounters::default(),
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        )
        .unwrap();
    facts.apply_to_plan(&mut plan);
    assert_eq!(
        plan.skipped.len(),
        2,
        "retirement must retain both distinct acquisition losses"
    );
    let public: Vec<_> = plan
        .skipped
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert_eq!(
        serde_json::to_value(public).unwrap(),
        serde_json::json!([
            {"name":"discovery subject","reason":"discovery unavailable"},
            {"name":"discovery subject","reason":"discovery unavailable"}
        ])
    );
}
#[test]
fn p2_absorbed_refusal_survives_later_inventory_failure() {
    let (result, counters) = Engine::scan_retained_view_with(p2_refuse_then_exit);
    assert!(result.is_err());
    let expected = counters.object_skips[0].clone();
    let mut engine = Engine::empty();
    let pending_skips = engine.absorb_scan_counters(counters);
    assert!(pending_skips.contains(&expected));
    // Subsequent candidate construction may fail; publishing retained
    // capture facts must still include the already incurred acquisition loss.
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.plan.skipped.contains(&expected),
        "absorbed acquisition loss depended on candidate success"
    );
}
#[test]
fn p2_refusal_saved_before_pinning_failure() {
    let mut counters = DiscoveryCounters::default();
    assert!(p2_refuse_then_exit(&mut counters).is_err());
    assert!(
        counters
            .object_skips
            .iter()
            .any(|skip| skip.reason == crate::discovery::scan::MAPPING_CHANGED_REASON),
        "pinning error lost bracket refusal: {:?}",
        counters.object_skips
    );
}
#[test]
fn p2_retained_scan_error_keeps_counters_and_survives_attachment() {
    let (result, counters) = Engine::scan_retained_view_with(p2_refuse_then_exit);
    assert!(result.is_err());
    let refusal = counters
        .object_skips
        .iter()
        .find(|skip| skip.reason == crate::discovery::scan::MAPPING_CHANGED_REASON)
        .expect("retained scan error discarded bracket refusal")
        .clone();
    // Normal-exit bookkeeping suppresses only the generic unreadable member.
    let mut noise = crate::discovery::noise::DiscoveryNoiseAggregator::default();
    assert!(unreadable_member_skip(711, true, "pin failure", &mut noise).is_none());
    for source in ["manifest", "scan"] {
        let mut plan = plan_with(1, 0);
        plan.modules[0].path = refusal.subject.clone();
        plan.modules[0].source = source;
        plan.modules[0].tables.push(plan::TableSummary {
            version: (2, 40),
            entries: 68,
            source,
            file_offset: None,
            linkage: if source == "manifest" {
                "manifest"
            } else {
                "heuristic"
            },
            exports_agreeing: (source != "manifest").then_some(0),
        });
        record_object_skips(&mut plan, std::slice::from_ref(&refusal), &KnownModules::new());
        record_object_skips(&mut plan, &[], &KnownModules::new());
        assert_eq!(
            plan.skipped.as_slice(),
            std::slice::from_ref(&refusal),
            "later {source} erased acquisition loss"
        );
        let public = render::capture_skipped_out(&plan.skipped[0]);
        assert_eq!(
            serde_json::to_value(public).unwrap(),
            serde_json::json!({"name":"discovery subject","reason":"discovery unavailable"})
        );
    }
}
#[test]
fn an_object_the_scan_could_not_read_is_published_not_only_printed() {
    let (modules, _) = pinned_owned_fixture();
    // Refuse before the first mount-table read while leaving the per-object
    // allowance generous: this specifically exercises capture-wide admission.
    let tiny = ScanLimits {
        per_object_bytes: ScanLimits::default().per_object_bytes,
        total_bytes: 0,
    };
    let (mut pinned, skips) = pin_scanned_objects(
        std::process::id(),
        &modules,
        &mut CaptureWorkBudget::new(tiny),
    )
    .unwrap();
    assert_eq!(pinned.pinned().count(), 0, "nothing could be pinned");
    let expected = Skipped {
        subject: modules[0].path.clone(),
        reason: format!(
            "cannot read pid {}'s mount table: {IO_CEILING_REASON}",
            std::process::id()
        ),
    };
    assert_eq!(
        skips.as_slice(),
        std::slice::from_ref(&expected),
        "the scan reports the exact loss"
    );
    let (reconciled, _, _) = reconcile_scanned_modules(&modules, &mut pinned);
    let mut plan = plan::build_from_reconciled_modules(&reconciled);
    assert!(
        plan.skipped.is_empty(),
        "the module published no table, so nothing else records the loss: {:?}",
        plan.skipped
    );
    record_object_skips(&mut plan, &skips, &KnownModules::new());
    assert_eq!(
        plan.skipped, skips,
        "the actual skip is transferred exactly"
    );
    // A cgroup scans many processes mapping the same provider; one loss is
    // one line however many processes hit it — and two *different* losses
    // are still two, which a dedupe that collapsed by subject would lose.
    let other = Skipped {
        subject: skips[0].subject.clone(),
        reason: "a second, different loss of the same object".into(),
    };
    let mixed: Vec<Skipped> = skips
        .iter()
        .chain(skips.iter())
        .cloned()
        .chain([other.clone()])
        .collect();
    let mut plan = plan::build_from_reconciled_modules(&reconciled);
    record_object_skips(&mut plan, &mixed, &KnownModules::new());
    // Canonical (subject, reason) order matches the merge's losses-map
    // order, so a commit reproduces its predecessor instead of
    // flip-flopping against projection; the dedupe still collapses the
    // doubled skip while keeping the distinct loss.
    assert_eq!(plan.skipped, [other, expected]);
}
fn plan_with(slots: usize, refused: usize) -> plan::AttachPlan {
    let mut plan = plan::AttachPlan::from_slots(
        (0..slots)
            .map(|index| plan::Slot {
                index: index as u32,
                descriptor_index: 0,
                object: PinnedObjectId(42),
                object_path: "/opt/p11.so".into(),
                file_offset: index as u64 * 8,
                names: vec!["C_Sign".into()],
                aliased: false,
                semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
                semantic_authorized: true,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![plan::ModuleId(0)],
            })
            .collect(),
    );
    plan.modules = vec![plan::ModuleSummary {
        id: plan::ModuleId(0),
        object: PinnedObjectId(42),
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        path: "/opt/p11.so".into(),
        tables: vec![],
        interfaces: 0,
        source: "scan",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }];
    plan.modules_skipped = (0..refused)
        .map(|i| Skipped {
            subject: format!("/opt/big{i}.so"),
            reason: "module needs 600 more of the 512 attach slots".into(),
        })
        .collect();
    plan.entries_seen = slots;
    plan
}
fn plan_with_pins(slots: usize, refused: usize) -> (plan::AttachPlan, PinnedObjects) {
    let (_, pins) = pinned_owned_fixture();
    let pin = pins.pinned().next().unwrap();
    let mut plan = plan_with(slots, refused);
    for slot in &mut plan.slots {
        slot.object = pin.id;
        slot.object_path = pin.path.to_string();
    }
    plan.modules[0].object = pin.id;
    plan.modules[0].key = pin.key;
    plan.modules[0].path = pin.path.to_string();
    (plan, pins)
}
/// One provider over the slot ceiling must not cost the capture the other
/// providers could still have shared: the refusal is evidence (and forces
/// PARTIAL), not an abort. It stays an error only when nothing is left.
#[test]
fn a_partial_capacity_refusal_is_reported_and_only_an_empty_one_is_fatal() {
    assert_eq!(refusal_error(&plan_with(4, 0)), None, "nothing refused");
    assert_eq!(
        refusal_error(&plan_with(4, 1)),
        None,
        "one refused module must not lose the four slots that fit"
    );
    assert_eq!(refusal_error(&plan_with(0, 0)), None, "§4.10: not an error");
    let error = refusal_error(&plan_with(0, 1)).expect("a refusal with nothing left is fatal");
    assert!(error.contains("nothing to attach"), "{error}");
    assert!(error.contains("/opt/big0.so"), "{error}");
    // …and the refusal reaches evidence, which is what makes reporting it
    // instead of aborting honest: `render::Evidence::verdict` turns a
    // non-empty `modules_skipped` into PARTIAL (see `render`'s own tests).
    let (plan, pins) = plan_with_pins(4, 1);
    let (evidence, _) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(evidence.modules_skipped.len(), 1);
    assert_eq!(evidence.modules_skipped[0].name, "/opt/big0.so");
    assert!(
        evidence.modules_skipped[0].reason.contains("attach slots"),
        "{:?}",
        evidence.modules_skipped[0]
    );
}
/// A manifest ignored as stale is the one §4.12 outcome with no module of
/// its own in the plan — and the one most likely to be covering a provider
/// the scan cannot read, which is then observed by nobody.
#[test]
fn an_ignored_stale_manifest_is_counted_as_uncorroborated() {
    let mut plan = plan_with(1, 0);
    assert_eq!(
        uncorroborated_count(&plan, 0, 0),
        0,
        "a scanned module is not"
    );
    assert_eq!(
        uncorroborated_count(&plan, 1, 0),
        1,
        "an ignored manifest must reach a counter, or it reaches none"
    );
    plan.modules[0].source = "manifest";
    assert_eq!(uncorroborated_count(&plan, 1, 0), 2, "both are counted");
    plan.modules[0].corroborated = true;
    assert_eq!(uncorroborated_count(&plan, 0, 0), 0);
    assert_eq!(uncorroborated_count(&plan, 0, 1), 1);
}
/// The module-only carve excludes exactly the pure-prearm modules from
/// the uncorroborated counter; combined sources and the mismatch /
/// fallback terms still count.
#[test]
fn module_only_carve_excludes_only_pure_prearm_from_uncorroborated() {
    let carve = super::module_only::uncorroborated_count_module_only;
    let mut plan = plan_with(1, 0);
    plan.modules[0].source = "prearm";
    assert_eq!(
        uncorroborated_count(&plan, 0, 0),
        1,
        "ordinary counter counts it"
    );
    assert_eq!(carve(&plan, 0, 0), 0, "pure-prearm is carved");
    assert_eq!(carve(&plan, 2, 3), 5, "mismatch and fallback terms survive");
    plan.modules[0].source = "manifest+prearm";
    assert_eq!(carve(&plan, 0, 0), 1, "a manifest claim is not pure-prearm");
    plan.modules[0].source = "scan+prearm";
    assert_eq!(carve(&plan, 0, 0), 1, "a scan claim is not pure-prearm");
    plan.modules[0].source = "manifest";
    assert_eq!(carve(&plan, 0, 0), 1);
    plan.modules[0].corroborated = true;
    assert_eq!(carve(&plan, 0, 0), 0);
}
/// Integrated carve: a module-only discover plans an uncorroborated
/// pure-prearm module while the capture counter reads exactly zero.
#[test]
fn module_only_rebuild_carves_pure_prearm_uncorroborated_counter() {
    let libc = ["/lib/x86_64-linux-gnu/libc.so.6", "/lib64/libc.so.6"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
        .expect("a libc shared object exists on this host");
    let mut args = system_args(vec![], None);
    args.module_only = vec![libc];
    let engine = discover_plan(&args, &Scope::System, None, None).unwrap();
    let module = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.source == "prearm")
        .expect("the pinned pure-prearm module");
    assert!(!module.corroborated);
    assert_eq!(uncorroborated_count(&engine.publish.plan, 0, 0), 1);
    assert_eq!(engine.publish.counters.uncorroborated, 0);
}
/// Module-only has NO semantic carve: seal publishes the plan's honest
/// unverified-slot count (pure-prearm slots stay unverified and gate
/// attribution). Pin the seal expression and the helper's absence so
/// re-adding a carve fails here.
#[test]
fn module_only_semantic_slots_stay_unverified_at_seal() {
    let mut plan = plan_with(2, 0);
    plan.modules[0].source = "prearm";
    for slot in &mut plan.slots {
        slot.semantic_authorized = false;
    }
    assert_eq!(plan.semantic_unverified_slot_count(), 2);
    let seal_source = crate::test_support::split_sources::read("src/run/seal.rs");
    assert!(
        seal_source.contains("plan.semantic_unverified_slot_count()"),
        "seal publishes the honest count"
    );
    assert!(!seal_source.contains("semantic_unverified_slots_module_only"));
    let module_only_source =
        crate::test_support::split_sources::read("src/discovery/engine/module_only.rs");
    assert!(!module_only_source.contains("fn semantic_unverified_slots_module_only"));
}
/// Module-only discovery pins the listed file and scans nothing: no
/// enumeration, no views, `scan_ms` stays exactly zero.
#[test]
fn module_only_discover_pins_without_scanning() {
    let libc = ["/lib/x86_64-linux-gnu/libc.so.6", "/lib64/libc.so.6"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
        .expect("a libc shared object exists on this host");
    let mut args = system_args(vec![], None);
    args.module_only = vec![libc];
    let engine = discover_plan(&args, &Scope::System, None, None).unwrap();
    assert!(engine.module_only_active());
    assert_eq!(engine.publish.counters.scan_ms, 0);
    assert_eq!(engine.cgroup.base_counters.scan_ms, 0);
    assert!(engine.view_table.views.is_empty(), "no process view is retained");
    assert!(engine.inputs.prearm_input.is_some(), "the listed file is pinned");
    assert!(
        engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.source == "prearm"),
        "the plan carries the pinned module: {:?}",
        engine
            .publish.plan
            .modules
            .iter()
            .map(|m| m.source)
            .collect::<Vec<_>>()
    );
}
/// A missing `--module-only` path is a named gap (never-stop, like a
/// pre-arm pin failure), and the worker's flag-naming reason carries
/// the operator's `--module-only` name, never `--prearm-module`.
#[test]
fn module_only_discover_gaps_bad_pin_naming_module_only() {
    let mut args = system_args(vec![], None);
    args.module_only = vec![PathBuf::from("relative-v081.so")];
    let engine = discover_plan(&args, &Scope::System, None, None).unwrap();
    assert_eq!(engine.publish.counters.scan_ms, 0);
    assert!(engine.publish.plan.modules.is_empty());
    let skip = engine
        .cgroup.base_counters
        .object_skips
        .iter()
        .find(|skip| skip.subject == "relative-v081.so")
        .expect("the bad path files a named gap");
    assert!(
        skip.reason.contains("--module-only paths must be absolute"),
        "{}",
        skip.reason
    );
    assert!(!skip.reason.contains("--prearm-module"), "{}", skip.reason);
}
/// A trusted-input refusal fails startup naming `--module-only`,
/// never `--prearm-module`: 513 listed files exceed the shared
/// object ceiling before any pin is filed.
#[test]
fn module_only_discover_refuses_fatal_pin_naming_module_only() {
    let mut args = system_args(vec![], None);
    args.module_only = vec![PathBuf::from("/nonexistent-v081/p.so"); 513];
    let error = match discover_plan(&args, &Scope::System, None, None) {
        Ok(_) => panic!("a fatal module-only pin must refuse startup"),
        Err(error) => error,
    };
    let text = format!("{error:#}");
    assert!(
        text.contains("--module-only inputs are not usable"),
        "{text}"
    );
    assert!(!text.contains("--prearm-module inputs"), "{text}");
}
/// The inventory tick is the second live gate: in module-only mode it
/// returns before any scope walk (the pass counter never moves).
#[test]
fn module_only_refresh_inventory_never_walks_scope() {
    let mut engine = Engine::empty();
    engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
    engine.inputs.scope = Scope::System;
    let mut session = ScriptedSession::with_records([], 0);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    let outcome = engine.refresh_inventory(
        &mut session,
        &mut true,
        &mut Vec::new(),
        &mut PendingViewRetirements::new(),
        &mut *collect,
        &mut PauseClosure::new(true),
        &mut tick_now,
    );
    assert!(!outcome.unwrap());
    assert_eq!(engine.newcomer.inventory_passes, 0, "no scope walk ran");
    assert!(engine.view_table.views.is_empty());
}
/// The batch gate drains and drops discovery records in module-only
/// mode: pending loader work is cleared, nothing is scanned or admitted.
#[test]
fn module_only_batch_drops_records_and_loader_work() {
    let mut engine = Engine::empty();
    engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
    engine.inputs.scope = Scope::System;
    let context = crate::discovery::loader::LoaderContextId::from_case_id(0);
    let key = PendingLoaderScanKey {
        view: ProcessViewId::for_test(7),
        context,
    };
    engine.loader.pending_loader_scans.insert(key, (10, 1));
    engine.loader.pending_loader_arm_scans.insert(key);
    let mut session = ScriptedSession::with_records([], 0);
    let changed = engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .unwrap();
    assert!(!changed);
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert!(engine.loader.pending_loader_arm_scans.is_empty());
    assert!(engine.view_table.views.is_empty());
    assert_eq!(engine.publish.counters.scan_ms, 0);
    assert_eq!(engine.newcomer.inventory_passes, 0);
    let mut collect = Engine::collect_discovery_records;
    let outcome = engine
        .apply_discovery_batch_with(&mut session, Vec::new(), 0, true, false, &mut collect, None)
        .unwrap();
    assert!(
        outcome.required_complete,
        "module-only owes no discovery work for a dropped record"
    );
    assert!(!outcome.changed);
}
/// Initial loader arming is skipped in module-only mode: the retained
/// view is never scanned for a settlement the mode never performs.
#[test]
fn module_only_arm_initial_views_never_arms() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::with_records([], 0);
    let (_fatal, counts) = engine.arm_initial_views(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
        &|| false,
    );
    child.close();
    assert_eq!(counts.attempted, 0);
    assert_eq!(counts.gated, counts.views, "every view reports gated");
    assert_eq!(engine.loader.loader_arms, 0);
}
/// File learning never arms in module-only mode, and stays silent:
/// no learner and no learned-skip gap (staging is off by design).
#[test]
fn module_only_start_file_learning_never_arms() {
    let mut engine = Engine::empty();
    engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
    engine.inputs.scope = Scope::System;
    engine.start_file_learning();
    assert!(engine.learn.file_learner.is_none());
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != crate::render::LEARNED_SKIP_SUBJECT),
        "no learned-skip gap files in module-only mode: {:?}",
        engine.publish.counters.object_skips
    );
}
/// Projection stamps the additive `discovery_mode` key exactly in
/// module-only mode; ordinary captures never serialize the key.
#[test]
fn module_only_projection_stamps_discovery_mode() {
    let mut engine = Engine::empty();
    engine.project_capture_facts();
    assert_eq!(engine.publish.discovery.discovery_mode, None);
    let value = serde_json::to_value(&engine.publish.discovery).unwrap();
    assert_eq!(value.get("discovery_mode"), None);
    engine.inputs.module_only = vec![PathBuf::from("/opt/p.so")];
    engine.project_capture_facts();
    assert_eq!(
        engine.publish.discovery.discovery_mode.as_deref(),
        Some("module-only")
    );
    let value = serde_json::to_value(&engine.publish.discovery).unwrap();
    assert_eq!(value["discovery_mode"], "module-only");
}
/// Both §4.12 outcomes that attach a union mark the module corroborated, so
/// without the outcome itself an agreement and a conflict are the same
/// record — and `discovery_conflicts` would have nothing explaining it.
#[test]
fn the_module_record_says_which_corroboration_outcome_it_got() {
    let (plan, pins) = plan_with_pins(1, 0);
    let object = plan.modules[0].object;
    for (outcome, label) in [
        (Corroboration::Agreed, "agreed"),
        (Corroboration::Conflict, "conflict"),
        (Corroboration::ScanEmpty, "scan_empty"),
        (Corroboration::IdentityMismatch, "identity_mismatch"),
    ] {
        let counters = DiscoveryCounters {
            corroboration: vec![([object].into_iter().collect(), corroboration_label(outcome))],
            ..DiscoveryCounters::default()
        };
        let (evidence, _) = discovery_evidence(
            &plan,
            &pins,
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new(),
        );
        assert_eq!(evidence.modules[0].corroboration, vec![label]);
    }
    // Nothing recorded: one source described it, and the record says so
    // rather than implying a second source failed to.
    let (evidence, _) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(evidence.modules[0].corroboration, vec!["single_source"]);
    assert_eq!(evidence.modules[0].sources, vec!["scan"]);
}
#[test]
fn late_collision_invalidates_fallback_evidence_without_discovery_evidence_panic() {
    let (plan, pins) = plan_with_pins(1, 0);
    let mut counters = DiscoveryCounters::default();
    counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 0,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement: PinnedObjectId(u32::MAX),
        proof: BoundFallbackProof {
            module: PinnedObjectId(u32::MAX),
            tables: vec![],
            required_targets: BTreeMap::new(),
        },
    });
    let (evidence, _) = discovery_evidence(
        &plan,
        &pins,
        &counters,
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert!(
        evidence.manifest_object_fallbacks.is_empty(),
        "a fallback whose exact replacement was rejected must not survive"
    );
}
