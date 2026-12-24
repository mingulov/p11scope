
fn check_consumer_map(sig: &str, evidence: &str) -> Result<(), String> {
    require_contract_marker(
        sig,
        "facts: render::CaptureFacts,",
        "evidence takes sanitized capture facts",
    )?;
    for marker in [
        "table_entries: facts.table_entries()",
        "slots: facts.slots()",
        "active_slots: facts.active_slots()",
        "attach_gap_ms: facts.attach_gap_ms()",
        "loader_discovery: facts.loader_discovery()",
        "discovery: facts.discovery().clone()",
        "facts.discovery_losses()",
    ] {
        if !evidence.contains(marker) {
            return Err(format!("consumer map lost {marker:?}"));
        }
    }
    for forbidden in [
        "plan.entries_seen",
        "plan.slots.len()",
        "plan.is_active",
        "active_slot_count",
    ] {
        if evidence.contains(forbidden) {
            return Err(format!(
                "published history was taken from active topology: {forbidden}"
            ));
        }
    }
    // Metrics and function attribution: the capture aggregate owners the
    // `SlotReport` rows already carry.
    require_contract_marker(
        evidence,
        ".filter(|report| report.module_unresolved)",
        "ownership must come from the aggregate owner rows",
    )?;
    require_contract_marker(
        sig,
        "pause: crate::discovery::pause::PauseCounters,",
        "evidence takes pause counters",
    )?;
    // Coordinator fields: only its own finite aggregate, never its identity.
    for marker in [
        "pause_attempts: pause.attempts",
        "pause_confirmed: pause.confirmed",
        "pause_partial: pause.partial",
        "pause_unavailable: pause.unavailable",
        "pause_engine_incomplete_retirements,",
        "pause_refused: pause_refusal.map(PauseRefusal::name),",
    ] {
        if !evidence.contains(marker) {
            return Err(format!("consumer map lost {marker:?}"));
        }
    }
    for forbidden in ["child.pid()", "coordinator.generation()", "child.pin()"] {
        if evidence.contains(forbidden) {
            return Err(format!(
                "a loader/pause identity reached a render type: {forbidden}"
            ));
        }
    }
    Ok(())
}

fn check_evidence_callers(profile: &str, trace: &str) -> Result<(), String> {
    // Each real caller must supply the owned coordinator projection; the
    // projection's argument type alone would also accept fabricated defaults.
    for (mode, body, expected_calls) in [("profile", profile, 2), ("trace", trace, 1)] {
        let calls: Vec<_> = body.split("evidence_for(").skip(1).collect();
        if calls.len() != expected_calls {
            return Err(format!("{mode} evidence callers"));
        }
        for call in calls {
            let args = call
                .split_once(".snapshot(crate::events::TERMINAL_DRAIN_BOUND")
                .ok_or("bounded evidence arguments")?
                .0;
            for (marker, role) in [
                (
                    ".map_or_else(Default::default, |owned| owned.coordinator.counters())",
                    "counter source",
                ),
                (
                    "owned.coordinator.engine_incomplete_retirements()",
                    "retirement source",
                ),
                ("owned.coordinator.refusal()", "refusal source"),
            ] {
                if !args.contains(marker) {
                    return Err(format!("{mode} coordinator {role}"));
                }
            }
            // Live frames read the owned disposition directly; the sealed
            // terminal evidence withholds it while settlement is unknown.
            let compact: String = args.split_whitespace().collect();
            if !(compact.contains(".as_deref().map(|owned|owned.still_running)")
                || compact.contains(
                    ".as_deref().and_then(|owned|{ifowned.settlement_unknown{None}else{Some(owned.still_running)}})",
                ))
            {
                return Err(format!("{mode} owned disposition source"));
            }
        }
    }
    Ok(())
}

fn check_production_attach_order(body: &str) -> Result<(), String> {
    require_contract_marker(body, "attach_path_for(slot.object)", "retained attach path")?;
    require_contract_marker(body, "abi_for(slot.object)", "retained ABI lookup")?;
    require_before(
        body,
        "collect::<Result<_>>()?",
        "attach_targets_observed_with_roots(",
        "retained ABI resolution before observed attachment",
    )
}

/// A view leaves the table only with the settlement's receipt:
/// `ViewTable::remove` takes `&LeaderExitsSettled`, whose field is private to
/// the settlement, and `views` is private to the table. The type system holds
/// that. What it cannot see is checked here: a second removal method on the
/// table, or a capture path using the inventory's receipt-less drop.
fn check_retirements(
    items: &[split_sources::Item],
    remove_sig: &str,
    sources: &[(String, String)],
) -> Result<(), String> {
    const REMOVALS: [&str; 8] = [
        "clear", "drain", "extract_if", "pop", "remove", "retain", "swap_remove", "truncate",
    ];
    let mut removers = Vec::new();
    for item in items.iter().filter(|item| item.kind == "fn") {
        let body: String = item.body.split_whitespace().collect();
        if item.ty.as_deref() == Some("ViewTable")
            && REMOVALS
                .iter()
                .any(|form| body.contains(&format!("self.views.{form}(")))
        {
            removers.push(item.name.as_str());
        }
    }
    for (file, text) in sources {
        let text: String = text.split_whitespace().collect();
        if text.contains(".drop_inventory_owner(")
            && file != "src/discovery/inventory/owner_refresh.rs"
        {
            return Err(format!(
                "{file} drops a view without a settlement receipt outside the inventory"
            ));
        }
    }
    removers.sort_unstable();
    if removers != ["drop_inventory_owner", "remove"] {
        return Err(format!("the view table removes views in {removers:?}"));
    }
    if !remove_sig.contains("&LeaderExitsSettled") {
        return Err("a view can be removed without the settlement's receipt".to_string());
    }
    Ok(())
}

fn check_capture_loop_tick(
    body: &str,
    name: &str,
    consumer: &str,
    drain: &str,
    snapshot: &str,
) -> Result<(), String> {
    let tick = contract_section(body, "let tick = ", "let mut finish_context =")?;
    for marker in [
        "capture_tick_with(",
        "drain_discovery_tick(",
        "Ok((plan_changed, paused, context.0.plan()))",
        "capture_end(",
        consumer,
        drain,
        snapshot,
        ".check_unchanged()",
    ] {
        if !tick.contains(marker) {
            return Err(format!("{name} live callback missing {marker}"));
        }
    }
    if tick.matches("capture_tick_with(").count() != 1 {
        return Err(format!("{name} live callback must tick exactly once"));
    }
    require_before(
        tick,
        drain,
        snapshot,
        &format!("{name} live drain before snapshot"),
    )?;
    require_before(
        tick,
        snapshot,
        ".check_unchanged()",
        &format!("{name} live snapshot before retained check"),
    )?;
    let terminal = body
        .split_once("drain_capture_terminal_with(")
        .ok_or(format!("{name} terminal drain missing"))?
        .1;
    if !terminal.contains(drain) {
        return Err(format!("{name} terminal event consumer missing"));
    }
    require_contract_marker(
        terminal,
        "context.0.capture_facts()",
        &format!("{name} terminal capture facts"),
    )?;
    require_contract_marker(
        terminal,
        "context.0.settle_terminal_drain();",
        &format!("{name} terminal drain settle"),
    )
}

fn check_profile_terminal_extras(body: &str) -> Result<(), String> {
    // Metrics must not consume EVENTS; both live and terminal profile paths gate it.
    let (profile_tick, profile_after_loop) = body
        .split_once("let mut finish_context =")
        .ok_or("profile live/terminal boundary")?;
    for (region, source) in [("live", profile_tick), ("terminal", profile_after_loop)] {
        if source
            .matches(
                "if profile {\n                        *consumers.malformed_records += drain_events(",
            )
            .count()
            != 1
        {
            return Err(format!("profile {region} gated EVENTS consumer"));
        }
    }
    require_contract_marker(
        body,
        "if profile {\n                        (\n                            drain_original_root_events(",
        "profile original-root EVENTS drain",
    )?;
    let profile_terminal = body
        .split_once("drain_capture_terminal_with(")
        .ok_or("profile terminal drain missing")?
        .1;
    for (first, second) in [
        (
            ".terminal(context.1, context.0.plan(), context.0.pinned(), profile)",
            "let reports = snapshot.reports();",
        ),
        (
            "let reports = snapshot.reports();",
            "let kernel_evidence = snapshot.kernel_evidence();",
        ),
        (
            "let kernel_evidence = snapshot.kernel_evidence();",
            "context.0.pinned().check_unchanged()",
        ),
        (
            "context.0.pinned().check_unchanged()",
            "context.0.settle_terminal_drain();",
        ),
        (
            "context.0.settle_terminal_drain();",
            "let mut ev = evidence_for(",
        ),
        // SG-T7B: the stop-gate outcome is applied, then the terminal
        // verdict sealed from it, before anything is rendered.
        (
            "let mut ev = evidence_for(",
            "ev.apply_stop_quiescence(consumers.stop_quiescence);",
        ),
        (
            "ev.apply_stop_quiescence(consumers.stop_quiescence);",
            "ev.settle_terminal(profile);",
        ),
        (
            "ev.settle_terminal(profile);",
            "let mut frame = render::live_snapshot_scoped(",
        ),
        (
            "let mut frame = render::live_snapshot_scoped(",
            "write_stdout(",
        ),
    ] {
        require_before(
            profile_terminal,
            first,
            second,
            "profile terminal publication",
        )?;
    }
    Ok(())
}

fn check_trace_terminal_extras(body: &str) -> Result<(), String> {
    let trace_terminal = body
        .split_once("drain_capture_terminal_with(")
        .ok_or("trace terminal drain missing")?
        .1;
    let checks: Vec<_> = trace_terminal
        .match_indices("context.0.pinned().check_unchanged()")
        .map(|(i, _)| i)
        .collect();
    if checks.len() != 2 {
        return Err("trace retains both terminal provider checks".into());
    }
    let loss = trace_terminal
        .find("report_trace_loss(")
        .ok_or("trace terminal loss report")?;
    // The terminal reads seal through `seal_terminal_or_last_good` (a failed
    // read publishes unknown counts with a named gap), so the pins name the
    // read calls themselves rather than a `?`-propagating binding.
    let reports = trace_terminal
        .find("metrics::read(context.1, context.0.plan())")
        .ok_or("trace terminal metrics read")?;
    let settle = trace_terminal
        .find("context.0.settle_terminal_drain();")
        .ok_or("trace terminal drain settle")?;
    let late_kernel = trace_terminal
        .find("metrics::kernel_evidence(context.1)")
        .ok_or("trace terminal kernel evidence")?;
    let drain = trace_terminal
        .find("drain_trace_events(")
        .ok_or("trace terminal event drain")?;
    if !(drain < checks[0]) {
        return Err("trace terminal drain before provider checks".into());
    }
    if !(checks[0] < loss && loss < reports && reports < checks[1]) {
        return Err("trace terminal loss and read order".into());
    }
    if !(checks[1] < settle && settle < late_kernel) {
        return Err("trace terminal settle and evidence order".into());
    }
    require_before(
        trace_terminal,
        "evidence.apply_stop_quiescence(consumers.stop_quiescence);",
        "evidence.settle_terminal(true);",
        "trace terminal seal from the stop-gate outcome",
    )
}

fn check_trace_emit_order(
    trace_idx: usize,
    emit_body: &str,
    emit_idx: usize,
    accounted_body: &str,
    accounted_idx: usize,
) -> Result<(), String> {
    require_contract_marker(emit_body, "emit_trace_line(", "trace truncation output")?;
    if !(trace_idx < emit_idx) {
        return Err("trace truncation output honesty".into());
    }
    require_contract_marker(
        accounted_body,
        "emit_trace_terminal(",
        "trace terminal output",
    )?;
    if !(trace_idx < accounted_idx) {
        return Err("trace terminal output honesty".into());
    }
    Ok(())
}

fn check_handoff_seal(seal: &str) -> Result<(), String> {
    if !(seal.contains("let facts = context.engine.capture_facts();")
        && seal.matches(".heading()").count() == 1)
    {
        return Err("the handoff seal's one heading comes from capture facts".into());
    }
    Ok(())
}

/// `text` without the header naming the file's parent, which mentions a
/// file but includes none.
fn without_split_header(text: &str) -> String {
    text.split_inclusive('\n')
        .filter(|line| !line.starts_with("//! split-from: "))
        .collect()
}

/// One test file with its generated parts, without its child modules.
fn test_child_text(path: &str) -> String {
    without_split_header(split_sources::file_text(path))
}

fn semantic_capture_chunks() -> Vec<split_sources::Chunk> {
    let mut chunks = split_sources::read_chunks("src/semantic_capture.rs");
    for chunk in &mut chunks {
        chunk.text = without_split_header(&chunk.text);
    }
    chunks
}

fn check_canonical_per_chunk(chunks: &[split_sources::Chunk]) -> bool {
    // Quote-split per chunk: an unmatched quote in one chunk must not
    // swallow the next chunk's text the way a joined split would.
    chunks.iter().all(|chunk| {
        semantic_capture_private_test_child_references_are_canonical(&chunk.file, &chunk.text)
    })
}

fn write_fixture_file(dir: &tempfile::TempDir, rel: &str, text: &str) {
    let path = dir.path().join(rel);
    std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dirs");
    std::fs::write(&path, text).expect("fixture writes");
}

/// Killing fixture: the pause-key validation sits in a third item
/// while the selected-start body is empty.
#[test]
fn pause_check_rejects_validation_outside_selected() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Session;\n\nimpl Session {\n    fn start_with_selected(&self) {\n    }\n\n    fn innocent_later_item(&self) {\n        let pause_key = pause_key_for(scope, gen);\n    }\n\n    fn start_on_backend(&self) {\n        let mut session = Self::start_inner(a, b);\n    }\n}\n",
    );
    let selected =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::start_with_selected");
    let backend =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::start_on_backend");
    let selected_idx =
        split_sources::item_index_at(dir.path(), "src/fx.rs", "Session::start_with_selected");
    let backend_idx =
        split_sources::item_index_at(dir.path(), "src/fx.rs", "Session::start_on_backend");
    assert!(check_pause_route(&selected, &backend, selected_idx, backend_idx).is_err());
}

/// Killing fixture: the backend item is declared before the
/// selected item, so validation order is inverted.
#[test]
fn pause_check_rejects_inverted_item_order() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Session;\n\nimpl Session {\n    fn start_on_backend(&self) {\n        let mut session = Self::start_inner(a, b);\n    }\n\n    fn start_with_selected(&self) {\n        let pause_key = pause_key_for(scope, gen);\n    }\n}\n",
    );
    let selected =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::start_with_selected");
    let backend =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::start_on_backend");
    let selected_idx =
        split_sources::item_index_at(dir.path(), "src/fx.rs", "Session::start_with_selected");
    let backend_idx =
        split_sources::item_index_at(dir.path(), "src/fx.rs", "Session::start_on_backend");
    assert!(check_pause_route(&selected, &backend, selected_idx, backend_idx).is_err());
}

/// Killing fixture: the preparation steps sit in a later item while
/// the preparation body is empty.
#[test]
fn preparation_check_rejects_steps_outside_preparation() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn prepare_session_with() {\n}\n\nfn innocent_later_item() {\n    let steps = [ValidatePolicy, ValidateRuntime, ValidatePrograms, PublishScope, PrepareIdentity, PublishDescriptors, PublishAsync, PublishShapes, PublishAttributes, FreezePublished, SelectScope];\n    operation(LoadProgram(name))?;\n    operation(FreezeDeferred(name))?;\n    operation(PublishTailCalls)?;\n    operation(PrepareEventsDomain)?;\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn prepare_session_with");
    assert!(check_preparation_order(&body).is_err());
}

/// Killing fixture: the worker attach sits inside the scheduling
/// body (absence inverted: presence must fail).
#[test]
fn scheduling_check_rejects_worker_attach_inside() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn attach_targets_with() {\n    attach(\"interface_list_worker\", point);\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn attach_targets_with");
    assert!(check_scheduling_absence(&body).is_err());
}

/// Killing fixture: one arm's operation sits in a later item while
/// the start body names the steps without operating.
#[test]
fn arms_check_rejects_operation_outside_start() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Session;\n\nimpl Session {\n    fn start_inner(&self) {\n        match step {\n            SessionPreparation::ValidatePolicy => {}\n            SessionPreparation::ValidateRuntime => {}\n        }\n    }\n\n    fn innocent_later_item(&self) {\n        validate_policy_maps(&ebpf, flag);\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::start_inner");
    assert!(check_preparation_arms(&body).is_err());
}

/// Killing fixture: one attach site both names the worker and
/// attaches it (absence inverted: presence must fail).
#[test]
fn dynamic_check_rejects_worker_attach_at_site() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Session;\n\nimpl Session {\n    fn attach_targets(&self) {\n        prog.attach(point);\n        let _ = \"interface_list_worker\";\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::attach_targets");
    assert!(check_dynamic_attachment(&[&body]).is_err());
}

/// Killing fixture: the readback sits in a later item while the
/// helper body only writes.
#[test]
fn tail_check_rejects_readback_outside_helper() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn publish_tail_calls_with() {\n    write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;\n    if actual_worker != Some(worker_id) {}\n    if actual_retired.is_some() {}\n}\n\nfn innocent_later_item() {\n    read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;\n    read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;\n    freeze(state);\n}\n\nfn publish_pair_calls_with() {\n    write(state, PAIR_CALLS_SECOND_SLOT)?;\n    read(state, PAIR_CALLS_SECOND_SLOT)?;\n    if actual_second != Some(second_id) {}\n    freeze(state);\n}\n\nfn publish_and_freeze_tail_calls() {\n    publish_tail_calls_with();\n    if !enabled {}\n    publish_pair_calls_with();\n}\n",
    );
    let tail = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn publish_tail_calls_with");
    let pair = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn publish_pair_calls_with");
    let publication =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn publish_and_freeze_tail_calls");
    assert!(check_tail_helpers(&tail, &pair, &publication).is_err());
}

/// Killing fixture: one reader marker sits in a later item while
/// the reader body is empty; every other body is complete.
#[test]
fn policy_check_rejects_marker_outside_validator() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "const BASE_POLICY_MAPS: u8 = [\n    (\"CONFIG\", map_metadata(MapType::Array, 4, 8, 2, BPF_F_RDONLY_PROG)),\n    (\"PID_FILTER\", map_metadata(MapType::Hash, 4, 8, 1_024, BPF_F_RDONLY_PROG)),\n    (\"CGROUP_FILTER\", map_metadata(MapType::CgroupArray, 4, 4, 1, 0)),\n    (\"DESCRIPTORS\", map_metadata(MapType::Array, 4, 18, MAX_DESCRIPTORS, BPF_F_RDONLY_PROG)),\n    (\"ASYNC_FUNCTIONS\", map_metadata(MapType::Hash, 32, 4, 128, BPF_F_RDONLY_PROG)),\n    (\"MECH_SHAPE\", map_metadata(MapType::Hash, 8, 4, p11scope_ebpf_common::MAX_MECH_SHAPES, BPF_F_RDONLY_PROG)),\n    (\"TAIL_CALLS\", map_metadata(MapType::ProgramArray, 4, 4, 2, 0)),\n    (\"STACK_GUARD\", map_metadata(MapType::ProgramArray, 4, 4, 1, 0)),\n];\n\nconst FEATURE_POLICY_MAPS: u8 = [\n    (\"ATTR_BOOL_BITS\", map_metadata(MapType::Hash, 4, 4, 16, BPF_F_RDONLY_PROG)),\n    (\"PAIR_CALLS\", map_metadata(MapType::ProgramArray, 4, 4, 1, 0)),\n];\n\nfn freeze_published_maps() {\n    if defers_freeze_until_loaded(name, &meta) {}\n    require_empty_stack_guard(ebpf)?;\n    freeze_map(name, map)?;\n}\n\nfn defers_freeze_until_loaded() {\n    name == TAIL_POLICY_MAP;\n    name == PAIR_POLICY_MAP;\n    matches!(meta.map_type, MapType::Array);\n    meta.flags & BPF_F_RDONLY_PROG != 0;\n    meta.max_entries != 1;\n}\n\nfn read_map_metadata() {\n}\n\nfn compare_map_metadata() {\n    if actual != expected {}\n}\n\nfn validate_policy_maps() {\n    for (name, expected) in BASE_POLICY_MAPS {}\n    for (name, expected) in FEATURE_POLICY_MAPS {}\n    let _ = \"{name} must be absent from the default eBPF object\";\n}\n\nfn prepare_inner_unlinked_with_object() {\n    validate_policy_maps(&ebpf, object_has_unsafe);\n    crate::scope::publish(x);\n}\n\nfn innocent_later_item() {\n    let _ = Meta { map_type: info.map_type()? };\n}\n",
    );
    let base = split_sources::item_inner_at(dir.path(), "src/fx.rs", "const BASE_POLICY_MAPS");
    let feature =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "const FEATURE_POLICY_MAPS");
    let freeze = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn freeze_published_maps");
    let defers =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn defers_freeze_until_loaded");
    let read_meta = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn read_map_metadata");
    let compare_meta =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn compare_map_metadata");
    let policy_maps =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn validate_policy_maps");
    let prepare_inner = split_sources::item_inner_at(
        dir.path(),
        "src/fx.rs",
        "fn prepare_inner_unlinked_with_object",
    );
    assert!(
        check_policy_maps(
            &base,
            &feature,
            &freeze,
            &defers,
            &read_meta,
            &compare_meta,
            &policy_maps,
            &prepare_inner,
        )
        .is_err()
    );
}

/// Killing fixture: the dequeue sits in a later item while the timed
/// body only clocks.
#[test]
fn timed_check_rejects_dequeue_outside_timed() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct PauseCoordinator;\n\nimpl PauseCoordinator {\n    fn timed_dequeue(&self) {\n        let before_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;\n        let after_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;\n    }\n\n    fn innocent_later_item(&self) {\n        let item = io.dequeue().map_err(TimedDequeueError::Failure)?;\n    }\n}\n",
    );
    let body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "PauseCoordinator::timed_dequeue");
    assert!(check_timed_dequeue(&body).is_err());
}

/// Killing fixture: the return attachment sits in a later item while
/// the scheduling body only resolves; the ordinary body is complete.
#[test]
fn scheduling_contract_check_rejects_attach_outside() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn attach_targets_observed_with() {\n    attach_targets_observed_with_roots(slots, StaticRoots::Detailed, x);\n}\n\nfn attach_targets_observed_with_roots_journal() {\n    targets.collect::<Result<Vec<_>>>()?;\n}\n\nfn innocent_later_item() {\n    attach(slot_return, slot, slot_attach_point(slot));\n}\n",
    );
    let ordinary =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn attach_targets_observed_with");
    let journal = split_sources::item_inner_at(
        dir.path(),
        "src/fx.rs",
        "fn attach_targets_observed_with_roots_journal",
    );
    assert!(check_scheduling_contract(&ordinary, &journal).is_err());
}

/// Killing fixture: the constructor body is empty while the cookie
/// construction sits in a later item.
#[test]
fn cookie_check_rejects_cookie_outside_constructor() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn slot_attach_point() {\n}\n\nfn innocent_later_item() {\n    let _ = Point { cookie: Some(attach_cookie(slot.index, slot.descriptor_index)), };\n}\n\nstruct Session;\n\nimpl Session {\n    fn attach_targets(&self) {\n        prog.attach([point], 0);\n    }\n}\n",
    );
    let constructor = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn slot_attach_point");
    let attach_targets =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::attach_targets");
    assert!(check_cookie_sections(&constructor, &attach_targets).is_err());
}

/// Killing fixture: the wrapper body differs while the expected text
/// sits in a later item.
#[test]
fn abi_check_rejects_wrapper_body_moved_out() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn prepare_qualification_identity() {\n    something_else();\n}\n\nfn innocent_later_item() {\n    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD);\n}\n",
    );
    let body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn prepare_qualification_identity");
    assert!(check_abi_wrapper(&body).is_err());
}

/// Killing fixture: the tick dispatch sits in a later item while the
/// profile body only owns the collection.
#[test]
fn profile_check_rejects_dispatch_outside_profile() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn capture_profile() {\n    let mut collection = metrics::CaptureCollection::new(counter_inputs);\n    let tick = 1;\n    let mut finish_context = 2;\n    fn run_terminal() {}\n}\n\nfn innocent_later_item() {\n    profile_tick_snapshot(tick_frame, snapshot_cache, || {\n    });\n    collection.fresh(x);\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_profile");
    assert!(check_profile_run(&body).is_err());
}

/// Killing fixture: the terminal dispatch sits in a later item while
/// the acquire body only binds the reader.
#[test]
fn projection_check_rejects_dispatch_outside_acquire() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct CaptureCollection;\n\nimpl CaptureCollection {\n    pub(crate) fn fresh(&self) {\n        self.acquire(session, plan, pins, profile, false);\n    }\n\n    pub(crate) fn terminal(&self) {\n        self.acquire(session, plan, pins, profile, true);\n    }\n\n    fn acquire(&self) {\n        let binding = session.counter_reader_binding();\n        self.fresh_with(x);\n    }\n\n    fn fresh_with<B>(&self) {\n        match x {\n            Ok(None) => {\n                if self.counter.is_some() {}\n                legacy()?;\n                if !profile {\n                    kernel.ring_loss = 0;\n                }\n            }\n            binding => {\n                match y {\n                    Ok(Some(binding)) => acquire(binding, plan, pins, limits, reserve),\n                    Err(ReadStage::BankQuarantined) => {}\n                    Err(_) => Err(ReadStage::BankRouting),\n                }\n            }\n        }\n    }\n\n    fn terminal_with<B>(&self) {\n        self.fresh_with(x);\n    }\n\n    fn from_counter(snapshot: CounterSnapshot) {\n        let _ = !snapshot.has_data();\n        let _ = \"counter collection unavailable\";\n    }\n\n    fn innocent_later_item(&self) {\n        if terminal {\n        }\n        self.terminal_with(x);\n    }\n}\n",
    );
    let fresh = split_sources::item_inner_at(dir.path(), "src/fx.rs", "CaptureCollection::fresh");
    let terminal =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "CaptureCollection::terminal");
    let acquire =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "CaptureCollection::acquire");
    let fresh_with =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "CaptureCollection::fresh_with");
    let terminal_with =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "CaptureCollection::terminal_with");
    let from_counter =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "CaptureCollection::from_counter");
    assert!(
        check_projection_bodies(
            &fresh,
            &terminal,
            &acquire,
            &fresh_with,
            &terminal_with,
            &from_counter
        )
        .is_err()
    );
}

/// Killing fixture: the export markers sit in a later item while the
/// planning body is empty.
#[test]
fn export_check_rejects_markers_outside_planning() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Engine;\n\nimpl Engine {\n    fn push_export_site_work(&self) {\n    }\n\n    fn innocent_later_item(&self) {\n        export_attach_cookie(object.0, context_case_id, hook_id);\n        collected.required_seed_complete = false;\n        self.mark_partial();\n    }\n}\n",
    );
    let body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "Engine::push_export_site_work");
    assert!(check_export_planning(&body).is_err());
}

/// Killing fixture: the scope stamp sits in a later item while the
/// plan body only starts the witness.
#[test]
fn prearm_plan_check_rejects_stamp_outside_plan() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn discover_plan() {\n    prearm_witness::start();\n}\n\nfn innocent_later_item() {\n    set_scope_start_ns();\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn discover_plan");
    assert!(check_prearm_plan(&body).is_err());
}

/// Killing fixture: the finalizer sits in a later item while the
/// session body only finishes attempts.
#[test]
fn prearm_session_check_rejects_finalizer_outside_session() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Engine;\n\nimpl Engine {\n    fn start_session_with(&self) {\n        finish_start_capture_attempt(x);\n        Ok(session)\n    }\n\n    fn innocent_later_item(&self) {\n        finalize_prearm_witness(x);\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "Engine::start_session_with");
    assert!(check_prearm_session(&body).is_err());
}

/// Killing fixture: the start call sits in a later item before the
/// ready-line definition while the caller body is empty.
#[test]
fn run_order_check_rejects_call_outside_caller() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn capture_with_host() {\n}\n\nfn innocent_later_item() {\n    handle.start_session(policy, bytes, backend);\n}\n\nfn capture_ready_line() {\n}\n",
    );
    let caller = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_with_host");
    let caller_idx = split_sources::item_index_at(dir.path(), "src/fx.rs", "fn capture_with_host");
    let def_idx = split_sources::item_index_at(dir.path(), "src/fx.rs", "fn capture_ready_line");
    assert!(check_run_order(&caller, caller_idx, def_idx).is_err());
}

/// Killing fixture: the consumer markers sit in a later item while
/// the evidence signature and body are empty.
#[test]
fn consumer_check_rejects_markers_outside_evidence() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn evidence_for() {\n}\n\nfn innocent_later_item() {\n    let _ = Map {\n        facts: render::CaptureFacts,\n        table_entries: facts.table_entries(),\n        slots: facts.slots(),\n        active_slots: facts.active_slots(),\n        attach_gap_ms: facts.attach_gap_ms(),\n        loader_discovery: facts.loader_discovery(),\n        discovery: facts.discovery().clone(),\n        losses: facts.discovery_losses(),\n    };\n}\n",
    );
    let sig = split_sources::item_sig_at(dir.path(), "src/fx.rs", "fn evidence_for");
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn evidence_for");
    assert!(check_consumer_map(&sig, &body).is_err());
}

/// Killing fixture: the observed call sits in a later item while
/// the attach body only resolves.
#[test]
fn production_attach_check_rejects_call_outside_attach() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Session;\n\nimpl Session {\n    fn attach_targets(&self) {\n        let path = attach_path_for(slot.object);\n        let abi = abi_for(slot.object);\n        targets.collect::<Result<_>>()?;\n    }\n\n    fn innocent_later_item(&self) {\n        attach_targets_observed_with_roots(slots);\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "Session::attach_targets");
    assert!(check_production_attach_order(&body).is_err());
}

/// Killing fixtures: a second removal method, and a receipt-less drop from a
/// capture path.
#[test]
fn retirement_check_rejects_a_new_removal_path() {
    const TABLE: &str = "struct ViewTable;\n\nimpl ViewTable {\n    fn remove(&mut self, settled: &LeaderExitsSettled) {\n        self.views\n            .extract_if(.., |view| settled.names(view));\n    }\n\n    fn drop_inventory_owner(&mut self, owner: Id) {\n        self.views.retain(|view| view != owner);\n    }\n";
    let check = |extra: &str| {
        let dir = tempfile::tempdir().expect("fixture tempdir");
        write_fixture_file(&dir, "src/fx.rs", &format!("{TABLE}{extra}"));
        let items = split_sources::production_items_in_at(dir.path(), "src/fx.rs");
        let sig = split_sources::item_sig_at(dir.path(), "src/fx.rs", "ViewTable::remove");
        let sources = [("src/fx.rs".to_string(), format!("{TABLE}{extra}"))];
        check_retirements(&items, &sig, &sources)
    };
    check("}\n").unwrap();
    assert!(check("\n    fn evict(&mut self) {\n        self.views.pop();\n    }\n}\n").is_err());
    assert!(
        check("}\n\nfn capture(table: &mut ViewTable) {\n    table.drop_inventory_owner(1);\n}\n")
            .is_err()
    );
}

/// Killing fixture: the tick dispatch sits in a later item while
/// the loop body only ticks.
#[test]
fn loop_tick_check_rejects_dispatch_outside_loop() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn capture_profile() {\n    let tick = 1;\n    let mut finish_context = 2;\n    drain_capture_terminal_with(x);\n}\n\nfn innocent_later_item() {\n    capture_tick_with(x);\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_profile");
    assert!(
        check_capture_loop_tick(
            &body,
            "profile",
            "tracer: None,",
            "drain_events(",
            "collection.fresh("
        )
        .is_err()
    );
}

/// Killing fixture: the terminal publication sits in a later item
/// while the profile body ends early.
#[test]
fn profile_extras_check_rejects_publication_outside_profile() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn capture_profile() {\n    let tick = 1;\n    let mut finish_context = 2;\n    drain_capture_terminal_with(x);\n}\n\nfn innocent_later_item() {\n    let reports = snapshot.reports();\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_profile");
    assert!(check_profile_terminal_extras(&body).is_err());
}

/// Killing fixture: the trace seal sits in a later item while the
/// trace body ends early.
#[test]
fn trace_extras_check_rejects_seal_outside_trace() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn capture_trace() {\n    let tick = 1;\n    drain_capture_terminal_with(x);\n}\n\nfn innocent_later_item() {\n    evidence.settle_terminal(true);\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_trace");
    assert!(check_trace_terminal_extras(&body).is_err());
}

/// Killing fixture: the truncation emit sits in a later item while
/// the emit body is empty.
#[test]
fn trace_emit_check_rejects_emit_outside_emit() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn capture_trace() {\n}\n\nfn emit_trace_terminal() {\n}\n\nfn emit_trace_terminal_accounted() {\n    emit_trace_terminal(x);\n}\n\nfn innocent_later_item() {\n    emit_trace_line(x);\n}\n",
    );
    let trace_idx = split_sources::item_index_at(dir.path(), "src/fx.rs", "fn capture_trace");
    let emit = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn emit_trace_terminal");
    let emit_idx = split_sources::item_index_at(dir.path(), "src/fx.rs", "fn emit_trace_terminal");
    let accounted =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn emit_trace_terminal_accounted");
    let accounted_idx =
        split_sources::item_index_at(dir.path(), "src/fx.rs", "fn emit_trace_terminal_accounted");
    assert!(check_trace_emit_order(trace_idx, &emit, emit_idx, &accounted, accounted_idx).is_err());
}

/// Killing fixture: evidence calls without the owned coordinator
/// projection fail the callers check.
#[test]
fn evidence_callers_check_rejects_unprojected_call() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn capture_profile() {\n    evidence_for(a, s.snapshot(crate::events::TERMINAL_DRAIN_BOUND), b);\n    evidence_for(c, s.snapshot(crate::events::TERMINAL_DRAIN_BOUND), d);\n}\n\nfn capture_trace() {\n    evidence_for(e, s.snapshot(crate::events::TERMINAL_DRAIN_BOUND), f);\n}\n",
    );
    let profile = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_profile");
    let trace = split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn capture_trace");
    assert!(check_evidence_callers(&profile, &trace).is_err());
}

/// Killing fixture: the seal facts sit in a later item while the
/// seal body only heads.
#[test]
fn handoff_check_rejects_facts_outside_seal() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "fn seal_owned_handoff_profile() {\n    frame.heading();\n}\n\nfn innocent_later_item() {\n    let facts = context.engine.capture_facts();\n}\n",
    );
    let body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "fn seal_owned_handoff_profile");
    assert!(check_handoff_seal(&body).is_err());
}

/// A harmless filename mention in a non-root chunk resolves
/// precisely per chunk (no canonical inclusion), while a joined
/// split would reject it on the substring backstop.
#[test]
fn canonical_check_scans_each_chunk_separately() {
    let chunks = vec![
        split_sources::Chunk {
            file: "src/semantic_capture.rs".to_string(),
            text: "fn root() {}\n".to_string(),
        },
        split_sources::Chunk {
            file: "src/semantic_capture/part.rs".to_string(),
            text: "fn helper() {\n    let _ = \"see part/tests.rs for details\";\n}\n".to_string(),
        },
    ];
    assert!(check_canonical_per_chunk(&chunks));
}

/// Killing fixture: a non-canonical tests.rs reference in a chunk
/// fails the per-chunk canonical check.
#[test]
fn canonical_check_rejects_reference_per_chunk() {
    let chunks = vec![split_sources::Chunk {
        file: "src/semantic_capture.rs".to_string(),
        text: "fn root() {}\n#[path = \"semantic_capture/tests.rs\"]\nmod alias;\n".to_string(),
    }];
    assert!(!check_canonical_per_chunk(&chunks));
}
