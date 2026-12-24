
/// The diagnostic decoder/walkers are verified once per load only as
/// GLOBAL functions; a STATIC helper would be re-explored per caller
/// state and could exceed the oldest supported verifier's budget again.
/// The inventory freeze pins their names, this pins their linkage, with
/// negative controls for a STATIC ELF binding and BTF record. Under
/// `unsafe-unvalidated-metadata` the embedded object is the diagnostic one.
#[test]
fn diagnostic_helpers_require_global_linkage() {
    let directory = tempfile::tempdir().expect("temporary linkage object");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let variant = if cfg!(feature = "unsafe-unvalidated-metadata") {
        "unsafe"
    } else {
        "default"
    };
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "tests/python/test_diagnostic_linkage.py", "--object"])
        .arg(&object)
        .args(["--variant", variant])
        .output()
        .expect("execute diagnostic linkage contracts");
    assert!(
        output.status.success(),
        "diagnostic linkage contracts: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn descriptor_cookie_and_consumers_source_guard_rejects_contract_regressions() {
    let ordinary = split_sources::item_inner("src/attach.rs", "fn attach_targets_observed_with");
    let journal = split_sources::item_inner(
        "src/attach.rs",
        "fn attach_targets_observed_with_roots_journal",
    );
    let constructor = split_sources::item_inner("src/attach.rs", "fn slot_attach_point");
    let attach_targets_body = split_sources::item_inner("src/attach.rs", "Session::attach_targets");
    let ebpf = read("crates/ebpf/src/main.rs");
    let owner = read("crates/ebpf/native/task_owner.c");
    let flow = split_sources::read("crates/ebpf-common/src/object_flow.rs");

    assert_static_descriptor_cookie_contract(
        ordinary,
        journal,
        constructor,
        attach_targets_body,
        &ebpf,
        &owner,
        flow,
    )
    .unwrap();
    let return_attach = "attach(slot_return, slot, slot_attach_point(slot))";
    let entry_attach = "attach(program, slot, slot_attach_point(slot))";
    let late_return = journal
        .replacen(return_attach, "missing_return()", 1)
        .replacen(entry_attach, &format!("{entry_attach}; {return_attach}"), 1);
    for (mutant, reason) in [
        (late_return, "return-before-entry attachment"),
        (
            journal.replacen("\"p11_return\"", "\"p11_entry\"", 1),
            "selected return root",
        ),
        (
            journal.replacen("!return_attached.contains(&slot.index)", "false", 1),
            "return failure entry suppression",
        ),
    ] {
        assert_ne!(mutant, journal, "{reason} mutation changes the scheduler");
        let error = assert_static_descriptor_cookie_contract(
            ordinary,
            &mutant,
            constructor,
            attach_targets_body,
            &ebpf,
            &owner,
            flow,
        )
        .expect_err("the actual scheduler mutation must violate its contract");
        assert!(error.contains(reason), "{reason}: {error}");
    }
    let remove_start = between(
        &owner,
        "static __always_inline long start_remove_reason",
        "__attribute__((noinline)) long p11_owner_start_remove(",
    );
    let slot_bound = "key->slot >= P11SCOPE_OWNER_SLOT_BOUND || key->pad";
    for (marker, replacement, reason) in [
        (slot_bound, "key->pad", "omitted slot bound"),
        (
            slot_bound,
            "key->slot >= P11SCOPE_OWNER_SLOT_BOUND && key->pad",
            "bypassed slot bound",
        ),
        (
            slot_bound,
            "key->slot >= P11SCOPE_OWNER_SLOT_BOUND",
            "omitted key pad check",
        ),
        (
            "if (!start_key_valid(owner, key)) {",
            "if (0) {",
            "bypassed key validation",
        ),
        (
            "long rc = remove_start(ctl, owner, key, reason);",
            "long rc = 0;",
            "skipped START retirement",
        ),
        (
            "long rc = remove_start(ctl, owner, key, reason);",
            "long rc = remove_start(ctl, owner, key, P11_OWNER_START_REASON_RETURN);",
            "discarded retirement reason",
        ),
    ] {
        assert_eq!(
            remove_start.matches(marker).count(),
            1,
            "{reason} must target the actual shared removal helper"
        );
        let changed_remove = remove_start.replacen(marker, replacement, 1);
        assert_ne!(
            changed_remove, remove_start,
            "{reason} mutation must change the remover"
        );
        let changed_owner = owner.replacen(remove_start, &changed_remove, 1);
        assert_ne!(changed_owner, owner, "{reason} must change the real source");
        assert!(
            assert_static_descriptor_cookie_contract(
                ordinary,
                journal,
                constructor,
                attach_targets_body,
                &ebpf,
                &changed_owner,
                flow,
            )
            .is_err(),
            "native START remover must reject {reason}"
        );
    }
    for (forwarding, replacements, contract) in [
        (
            "return start_remove_reason(key, required, P11_OWNER_START_REASON_RETURN);",
            [
                "return 0;",
                "return start_remove_reason(key, P11_OWNER_START_REASON_RETURN, required);",
                "return start_remove_reason(key, required, P11_OWNER_START_REASON_EXEC_EXIT);",
            ],
            "ordinary START remove forwarding",
        ),
        (
            "return start_remove_reason(key, required, reason);",
            [
                "return 0;",
                "return start_remove_reason(key, reason, required);",
                "return start_remove_reason(key, required, P11_OWNER_START_REASON_RETURN);",
            ],
            "journal START remove forwarding",
        ),
    ] {
        assert_eq!(owner.matches(forwarding).count(), 1, "{contract} is unique");
        for replacement in replacements {
            let changed_owner = owner.replacen(forwarding, replacement, 1);
            assert_ne!(
                changed_owner, owner,
                "{contract} mutation changes real code"
            );
            let error = assert_static_descriptor_cookie_contract(
                ordinary,
                journal,
                constructor,
                attach_targets_body,
                &ebpf,
                &changed_owner,
                flow,
            )
            .expect_err("bypassed or swapped START forwarding must fail");
            assert!(error.contains(contract), "{contract}: {error}");
        }
    }
    let dropped_return_descriptor = constructor.replacen(
        "cookie: Some(attach_cookie(slot.index, slot.descriptor_index)),",
        "cookie: Some(attach_cookie(slot.index, 0)),",
        1,
    );
    assert!(
        assert_static_descriptor_cookie_contract(
            ordinary,
            journal,
            &dropped_return_descriptor,
            attach_targets_body,
            &ebpf,
            &owner,
            flow,
        )
        .is_err(),
        "the return attach site must carry the descriptor word"
    );

    let overwrite = ebpf.replacen(
        ".insert(key, &one, aya_ebpf::bindings::BPF_NOEXIST as u64)",
        ".insert(key, &one, 0)",
        1,
    );
    assert_ne!(
        overwrite, ebpf,
        "RV_COUNTS overwrite mutation must change the source"
    );
    assert!(
        assert_static_descriptor_cookie_contract(
            ordinary,
            journal,
            constructor,
            attach_targets_body,
            &overwrite,
            &owner,
            flow,
        )
        .is_err(),
        "an RV_COUNTS create that may overwrite a concurrent row must be rejected"
    );
    let high_word_stats = ebpf.replacen(
        "if let Some(stats) = STATS.get_ptr_mut(slot) {",
        "if let Some(stats) = STATS.get_ptr_mut(cookie_descriptor(cookie_of(&ctx))) {",
        1,
    );
    assert!(
        assert_static_descriptor_cookie_contract(
            ordinary,
            journal,
            constructor,
            attach_targets_body,
            &high_word_stats,
            &owner,
            flow,
        )
        .is_err(),
        "a slot consumer must not use the descriptor word"
    );

    let no_count_only_fallback =
        ebpf.replacen(".unwrap_or(SlotSemantics::COUNT_ONLY)", ".unwrap()", 1);
    assert!(
        assert_static_descriptor_cookie_contract(
            ordinary,
            journal,
            constructor,
            attach_targets_body,
            &no_count_only_fallback,
            &owner,
            flow,
        )
        .is_err(),
        "a missing descriptor must remain count-only"
    );

    let template_second_start = ebpf
        .find("pub fn p11_entry_template_second(ctx: ProbeContext) -> u32 {")
        .expect("template-second entry must exist");
    let template_second_end = ebpf[template_second_start..]
        .find("fn record_aggregate_start(")
        .map(|offset| template_second_start + offset)
        .expect("template-second entry must end before record_aggregate_start");
    let template_second = &ebpf[template_second_start..template_second_end];
    let low_word_slot = "        slot,\n        _pad: 0,";
    assert_eq!(
        template_second.matches(low_word_slot).count(),
        1,
        "the negative control must target exactly the template-second key"
    );
    let mutated_template_second = template_second.replacen(
        low_word_slot,
        "        slot: cookie_descriptor(cookie_of(&ctx)),\n        _pad: 0,",
        1,
    );
    assert_ne!(
        template_second, mutated_template_second,
        "the template-second negative control must actually change the source"
    );
    let template_second_high_word_slot = format!(
        "{}{}{}",
        &ebpf[..template_second_start],
        mutated_template_second,
        &ebpf[template_second_end..]
    );
    let bypassed_primary_semantics = ebpf.replacen(
        "    let semantics = if count_only {\n        SlotSemantics::COUNT_ONLY\n    } else {\n        semantics_of(&ctx)\n    };\n    if let Some(value) = capture_scalar(&ctx, semantics.session_arg, layout, start) {",
        "    let semantics = SlotSemantics::COUNT_ONLY;\n    if let Some(value) = capture_scalar(&ctx, semantics.session_arg, layout, start) {",
        1,
    );
    assert_eq!(
        [
            assert_static_descriptor_cookie_contract(
                ordinary,
                journal,
                constructor,
                attach_targets_body,
                &template_second_high_word_slot,
                &owner,
                flow,
            )
            .is_err(),
            assert_static_descriptor_cookie_contract(
                ordinary,
                journal,
                constructor,
                attach_targets_body,
                &bypassed_primary_semantics,
                &owner,
                flow,
            )
            .is_err(),
        ],
        [true, true],
        "the template-tail slot and every descriptor consumer must use the shared cookie path"
    );
}

#[test]
fn compiled_birth_and_interface_name_contracts() {
    let directory = tempfile::tempdir().expect("temporary discovery-flow object");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let variant = if cfg!(feature = "unsafe-unvalidated-metadata") {
        "unsafe"
    } else {
        "default"
    };
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-I",
            "tests/python/test_discovery_flow_object.py",
            "--object",
        ])
        .arg(&object)
        .args(["--variant", variant])
        .output()
        .expect("execute compiled birth and interface-name contracts");
    assert!(
        output.status.success(),
        "discovery-flow contracts: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn live_discovery_host_contract_is_opaque_fixed_purpose_and_owned_child_only() {
    let attach = split_sources::read_ordered("src/attach.rs");
    // The scope owner: the publisher and the module that holds its maps.
    let scope = [
        split_sources::read("src/scope.rs"),
        split_sources::read("src/bpf_maps/scope_filter.rs"),
    ]
    .concat();
    let events = split_sources::read("src/events.rs").to_owned();
    let hooks = read("src/discovery/hooks.rs");
    let engine = split_sources::read("src/discovery/engine.rs").to_owned();
    let library = read("src/lib.rs");
    let main = read("src/main.rs");
    // The pause owner: the coordinator and the module that holds its map.
    let pause = [
        split_sources::read("src/discovery/pause.rs"),
        split_sources::read("src/discovery/pause/cell.rs"),
    ]
    .concat();
    let bodies = LiveDiscoveryBodies::real();
    let timed =
        split_sources::item_inner("src/discovery/pause.rs", "PauseCoordinator::timed_dequeue");

    assert_live_discovery_host_contract(&bodies, &attach, &scope, &events, &hooks, &engine, &main)
        .unwrap();
    assert_owned_run_pause_internal_contract(
        timed, &attach, &events, &engine, &library, &main, &pause,
    )
    .unwrap();

    let assert_rejects_bodies_mutation = |mutant: &LiveDiscoveryBodies, message: &str| {
        assert!(
            assert_live_discovery_host_contract(
                mutant, &attach, &scope, &events, &hooks, &engine, &main,
            )
            .is_err(),
            "{message}"
        );
    };
    let mut missing_pair_slot_set = bodies.clone();
    missing_pair_slot_set.pair = bodies.pair.replacen(
        "write(state, PAIR_CALLS_SECOND_SLOT)?;",
        "write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
        1,
    );
    assert_rejects_bodies_mutation(
        &missing_pair_slot_set,
        "PAIR_CALLS slot 0 publication must be required",
    );
    let mut missing_retired_slot_read = bodies.clone();
    missing_retired_slot_read.tail = bodies.tail.replacen(
        "read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;",
        "read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
        1,
    );
    assert_rejects_bodies_mutation(
        &missing_retired_slot_read,
        "TAIL_CALLS retired slot readback must be required",
    );
    let mut missing_worker_readback = bodies.clone();
    missing_worker_readback.tail = bodies.tail.replacen(
        "if actual_worker != Some(worker_id)",
        "if actual_second != Some(worker_id)",
        1,
    );
    assert_rejects_bodies_mutation(
        &missing_worker_readback,
        "TAIL_CALLS worker readback must be required",
    );
    let mut unpinned_selected_scope = bodies.clone();
    unpinned_selected_scope.prepare_inner =
        bodies
            .prepare_inner
            .replacen("NonZeroU32::new(pin.pid())", "NonZeroU32::new(0)", 1);
    assert_rejects_bodies_mutation(
        &unpinned_selected_scope,
        "selected scope must come from the owned-process pin",
    );
    let mut worker_attach = bodies.clone();
    worker_attach.production = bodies.production.replacen(
        "attach(program, slot, slot_attach_point(slot))",
        "attach(\"interface_list_worker\", slot, slot_attach_point(slot))",
        1,
    );
    assert_ne!(
        bodies.production, worker_attach.production,
        "worker attach-site mutation must apply"
    );
    assert_eq!(
        assert_live_discovery_host_contract(
            &worker_attach,
            &attach,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
        )
        .unwrap_err(),
        "interface-list worker must be loaded but never attached"
    );
    let mut benign_worker_comment = bodies.clone();
    benign_worker_comment.production = bodies.production.replacen(
        "fn attach_targets_with(",
        "fn attach_targets_with(/* interface_list_worker remains unattached */",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &benign_worker_comment,
            &attach,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
        )
        .is_ok(),
        "a benign worker comment must not count as an attachment"
    );
    let mut swapped_worker_fd = bodies.clone();
    swapped_worker_fd.tail_pub = bodies.tail_pub.replacen(
        "tails.set(slot, &worker_fd, 0)?;",
        "tails.set(slot, &second_fd, 0)?;",
        1,
    );
    assert_ne!(
        bodies.tail_pub, swapped_worker_fd.tail_pub,
        "worker FD swap mutation must apply"
    );
    assert_rejects_bodies_mutation(
        &swapped_worker_fd,
        "TAIL_CALLS slot 0 must retain the loaded worker FD",
    );
    let mut swapped_second_fd = bodies.clone();
    swapped_second_fd.tail_pub = bodies.tail_pub.replacen(
        "pairs.set(slot, &second_fd, 0)?;",
        "pairs.set(slot, &worker_fd, 0)?;",
        1,
    );
    assert_ne!(
        bodies.tail_pub, swapped_second_fd.tail_pub,
        "second FD swap mutation must apply"
    );
    assert_rejects_bodies_mutation(
        &swapped_second_fd,
        "PAIR_CALLS slot 0 must retain the loaded template-second FD",
    );

    let public_run = library.replacen("pub(crate) mod run;", "pub mod run;", 1);
    assert!(
        assert_owned_run_pause_internal_contract(
            timed,
            &attach,
            &events,
            &engine,
            &public_run,
            &main,
            &pause,
        )
        .is_err(),
        "Task 7 must not broaden the public library surface"
    );

    let public_ebpf = attach.replacen("pub(crate) ebpf: Ebpf,", "pub ebpf: Ebpf,", 1);
    assert!(
        assert_live_discovery_host_contract(
            &bodies,
            &public_ebpf,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
        )
        .is_err(),
        "a mutable Ebpf must not escape to the binary or external callers"
    );
    let fabricated = attach.replacen("    pub(super) tgid: u32,", "    pub tgid: u32,", 1);
    assert!(
        assert_live_discovery_host_contract(
            &bodies,
            &fabricated,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
        )
        .is_err(),
        "the owned capability fields must remain opaque"
    );
    let armed_engine = engine.replacen(
        "self.start_session_with(policy, None, None, ring_bytes, backend)",
        "self.start_owned_session(policy, child, backend)",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &bodies,
            &attach,
            &scope,
            &events,
            &hooks,
            &armed_engine,
            &main,
        )
        .is_err(),
        "ordinary start must not gain an owned pause capability"
    );
    let shared_malformed = events.replacen(
        "pub(crate) type OwnedDiscoveryDrain = DiscoveryDrain<aya::maps::RingBuf<MapData>>;",
        "pub(crate) type OwnedDiscoveryDrain = GenericDrain<aya::maps::RingBuf<MapData>>;",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &bodies,
            &attach,
            &scope,
            &shared_malformed,
            &hooks,
            &engine,
            &main,
        )
        .is_err(),
        "DISCOVERY must keep its own retained fixed-purpose drain owner"
    );
    let mut drifted_cgroup_metadata = bodies.clone();
    drifted_cgroup_metadata.base = bodies.base.replacen(
        "map_metadata(MapType::CgroupArray, 4, 4, 1, 0)",
        "map_metadata(MapType::CgroupArray, 4, 8, 1, 0)",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &drifted_cgroup_metadata,
            &attach,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
        )
        .is_err(),
        "CGROUP_FILTER value-width drift must fail the exact metadata contract"
    );
    let mut skipped_policy_barrier = bodies.clone();
    skipped_policy_barrier.prepare_inner = bodies.prepare_inner.replacen(
        "validate_policy_maps(&ebpf, object_has_unsafe)",
        "skip_policy_validation(&ebpf, object_has_unsafe)",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &skipped_policy_barrier,
            &attach,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
        )
        .is_err(),
        "policy-map metadata must be validated before publication"
    );
    let mut build_wide_gate = bodies.clone();
    build_wide_gate.prepare_inner = bodies.prepare_inner.replacen(
        "identity_gate_required(counter.is_some())",
        "LOADER_GATE_BUILD",
        1,
    );
    assert_ne!(
        bodies.prepare_inner, build_wide_gate.prepare_inner,
        "build-wide gate mutation must apply"
    );
    assert_rejects_bodies_mutation(
        &build_wide_gate,
        "the PrepareIdentity arm must derive the gate per object",
    );
    let second_start_route = engine.replacen(
        "                Session::start_for_capture(\n",
        "                Session::start_for_capture(\n                Session::start_for_capture(\n",
        1,
    );
    assert_ne!(
        engine, second_start_route,
        "second start-route mutation must apply"
    );
    assert_eq!(
        assert_live_discovery_host_contract(
            &bodies,
            &attach,
            &scope,
            &events,
            &hooks,
            &second_start_route,
            &main,
        )
        .unwrap_err(),
        "Engine must own one shared Session::start route and one owned-child capability caller"
    );
    let escaped_counter_route = main.replacen(
        "fn main() {",
        "fn main() {\n    let _ = Session::start_counter(",
        1,
    );
    assert_ne!(
        main, escaped_counter_route,
        "escaped counter-route mutation must apply"
    );
    assert_eq!(
        assert_live_discovery_host_contract(
            &bodies,
            &attach,
            &scope,
            &events,
            &hooks,
            &engine,
            &escaped_counter_route,
        )
        .unwrap_err(),
        "Engine must own one shared Session::start route and one owned-child capability caller"
    );
}

#[test]
fn live_discovery_bpf_classification_is_exact_and_output_only() {
    let source = read("crates/ebpf/src/main.rs");
    let owner = read("crates/ebpf/native/task_owner.c");
    assert_discovery_owner_seam(&source, &owner).unwrap();
    let classifier = between(
        &source,
        "fn classify_direct_interface(",
        "#[inline(never)]\nfn emit_export(",
    );
    assert!(
        classifier.contains("let mut bytes = [0u8; 9];"),
        "the ninth byte must distinguish an exact standard name from a longer prefix"
    );
    assert!(
        classifier.contains("read == 8 && bytes[..8] == *b\"PKCS 11\\0\""),
        "interface classification must require the exact eight-byte string"
    );

    let export_symbol = between(
        &source,
        "fn export_symbol_id(cookie: u64)",
        "fn export_state_key<",
    );
    assert!(export_symbol.contains("decode_export_attach_cookie(cookie)?"));
    assert!(!export_symbol.contains("as u32"));
    let export_key = between(&source, "fn export_state_key<", "fn insert_export_state(");
    assert_eq!(export_key.matches("bpf_get_attach_cookie").count(), 1);
    assert!(export_key.contains("export_symbol_id(attach_cookie)?"));
    assert!(export_key.contains("attach_cookie,"));
    let export_planning =
        split_sources::item_inner("src/discovery/engine.rs", "Engine::push_export_site_work");
    check_export_planning(export_planning).unwrap();

    let function_return = between(
        &source,
        "pub fn function_list_return(ctx: RetProbeContext) -> u32 {",
        "#[uprobe]\npub fn interface_list_entry",
    );
    assert!(function_return.contains("export_symbol_id(key.attach_cookie)"));
    assert!(!function_return.contains("key.attach_cookie as u32"));

    let listed = between(
        &source,
        "pub fn interface_list_return(ctx: RetProbeContext) -> u32 {",
        "#[uretprobe]\npub fn interface_list_worker",
    );
    assert!(!listed.contains("while interface_index < 16"));
    assert!(!listed.contains("classify_direct_interface("));
    for marker in [
        "let active_count = count.min(u64::from(DISCOVERY_INTERFACES));",
        "if active_count == 0",
        "if state.arg0 == 0",
        "checked_add((active_count - 1) * layout.interface().stride as u64)",
        "interface_continuation_pack(count, 0, symbol_id)",
        "export_symbol_id(entry_key.attach_cookie)",
        "take_export_state(&ctx, scope.is_some())",
        "StateKey {",
        "attach_cookie: 0",
        "BPF_NOEXIST",
        "TAIL_CALLS.tail_call(&ctx, TAIL_CALLS_INTERFACE_WORKER_SLOT)",
        "fail_export_state(&key)",
    ] {
        assert!(listed.contains(marker), "return contract misses {marker}");
    }

    let worker = between(
        &source,
        "pub fn interface_list_worker(ctx: RetProbeContext) -> u32 {",
        "#[uprobe]\npub fn interface_entry",
    );
    assert_eq!(
        worker.matches("classify_direct_interface(").count(),
        1,
        "worker must own the sole direct classifier call"
    );
    assert!(
        !worker.contains("export_state_key(&ctx)"),
        "worker must use a fixed zero-cookie state key"
    );
    for marker in [
        "StateKey {",
        "pid_tgid: helpers::bpf_get_current_pid_tgid()",
        "attach_cookie: 0",
        "interface_continuation_unpack(state.arg1)",
        "owned_discovery_get(&key, true)",
        "DISCOVERY_INTERFACES",
        "(u64::from(symbol_id) << 32)",
        "if active_count == 0",
        "checked_mul(layout.interface().stride as u64)",
        "interface_continuation_next(state.arg1)",
        "BPF_EXIST",
        "TAIL_CALLS.tail_call(&ctx, TAIL_CALLS_INTERFACE_WORKER_SLOT)",
        "fail_export_state(&key)",
        "finish_export_state(&key)",
    ] {
        assert!(worker.contains(marker), "worker contract misses {marker}");
    }

    assert!(source.contains("while pointer_index < 104"));

    for path in ["src/trace.rs", "src/output.rs"] {
        assert!(
            !read(path).contains("send_signal_rc"),
            "private helper result escaped into {path}"
        );
    }
    // Split-aware: the renderer implementation moved to src/render/*.rs
    // (M1.12), so the root alone no longer covers it. MID_FLIGHT_REASON
    // lives only in the children; if the read ever regresses to the
    // root file, the routing assertion fails closed.
    let render = split_sources::read("src/render.rs");
    assert!(
        render.contains("MID_FLIGHT_REASON"),
        "split-aware render read must see child-only implementation text"
    );
    assert!(
        !render.contains("send_signal_rc"),
        "private helper result escaped into src/render.rs"
    );
}
