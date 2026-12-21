use crate::discovery::caller_registry::instance_input::{
    AdmittedInstance, AdmittedInstanceCall, InstanceRecord, InstanceSemanticRecord,
    MAX_INSTANCE_NEGATIVE_SCOPES, MAX_REGISTRY_INSTANCES,
};
use crate::semantics_edge::resource_tests::{Memory, measure, run_child};
use std::mem::size_of;

/// H3-MEM measurement classification: five disjoint labels over one stage,
/// so verdicts never conflate requested bytes with process RSS again.
/// - `peak_live_retained_bytes`: requested bytes still live at stage end
///   (bounded peak-tracker stages only).
/// - `peak_transient_bytes`: peak minus live — temporaries freed inside
///   the stage (bounded stages only).
/// - `cumulative_requested_bytes`: every request summed, temporaries and
///   realloc destinations included; always covers the peak.
/// - `allocator_and_fixture_rss_bytes`: whole-process peak RSS — the test
///   binary baseline plus every fixture — never a requested-bytes input.
/// - `kernel_map_payload_bytes`: mmap-reserved bytes after the stage (the
///   large-request path); retained heap is the allocator delta, not a sum.
///
/// Shared borrows (`Arc` clones) request nothing; only physical copies and
/// owned nodes (BTree, buffers, sorts' scratch) count. In-place sorts and
/// the churn rounds' fresh presentations are inside measured stages, so the
/// labels cover old+new presentations, emitter indexes and encoding buffers.
fn classify_small_stage(
    name: &str,
    peak: &crate::test_alloc::RequestedAllocationPeak,
    allocation_requests: usize,
    cumulative_requested_bytes: usize,
    before: Memory,
    after: Memory,
) -> serde_json::Value {
    assert!(
        !peak.incomplete,
        "{name}: peak tracker overflowed; use unbounded `measure`"
    );
    assert!(
        peak.live_bytes <= peak.peak_bytes,
        "{name}: live {} exceeds peak {}",
        peak.live_bytes,
        peak.peak_bytes
    );
    assert!(
        peak.peak_bytes <= cumulative_requested_bytes,
        "{name}: peak {} exceeds cumulative requested {cumulative_requested_bytes}",
        peak.peak_bytes
    );
    let before_json = before.json();
    let after_json = after.json();
    serde_json::json!({
        "stage": name,
        "classification": {
            "peak_live_retained_bytes": peak.live_bytes,
            "peak_transient_bytes": peak.peak_bytes - peak.live_bytes,
            "cumulative_requested_bytes": cumulative_requested_bytes,
            "allocation_requests": allocation_requests,
            "realloc_overlap_bytes": peak.realloc_overlap_bytes,
            "allocator_heap_used_delta_bytes": after_json["glibc_heap_used_bytes"].as_u64().unwrap() as i128
                - before_json["glibc_heap_used_bytes"].as_u64().unwrap() as i128,
            "allocator_mmap_reserved_delta_bytes": after_json["glibc_mmap_reserved_bytes"].as_u64().unwrap() as i128
                - before_json["glibc_mmap_reserved_bytes"].as_u64().unwrap() as i128,
            "allocator_and_fixture_rss_bytes": after_json["process_peak_rss_bytes"],
            "kernel_map_payload_bytes": after_json["glibc_mmap_reserved_bytes"],
        },
    })
}

/// One bounded stage under both instruments plus process snapshots: the
/// value, its peak report (for the existing live/peak assertions), and a
/// stage object carrying the five classification labels.
fn measure_classified<T>(
    name: &str,
    run: impl FnOnce() -> T,
) -> (
    T,
    crate::test_alloc::RequestedAllocationPeak,
    serde_json::Value,
) {
    let before = Memory::read();
    let (value, peak, allocs, requested) = crate::test_alloc::counted_peak_during(run);
    let after = Memory::read();
    let stage = classify_small_stage(name, &peak, allocs, requested, before, after);
    (value, peak, stage)
}

/// One scripted caller (`ScriptedSource` pin `(u32, u64)`) holds this many
/// pool bytes as its process-custody lease since 234d2a32: arc pin (32) +
/// arc charge (32) + 2*pad (64) + inline (32). Exact-capacity reference
/// limits and pristine-pool pins must cover live custody (see a05babfe).
const ONE_CALLER_CUSTODY_BYTES: usize = 160;

/// Classify an unbounded `measure` stage in place. No live/peak split
/// exists here — the 8192-block tracker would overflow on a 4096-row
/// tree — so retained is labeled as the allocator heap-delta estimate it
/// is, never as requested-live. Returns nothing; the stage keeps its
/// existing keys and gains `classification`.
fn classify_large_stage(stage: &mut serde_json::Value) {
    let requested = stage["requested_allocation_bytes"].as_u64().unwrap();
    let heap_delta = stage["delta"]["glibc_heap_used_delta_bytes"]
        .as_i64()
        .unwrap();
    let mmap_delta = stage["delta"]["glibc_mmap_reserved_delta_bytes"]
        .as_i64()
        .unwrap();
    stage["classification"] = serde_json::json!({
        "peak_live_retained_bytes": serde_json::Value::Null,
        "peak_live_retained_note": "unbounded stage: no live/peak split; retained is the heap-delta estimate below",
        "peak_transient_bytes": serde_json::Value::Null,
        "cumulative_requested_bytes": requested,
        "retained_heap_delta_estimate_bytes": heap_delta.max(0),
        "allocator_mmap_reserved_delta_bytes": mmap_delta,
        "allocator_and_fixture_rss_bytes": stage["after"]["process_peak_rss_bytes"],
        "kernel_map_payload_bytes": stage["after"]["glibc_mmap_reserved_bytes"],
    });
}

#[test]
fn native_semantic_resource_projection_agrees_and_freezes() {
    use crate::semantics_edge::resources::*;
    let (mut h, caller, module) = single_edge();
    let domain = NativeDomainId::mint();
    let key = instance_key(domain, instance_router_ids(domain, 1)[0], &module);
    let historical = MECHANISM_CHARGE
        + CATEGORY_CHARGE
        + 2 * FUNCTION_CHARGE
        + "C_SignInitC_Sign".len()
        + 2 * OWNED_ALLOCATION_PADDING
        + RETURN_CHARGE;
    let asynchronous = ASYNC_FACT_CHARGE
        + "C_SignEncryptUpdate".len()
        + OWNED_ALLOCATION_PADDING
        + 4 * 24
        + OWNED_ALLOCATION_PADDING;
    let limit = SEMANTIC_TRANSITION_SCRATCH
        + ONE_CALLER_CUSTODY_BYTES
        + 2 * REDUCER_BASE_CHARGE
        + historical
        + OPEN_BINDING_CHARGE
        + ACTIVE_MACHINE_CHARGE
        + asynchronous;
    h.coordinator_mut()
        .registry_mut()
        .reference_semantic_resource_limit(limit);
    h.observe_semantic(caller, &module, init("C_SignInit", 1, RSA_PSS, 100));
    h.observe_semantic(caller, &module, op("C_Sign", 1, 110));
    instance_register(&mut h, &key, caller, 100);
    instance_feed(&mut h, &key, caller, domain, 1, op("C_OpenSession", 7, 100));
    instance_feed(
        &mut h,
        &key,
        caller,
        domain,
        2,
        SemanticCall {
            capture: capture::MECHANISM_UNREADABLE,
            ..init("C_SignInit", 7, RSA_PSS, 110)
        },
    );
    instance_feed(
        &mut h,
        &key,
        caller,
        domain,
        3,
        SemanticCall {
            rv: CkRv::PENDING.0,
            ..op("C_SignEncryptUpdate", 7, 120)
        },
    );
    instance_feed(
        &mut h,
        &key,
        caller,
        domain,
        4,
        SemanticCall {
            target_function: crate::kinds::function_id("C_SignEncryptUpdate").unwrap(),
            async_value: 91,
            ..op("C_AsyncGetID", 7, 130)
        },
    );
    h.coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &module, 17, 130);
    h.commit();
    let registry = h.coordinator().registry();
    assert_eq!(
        registry
            .edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .completed(),
        1
    );
    assert!(
        registry
            .instance_semantic_edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .has_live_operations()
    );
    assert_eq!(registry.semantic_resource_snapshot().charged_bytes, limit);
    let presentation = Presentation::capture(h.coordinator(), "system", 0, 140, 1);
    let document = crate::inventory::render_json_from_presentation(&presentation);
    let budget = &document["budgets"]["instance_semantic_resources"];
    assert!(
        budget.is_object(),
        "production budget projection must publish actual shared resource charges"
    );
    assert_eq!(
        crate::inventory_events::started_payload("system", 0, &presentation)["limits"]["instance_semantic_resources"],
        limit
    );
    assert_eq!(
        budget,
        &serde_json::json!({
            "limit_bytes": limit, "charged_bytes": limit, "peak_charged_bytes": limit, "refused": 0,
            "occupancy": {
                "open_bindings": 1, "active_machines": 1, "pending_calls": 0, "detached_calls": 1,
                "mechanisms": 1, "operation_categories": 1, "provenance_functions": 2,
                "provenance_function_bytes": 16, "provenance_function_capacity_bytes": 16,
                "provenance_returns": 1, "async_function_bytes": 19, "async_function_capacity_bytes": 19,
                "origin_vectors": 1, "origin_elements": 2, "origin_capacity_elements": 4,
            }
        })
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("semantic-resource-events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 30, 5).unwrap();
    emit_snapshot_as_events(&mut writer, &presentation, 140).unwrap();
    let ended = crate::inventory_events::ended_payload(&presentation, 140, &writer);
    writer.finish(ended, 140).unwrap();
    let events: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for kind in ["snapshot", "ended"] {
        let event = events.iter().find(|event| event["kind"] == kind).unwrap();
        assert_eq!(
            &event["event"]["budgets"]["instance_semantic_resources"],
            budget
        );
    }
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let compact = format!("semantic {limit}/{limit}B peak={limit} refused=0");
    assert!(snapshot.contains(&compact));
    let frame = crate::inventory_dashboard::DisplayFrame {
        presentation: std::sync::Arc::new(presentation.clone()),
        log: crate::inventory_dashboard::LogTail::bounded().snapshot(),
    };
    let wide = String::from_utf8(render_frame(
        &frame,
        Viewport {
            width: 1400,
            height: 20,
        },
        &DashboardState::default(),
    ))
    .unwrap();
    assert!(wide.contains(&compact));
    for token in [
        "open=1",
        "active=1",
        "pending=0",
        "detached=1",
        "mechanisms=1",
        "categories=1",
        "functions=2",
        "function_bytes=16",
        "function_capacity=16",
        "returns=1",
        "async_bytes=19",
        "async_capacity=19",
        "origins=1",
        "origin_elements=2",
        "origin_capacity=4",
    ] {
        assert!(
            snapshot.contains(token),
            "snapshot resource occupancy {token}"
        );
        assert!(wide.contains(token), "dashboard resource occupancy {token}");
    }
    let narrow = String::from_utf8(render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 14,
        },
        &DashboardState::default(),
    ))
    .unwrap();
    assert!(narrow.contains(&compact));
    assert_eq!(narrow.lines().count(), 14);
    // A skipped affecting input frees live state, preserves historical
    // allocation and leaves the already published presentation immutable.
    instance_feed(
        &mut h,
        &key,
        caller,
        domain,
        5,
        SemanticCall {
            rv: CkRv::PENDING.0,
            ..init("C_SignInit", 8, RSA_PSS, 150)
        },
    );
    h.commit();
    assert_eq!(
        crate::inventory::render_json_from_presentation(&presentation),
        document
    );
    let after = crate::inventory::render_json_from_presentation(&Presentation::capture(
        h.coordinator(),
        "system",
        0,
        160,
        2,
    ));
    let current = &after["budgets"]["instance_semantic_resources"];
    assert_eq!(
        current["charged_bytes"],
        SEMANTIC_TRANSITION_SCRATCH
            + ONE_CALLER_CUSTODY_BYTES
            + 2 * REDUCER_BASE_CHARGE
            + historical
    );
    assert_eq!(current["peak_charged_bytes"], limit);
    assert_eq!(current["refused"], 1);
    for field in [
        "open_bindings",
        "active_machines",
        "pending_calls",
        "detached_calls",
        "async_function_bytes",
        "async_function_capacity_bytes",
        "origin_vectors",
        "origin_elements",
        "origin_capacity_elements",
    ] {
        assert_eq!(current["occupancy"][field], 0);
    }
    assert_eq!(current["occupancy"]["provenance_functions"], 2);
    assert_eq!(after["edges"][0]["entries"]["count"], 17);
    assert_eq!(after["semantic_edges"][0]["api_returns"]["count"], 5);
    let (empty, _, _) = single_edge();
    let empty = crate::inventory::render_json_from_presentation(&Presentation::capture(
        empty.coordinator(),
        "system",
        0,
        1,
        1,
    ));
    let budget = &empty["budgets"]["instance_semantic_resources"];
    assert_eq!(budget["limit_bytes"], SEMANTIC_RESOURCE_LIMIT);
    assert_eq!(
        budget["charged_bytes"],
        SEMANTIC_TRANSITION_SCRATCH + ONE_CALLER_CUSTODY_BYTES
    );
    assert_eq!(
        budget["peak_charged_bytes"],
        SEMANTIC_TRANSITION_SCRATCH + ONE_CALLER_CUSTODY_BYTES
    );
    assert_eq!(budget["refused"], 0);
    assert_eq!(budget["occupancy"].as_object().unwrap().len(), 15);
    assert!(
        budget["occupancy"]
            .as_object()
            .unwrap()
            .values()
            .all(|v| v == 0)
    );
}

#[test]
fn native_semantic_resource_legacy_and_instance_share_one_pool() {
    use crate::semantics_edge::resources::{
        ACTIVE_MACHINE_CHARGE, REDUCER_BASE_CHARGE, SEMANTIC_TRANSITION_SCRATCH,
    };
    let (mut h, caller, module) = single_edge();
    let domain = NativeDomainId::mint();
    let key = instance_key(domain, instance_router_ids(domain, 1)[0], &module);
    h.coordinator_mut()
        .registry_mut()
        .reference_semantic_resource_limit(
            SEMANTIC_TRANSITION_SCRATCH
                + ONE_CALLER_CUSTODY_BYTES
                + 2 * REDUCER_BASE_CHARGE
                + 2 * ACTIVE_MACHINE_CHARGE,
        );
    let unknown = SemanticCall {
        capture: capture::MECHANISM_UNREADABLE,
        ..init("C_SignInit", 1, RSA_PSS, 100)
    };
    h.observe_semantic(caller, &module, unknown.clone());
    instance_register(&mut h, &key, caller, 100);
    instance_feed(&mut h, &key, caller, domain, 2, unknown);
    h.coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &module, 17, 100);
    h.commit();
    let registry = h.coordinator().registry();
    assert_eq!(
        registry
            .edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .started(),
        1
    );
    assert_eq!(
        registry
            .instance_semantic_edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .started(),
        1
    );
    assert_eq!(
        registry.semantic_resource_snapshot().charged_bytes,
        registry.semantic_resource_snapshot().limit_bytes
    );
    instance_feed(
        &mut h,
        &key,
        caller,
        domain,
        4,
        SemanticCall {
            capture: capture::MECHANISM_UNREADABLE,
            ..init("C_SignInit", 2, RSA_PSS, 110)
        },
    );
    h.commit();
    let registry = h.coordinator().registry();
    let legacy = registry.edges().next().unwrap();
    assert_eq!(legacy.entry_count, 17);
    assert!(legacy.semantics.as_ref().unwrap().has_live_operations());
    let instance = registry.instance_semantic_edges().next().unwrap();
    assert_eq!(instance.api_returns, Some(2));
    let state = instance.semantics.as_ref().unwrap();
    assert_eq!((state.started(), state.unknown()), (1, 1));
    assert!(!state.has_live_operations());
    assert!(
        instance
            .reasons
            .iter()
            .any(|reason| reason.label() == "semantic_resource_capacity")
    );
    assert_eq!(registry.semantic_resource_snapshot().refused, 1);
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.reason == "semantic_resource_capacity")
    );
    // A unique return minted before the refusal remains countable, but
    // the persisted ordinal boundary prevents it from reopening authority.
    instance_feed(
        &mut h,
        &key,
        caller,
        domain,
        3,
        SemanticCall {
            capture: capture::MECHANISM_UNREADABLE,
            ..init("C_SignInit", 3, RSA_PSS, 105)
        },
    );
    h.commit();
    let instance = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(
        (instance.api_returns, instance.historical_only_returns),
        (Some(3), 1)
    );
    assert_eq!(instance.semantics.as_ref().unwrap().started(), 1);
    assert!(!instance.semantics.as_ref().unwrap().has_live_operations());
    instance_feed(
        &mut h,
        &key,
        caller,
        domain,
        5,
        SemanticCall {
            capture: capture::MECHANISM_UNREADABLE,
            ..init("C_SignInit", 4, RSA_PSS, 120)
        },
    );
    instance_feed(&mut h, &key, caller, domain, 6, op("C_Sign", 4, 130));
    h.commit();
    let registry = h.coordinator().registry();
    let instance = registry.instance_semantic_edges().next().unwrap();
    assert_eq!(
        (instance.api_returns, instance.historical_only_returns),
        (Some(5), 1)
    );
    let state = instance.semantics.as_ref().unwrap();
    assert_eq!(
        (state.started(), state.completed(), state.unknown()),
        (2, 1, 1)
    );
    assert!(!state.has_live_operations());
    assert_eq!(registry.edges().next().unwrap().entry_count, 17);
    assert!(
        registry
            .edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .has_live_operations()
    );
}

#[test]
fn native_semantic_resource_registry_probe_child() {
    let Ok(profile) = std::env::var("P11SCOPE_S1_RESOURCE_PROFILE") else {
        return;
    };
    let (kind, population) = profile.rsplit_once(':').unwrap();
    let population = population.parse::<usize>().unwrap();
    assert!(population > 0 && population <= MAX_REGISTRY_INSTANCES);
    assert!(matches!(kind, "metadata" | "published"));
    let (mut h, caller, _) = single_edge();
    let mut info = crate::discovery::inventory_workload::scale_module_info(1, 1);
    info.key = ModuleKey::physical(8, 1, 100_001, Some("a".repeat(64)), &info.path);
    let module = info.key.clone();
    h.coordinator_mut()
        .registry_mut()
        .note_mapping(caller, 9000, info, 1);
    let domain = NativeDomainId::mint();
    let router = instance_router_ids(domain, 1)[0];
    h.coordinator_mut()
        .registry_mut()
        .observe_entries(caller, &module, 17, 1);
    h.commit();
    let (keys, keys_cost) = measure("full_instance_keys", || {
        (0..population)
            .map(|index| {
                instance::key(
                    domain,
                    ImageIdentity {
                        task_cookie: 1000 + index as u64,
                        exec_id: 0,
                    },
                    router,
                    module.clone(),
                )
            })
            .collect::<Vec<_>>()
    });
    let (_, registry_cost) = measure("register_and_publish_retained_instances", || {
        for key in &keys {
            instance_register(&mut h, key, caller, 100);
        }
        h.commit();
    });
    assert_eq!(h.coordinator().registry().instances().count(), population);
    assert_eq!(h.coordinator().registry().instance_semantic_occupied(), 0);
    let mut stages = vec![keys_cost, registry_cost];
    if kind == "published" {
        let (_, reducer_cost) = measure("feed_sparse_instance_reducers", || {
            // A publication carries at most 1024 calls, matching the
            // ordinary H0 quantum rather than measuring an unbounded FIFO.
            for quantum in keys.chunks(512) {
                for key in quantum {
                    instance_feed(
                        &mut h,
                        key,
                        caller,
                        domain,
                        1,
                        init("C_SignInit", 1, RSA_PSS, 101),
                    );
                    instance_feed(&mut h, key, caller, domain, 2, op("C_Sign", 1, 102));
                }
                h.commit();
            }
        });
        assert_eq!(
            h.coordinator().registry().instance_semantic_occupied(),
            population
        );
        stages.push(reducer_cost);
    }
    // The actual sealed H2 envelopes are a measured lower-level component
    // of H3's bounded unpublished batch; no second queue is added to runtime.
    let batch_count = population.min(1024);
    let (batch, batch_cost) = measure("unpublished_h2_call_envelopes", || {
        keys.iter()
            .take(batch_count)
            .map(|key| {
                instance::call(
                    key.clone(),
                    caller,
                    instance::position(domain, 3),
                    op("C_Sign", 1, 103),
                    Some(InstanceReason::SemanticLoss),
                )
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(batch.len(), batch_count);
    stages.push(batch_cost);
    let (_, negative_cost) = measure("retain_full_negative_ledger", || {
        for index in 0..MAX_INSTANCE_NEGATIVE_SCOPES {
            h.coordinator_mut()
                .registry_mut()
                .note_instance_semantic_loss(instance::loss(
                    instance::Scope::Image(
                        domain,
                        ImageIdentity {
                            task_cookie: 10_000 + index as u64,
                            exec_id: 0,
                        },
                    ),
                    instance::position(domain, 4),
                    InstanceReason::SemanticLoss,
                ));
        }
        h.commit();
    });
    assert_eq!(
        h.coordinator().registry().instance_negative_occupied(),
        MAX_INSTANCE_NEGATIVE_SCOPES
    );
    stages.push(negative_cost);
    let (presentation, presentation_cost) = measure("immutable_presentation", || {
        Presentation::capture(h.coordinator(), "resource-probe", 0, 105, 1)
    });
    assert_eq!(presentation.instances.len(), population);
    assert_eq!(presentation.semantic_edges.len(), population);
    stages.push(presentation_cost);
    let (document, document_cost) = measure("json_value_from_same_presentation", || {
        crate::inventory::render_json_from_presentation(&presentation)
    });
    assert_eq!(document["instances"].as_array().unwrap().len(), population);
    assert_eq!(
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["entries"]["count"].as_u64().unwrap())
            .sum::<u64>(),
        17
    );
    stages.push(document_cost);
    let (serialized, serialize_cost) = measure("serialized_json_buffer", || {
        serde_json::to_vec(&document).unwrap()
    });
    stages.push(serialize_cost);
    let (size, needs_drop, _) = instance::negative_payload_debug(
        domain,
        ImageIdentity {
            task_cookie: 1,
            exec_id: 0,
        },
    );
    assert!(!needs_drop);
    let memory = Memory::read();
    let row = serde_json::json!({
        "profile": profile, "instances": population, "negative_scopes": MAX_INSTANCE_NEGATIVE_SCOPES,
        "h2_unpublished_envelopes": batch.len(), "serialized_json_bytes": serialized.len(),
        "sample_physical_key_sha256_bytes": 64,
        "stages": stages, "after_measurement": memory.json(),
        "actual_type_sizes": {
            "InstanceKey": size_of::<InstanceKey>(), "ModuleKey": size_of::<ModuleKey>(),
            "InstanceRecord": size_of::<InstanceRecord>(), "InstanceSemanticRecord": size_of::<InstanceSemanticRecord>(),
            "AdmittedInstance": size_of::<AdmittedInstance>(), "AdmittedInstanceCall": size_of::<AdmittedInstanceCall>(),
            "negative_record": size, "Presentation": size_of::<Presentation>(),
            "InstanceView": size_of::<crate::inventory_present::InstanceView>(),
            "InstanceSemanticView": size_of::<crate::inventory_present::InstanceSemanticView>(),
        },
        "unmeasured_future_types": ["H3 SemanticBatch owner/receipts", "Task5 InstanceEmitter tracking"],
    });
    println!("\nS1_RESOURCE_ROW {row}");
    std::hint::black_box((h, keys, batch, presentation, document, serialized));
}

#[test]
#[ignore = "explicit controller-granted host measurement; spawns bounded children"]
fn native_semantic_resource_registry_probe() {
    for profile in [
        "metadata:1",
        "metadata:4096",
        "published:1",
        "published:256",
        "published:4096",
    ] {
        let row = run_child(
            "s1_tests::resource_probe::native_semantic_resource_registry_probe_child",
            profile,
        );
        println!("S1_RESOURCE_RESULT {row}");
    }
}
