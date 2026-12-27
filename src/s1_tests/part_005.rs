
fn instance_feed(
    h: &mut Harness,
    key: &InstanceKey,
    caller: CallerId,
    domain: NativeDomainId,
    ordinal: u64,
    facts: SemanticCall,
) {
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(instance::call(
            key.clone(),
            caller,
            instance::position(domain, ordinal),
            facts,
            None,
        ));
}

#[test]
fn instance_s1_full_identity_separates_equal_router_ids() {
    let mut h = harness();
    h.stage_scale(&ScaleSpec {
        name: "instance-identity",
        callers: 2,
        modules: 2,
        edges_per_caller: 2,
        endpoints_per_module: 1,
        first_pid: 9100,
    });
    h.commit();
    let a = caller_of(&h, 9100);
    let b = caller_of(&h, 9101);
    let d = NativeDomainId::mint();
    let other = NativeDomainId::mint();
    let r = instance_router_ids(d, 1)[0];
    let r_other = instance_router_ids(other, 1)[0];
    assert_eq!(r.get(), r_other.get());
    let keys = [
        instance_key(d, r, &scale_key(0)),
        instance_key(other, r_other, &scale_key(0)),
        instance::key(
            d,
            ImageIdentity {
                task_cookie: 71,
                exec_id: 1,
            },
            r,
            scale_key(0),
        ),
        instance::key(
            d,
            ImageIdentity {
                task_cookie: 72,
                exec_id: 0,
            },
            r,
            scale_key(0),
        ),
        instance_key(d, r, &scale_key(1)),
    ];
    for (n, k) in keys.iter().enumerate() {
        instance_register(&mut h, k, if n == 3 { b } else { a }, 100);
    }
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 5);
    let labels: BTreeSet<_> = h
        .coordinator()
        .registry()
        .instances()
        .map(|i| i.id.label())
        .collect();
    assert_eq!(labels.len(), 5);
    instance_register(&mut h, &keys[0], b, 200);
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 5);
    assert!(
        h.coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|g| g.reason == "caller_unbound")
    );
}

#[test]
fn instance_s1_same_file_sessions_and_async_ids_do_not_join() {
    let (mut h, c, m) = single_edge();
    h.coordinator_mut().registry_mut().note_mapping(
        c,
        9000,
        ModuleInfo {
            path: "/scale/m0.so".into(),
            key: m.clone(),
            double_loaded: true,
            build_id: None,
            identity_source: Some("workload".into()),
            admission: crate::discovery::caller_registry::AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        100,
    );
    h.commit();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    let keys = [instance_key(d, ids[0], &m), instance_key(d, ids[1], &m)];
    for k in &keys {
        instance_register(&mut h, k, c, 100);
    }
    for (n, k) in keys.iter().enumerate() {
        instance_feed(
            &mut h,
            k,
            c,
            d,
            1 + n as u64 * 5,
            init("C_SignInit", 7, if n == 0 { RSA_PSS } else { ECDSA }, 100),
        );
        let mut pending = op("C_Sign", 7, 110);
        pending.rv = CkRv::PENDING.0;
        instance_feed(&mut h, k, c, d, 2 + n as u64 * 5, pending);
        let mut get = call("C_AsyncGetID", 7, CkRv::OK.0, 120);
        get.target_function = crate::kinds::function_id("C_Sign").unwrap();
        get.async_value = 88;
        instance_feed(&mut h, k, c, d, 3 + n as u64 * 5, get);
        let mut complete = call(
            "C_AsyncComplete",
            7,
            if n == 0 {
                CkRv::OK.0
            } else {
                CkRv::GENERAL_ERROR.0
            },
            130,
        );
        complete.target_function = crate::kinds::function_id("C_Sign").unwrap();
        instance_feed(&mut h, k, c, d, 4 + n as u64 * 5, complete);
    }
    h.commit();
    let rows: Vec<_> = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(rows.len(), 2);
    for (n, row) in rows.iter().enumerate() {
        let s = row.semantics.as_ref().unwrap();
        assert_eq!(row.api_returns, Some(4));
        assert_eq!(s.started(), 1);
        assert_eq!(s.completed(), u64::from(n == 0));
        assert_eq!(s.failed(), u64::from(n == 1));
        assert_eq!(
            s.mechanisms().keys().copied().collect::<Vec<_>>(),
            vec![if n == 0 { RSA_PSS } else { ECDSA }]
        );
    }
    assert_eq!(h.coordinator().registry().semantic_occupied(), 0);
}

#[test]
fn instance_s1_registration_is_idempotent_and_staged() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    assert_eq!(h.coordinator().registry().instances().count(), 0);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.commit();
    let id = h.coordinator().registry().instances().next().unwrap().id;
    instance_register(&mut h, &k, c, 200);
    h.commit();
    let rows: Vec<_> = h.coordinator().registry().instances().collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id);
    assert_eq!(rows[0].first_seen_ns, 100);
    assert_eq!(rows[0].last_seen_ns, 200);
    assert_eq!(
        h.coordinator()
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .started(),
        1
    );
}

#[test]
fn instance_s1_no_call_and_unrouted_stay_unknown() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    let k = instance_key(d, ids[0], &m);
    let missing = instance_key(d, ids[1], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(
        &mut h,
        &missing,
        c,
        d,
        1,
        init("C_SignInit", 7, RSA_PSS, 100),
    );
    h.commit();
    let rows: Vec<_> = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].api_returns, None);
    assert!(rows[0].semantics.is_none());
    assert!(
        h.coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|g| g.reason == "instance_unproven")
    );
    assert_eq!(h.coordinator().registry().instance_semantic_occupied(), 0);
}

#[test]
fn instance_s1_does_not_change_physical_totals() {
    let (mut h, c, m) = single_edge();
    h.coordinator_mut()
        .registry_mut()
        .note_counted_use(None, c, &m, 12, 90, 90, 0);
    h.commit();
    let before = crate::inventory::render_json_from_presentation(&Presentation::capture(
        h.coordinator(),
        "system",
        0,
        100,
        1,
    ))["edges"]
        .clone();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    for (n, id) in ids.into_iter().enumerate() {
        let k = instance_key(d, id, &m);
        instance_register(&mut h, &k, c, 100);
        instance_feed(
            &mut h,
            &k,
            c,
            d,
            1 + n as u64 * 2,
            init("C_SignInit", 7, RSA_PSS, 100),
        );
        h.coordinator_mut()
            .registry_mut()
            .note_instance_semantic_loss(instance::loss(
                instance::Scope::Exact(k.clone()),
                instance::position(d, 2 + n as u64 * 2),
                InstanceReason::SemanticLoss,
            ));
        h.coordinator_mut()
            .registry_mut()
            .retire_instance(instance::retirement(
                instance::Retirement::Exact(k),
                instance::position(d, 3 + n as u64 * 2),
                InstanceReason::InstanceRetired,
            ));
    }
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 2);
    let after = crate::inventory::render_json_from_presentation(&Presentation::capture(
        h.coordinator(),
        "system",
        0,
        100,
        1,
    ))["edges"]
        .clone();
    // Instance claims must not change physical totals: every edge field
    // renders identically before and after except the per-edge semantic
    // summary, which claimed children withhold by design (the F1 ruling).
    let before_edges = before.as_array().expect("edges array");
    let after_edges = after.as_array().expect("edges array");
    assert_eq!(before_edges.len(), after_edges.len(), "claims add no edges");
    for (position, (lhs, rhs)) in before_edges.iter().zip(after_edges.iter()).enumerate() {
        let lhs_object = lhs.as_object().expect("edge object");
        let rhs_object = rhs.as_object().expect("edge object");
        assert_eq!(
            lhs_object.len(),
            rhs_object.len(),
            "edge {position} keeps its fields under instance claims"
        );
        for (field, lhs_value) in lhs_object {
            if field == "semantics" {
                continue;
            }
            assert_eq!(
                Some(lhs_value),
                rhs_object.get(field),
                "edge {position} field {field} unchanged by instance claims"
            );
        }
        assert_eq!(
            rhs_object
                .get("semantics")
                .and_then(serde_json::Value::as_str),
            Some("unknown (per-edge summary withheld; see semantic children)"),
            "edge {position} withholds its summary under claimed children"
        );
    }
}

#[test]
fn instance_s1_capacity_refuses_without_reuse() {
    let mut limits = RegistryLimits::default_limits();
    limits.max_semantic_states = 1;
    let mut h = Harness::new(limits).unwrap();
    h.stage_scale(&ScaleSpec {
        name: "instance-cap",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9000,
    });
    h.commit();
    let c = caller_of(&h, 9000);
    let m = scale_key(0);
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 3);
    h.coordinator_mut()
        .registry_mut()
        .reference_instance_limit(2);
    for (n, id) in ids.iter().enumerate() {
        let k = instance_key(d, *id, &m);
        instance_register(&mut h, &k, c, 100);
        instance_feed(
            &mut h,
            &k,
            c,
            d,
            n as u64 + 1,
            init("C_SignInit", 7, RSA_PSS, 100),
        );
    }
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 2);
    assert_eq!(h.coordinator().registry().instance_semantic_occupied(), 1);
    assert_eq!(h.coordinator().registry().instance_semantic_refused(), 1);
    assert_eq!(h.coordinator().registry().instance_refused(), 1);
    let k = instance_key(d, ids[0], &m);
    h.coordinator_mut()
        .registry_mut()
        .retire_instance(instance::retirement(
            instance::Retirement::Exact(k),
            instance::position(d, 4),
            InstanceReason::InstanceRetired,
        ));
    let third = instance_key(d, ids[2], &m);
    instance_register(&mut h, &third, c, 200);
    h.commit();
    assert_eq!(
        h.coordinator()
            .registry()
            .instances()
            .map(|r| r.id.label())
            .collect::<Vec<_>>(),
        vec!["i0", "i1"]
    );
    assert_eq!(h.coordinator().registry().instance_refused(), 2);
    h.observe_semantic(c, &m, init("C_SignInit", 8, ECDSA, 200));
    h.commit();
    assert_eq!(
        h.coordinator().registry().semantic_occupied(),
        0,
        "legacy and instance reducers share one cap"
    );
}

#[test]
fn instance_s1_loss_is_scoped_and_preserves_counts() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let other = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    let keys = [
        instance_key(d, ids[0], &m),
        instance_key(d, ids[1], &m),
        instance_key(other, instance_router_ids(other, 1)[0], &m),
    ];
    for (n, k) in keys.iter().enumerate() {
        instance_register(&mut h, k, c, 100);
        instance_feed(
            &mut h,
            k,
            c,
            if n < 2 { d } else { other },
            n as u64 + 1,
            init("C_SignInit", 7, RSA_PSS, 100),
        );
    }
    h.commit();
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Exact(keys[0].clone()),
            instance::position(d, 10),
            InstanceReason::SemanticLoss,
        ));
    h.commit();
    let rows: Vec<_> = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].semantics.as_ref().unwrap().unknown(), 1);
    assert!(rows[0].lossy);
    assert!(!rows[0].semantics.as_ref().unwrap().has_live_operations());
    for row in &rows[1..] {
        assert!(row.semantics.as_ref().unwrap().has_live_operations());
        assert!(!row.lossy);
    }
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Module(
                d,
                ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
                m.clone(),
            ),
            instance::position(d, 11),
            InstanceReason::SemanticLoss,
        ));
    h.commit();
    let rows: Vec<_> = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(rows[1].semantics.as_ref().unwrap().unknown(), 1);
    assert!(!rows[2].lossy);
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Domain(other),
            instance::position(other, 12),
            InstanceReason::SemanticLoss,
        ));
    h.commit();
    assert!(
        h.coordinator()
            .registry()
            .instance_semantic_edges()
            .all(|r| r.lossy)
    );
    assert!(h.coordinator().registry().edges().all(|e| !matches!(
        h.coordinator().registry().coverage(e),
        crate::discovery::caller_registry::UseCoverage::Counted { lossy: true, .. }
    )));
}

#[test]
fn instance_s1_late_return_after_boundary_is_history_only() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.commit();
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Image(
                d,
                ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
            ),
            instance::position(d, 3),
            InstanceReason::SemanticLoss,
        ));
    instance_feed(&mut h, &k, c, d, 2, op("C_Sign", 7, 110));
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(2));
    assert_eq!(row.historical_only_returns, 1);
    let s = row.semantics.as_ref().unwrap();
    assert_eq!(s.calls(), 1);
    assert_eq!(s.completed(), 0);
    assert_eq!(s.unknown(), 1);
}

#[test]
fn instance_s1_late_init_after_final_cannot_restart() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    instance_feed(&mut h, &k, c, d, 3, op("C_SignFinal", 7, 120));
    instance_feed(&mut h, &k, c, d, 2, init("C_SignInit", 7, ECDSA, 110));
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(3));
    assert_eq!(row.historical_only_returns, 1);
    let s = row.semantics.as_ref().unwrap();
    assert_eq!(s.completed(), 1);
    assert_eq!(s.started(), 1);
    assert!(!s.has_live_operations());
    assert!(row.reasons.contains(&InstanceReason::OutOfOrderReturn));
}

fn instance_buffered_first_scan(with_loss: bool) {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    let init = instance::call(
        k.clone(),
        c,
        instance::position(d, 1),
        init("C_SignInit", 7, RSA_PSS, 100),
        None,
    );
    let sign = instance::call(
        k.clone(),
        c,
        instance::position(d, 2),
        op("C_Sign", 7, 110),
        None,
    );
    // Calls retained before the first stable scan preserve their positions.
    h.coordinator_mut()
        .registry_mut()
        .note_instance(instance::registration(
            k,
            c,
            120,
            with_loss.then(|| instance::position(d, 3)),
        ));
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(init);
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(sign);
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(2));
    assert_eq!(row.historical_only_returns, if with_loss { 2 } else { 0 });
    if with_loss {
        assert!(row.semantics.is_none());
        assert!(row.lossy);
    } else {
        let s = row.semantics.as_ref().unwrap();
        assert_eq!(s.calls(), 2);
        assert_eq!(s.started(), 1);
        assert_eq!(s.completed(), 1);
    }
}

#[test]
fn instance_s1_first_scan_reduces_buffered_init_and_sign() {
    instance_buffered_first_scan(false);
}
#[test]
fn instance_s1_first_scan_post_collection_loss_is_history_only() {
    instance_buffered_first_scan(true);
}

#[test]
fn instance_s1_delayed_in_order_returns_reduce() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    h.commit();
    let a = instance::call(
        k.clone(),
        c,
        instance::position(d, 1),
        init("C_SignInit", 7, RSA_PSS, 100),
        None,
    );
    let b = instance::call(
        k.clone(),
        c,
        instance::position(d, 2),
        op("C_Sign", 7, 110),
        None,
    );
    h.commit();
    h.commit(); // Quiet ticks are not loss.
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(a);
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(b);
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(2));
    assert_eq!(row.historical_only_returns, 0);
    assert_eq!(row.semantics.as_ref().unwrap().completed(), 1);
    assert!(!row.lossy);
}

#[test]
fn instance_s1_new_partition_is_not_old_partition_loss() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    let first = instance_key(d, ids[0], &m);
    let new = instance_key(d, ids[1], &m);
    instance_register(&mut h, &first, c, 100);
    instance_feed(&mut h, &first, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.commit();
    instance_register(&mut h, &new, c, 110);
    h.commit();
    let rows: Vec<_> = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].semantics.as_ref().unwrap().has_live_operations());
    assert!(!rows[0].lossy);
    assert!(rows[1].semantics.is_none());
    instance_feed(&mut h, &first, c, d, 2, op("C_Sign", 7, 120));
    h.commit();
    assert_eq!(
        h.coordinator()
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .semantics
            .as_ref()
            .unwrap()
            .completed(),
        1
    );
}

#[test]
fn instance_s1_retired_key_never_revives_but_successor_is_independent() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    let k = instance_key(d, ids[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    let mut pending = op("C_Sign", 7, 110);
    pending.rv = CkRv::PENDING.0;
    instance_feed(&mut h, &k, c, d, 2, pending);
    h.commit();
    h.coordinator_mut()
        .registry_mut()
        .retire_instance(instance::retirement(
            instance::Retirement::Image(
                d,
                ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
            ),
            instance::position(d, 3),
            InstanceReason::ImageRetired,
        ));
    instance_register(&mut h, &k, c, 200);
    let mut complete = call("C_AsyncComplete", 7, CkRv::OK.0, 210);
    complete.target_function = crate::kinds::function_id("C_Sign").unwrap();
    instance_feed(&mut h, &k, c, d, 4, complete);
    let successor = instance::key(
        d,
        ImageIdentity {
            task_cookie: 71,
            exec_id: 1,
        },
        ids[1],
        m,
    );
    instance_register(&mut h, &successor, c, 220);
    instance_feed(
        &mut h,
        &successor,
        c,
        d,
        5,
        init("C_SignInit", 7, ECDSA, 220),
    );
    instance_feed(&mut h, &successor, c, d, 6, op("C_Sign", 7, 230));
    h.commit();
    let rows: Vec<_> = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].api_returns, Some(3));
    assert_eq!(rows[0].historical_only_returns, 1);
    assert_eq!(rows[0].semantics.as_ref().unwrap().completed(), 0);
    assert_eq!(rows[1].semantics.as_ref().unwrap().completed(), 1);
    assert_eq!(
        h.coordinator().registry().instances().next().unwrap().state,
        InstanceLifecycle::Retired
    );
}

#[test]
fn instance_s1_private_debug_and_projection_are_redacted() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let id = instance_router_ids(d, 1)[0];
    let k = instance::key(
        d,
        ImageIdentity {
            task_cookie: 0xdead_beef_1212,
            exec_id: 0xcafe_1234,
        },
        id,
        m,
    );
    let mut facts = init("C_SignInit", 0xfeed_1234, RSA_PSS, 100);
    facts.async_value = 0xbead_1234;
    facts.slot_id = 0xabcd_1234;
    let call_debug = format!("{facts:?}");
    let envelope = instance::call(
        k.clone(),
        c,
        instance::position(d, 0xffff_1234),
        facts,
        None,
    );
    let registration = instance::registration(k.clone(), c, 100, None);
    let loss = instance::loss(
        instance::Scope::Image(
            d,
            ImageIdentity {
                task_cookie: 0xdead_beef_1212,
                exec_id: 0xcafe_1234,
            },
        ),
        instance::position(d, 2),
        InstanceReason::SemanticLoss,
    );
    let retirement = instance::retirement(
        instance::Retirement::Task(d, 0xdead_beef_1212),
        instance::position(d, 3),
        InstanceReason::TaskRetired,
    );
    let debug = format!("{k:?} {envelope:?} {registration:?} {loss:?} {retirement:?} {call_debug}");
    assert!(!debug.contains("NativeDomainId("));
    for private in [
        0xdead_beef_1212u64,
        0xcafe_1234,
        0xfeed_1234,
        0xbead_1234,
        0xabcd_1234,
        0xffff_1234,
    ] {
        assert!(
            !debug.contains(&private.to_string()),
            "private identity or handle escaped debug: {debug}"
        );
    }
    h.coordinator_mut()
        .registry_mut()
        .note_instance(registration);
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(envelope);
    h.commit();
    let debug = format!(
        "{:?} {:?}",
        h.coordinator().registry().instances().collect::<Vec<_>>(),
        h.coordinator()
            .registry()
            .instance_semantic_edges()
            .collect::<Vec<_>>()
    );
    for private in [
        0xdead_beef_1212u64,
        0xcafe_1234,
        0xfeed_1234,
        0xbead_1234,
        0xabcd_1234,
    ] {
        assert!(!debug.contains(&private.to_string()));
    }
    let p = Presentation::capture(h.coordinator(), "system", 0, 200, 1);
    let document = crate::inventory::render_json_from_presentation(&p);
    assert_eq!(document["instances"].as_array().map(Vec::len), Some(1));
    let frame = crate::inventory_dashboard::DisplayFrame {
        presentation: std::sync::Arc::new(p.clone()),
        log: crate::inventory_dashboard::LogTail::bounded().snapshot(),
    };
    let public = format!(
        "{p:?} {} {} {}",
        document,
        render_snapshot_with_verbosity(&p, crate::cli::TextVerbosity::Verbose),
        String::from_utf8(render_frame(
            &frame,
            Viewport {
                width: 200,
                height: 120
            },
            &DashboardState::new()
        ))
        .unwrap(),
    );
    assert!(!public.contains("NativeDomainId("));
    for private in [
        0xdead_beef_1212u64,
        0xcafe_1234,
        0xfeed_1234,
        0xbead_1234,
        0xabcd_1234,
        0xffff_1234,
    ] {
        assert!(!public.contains(&private.to_string()));
        assert!(!public.contains(&format!("0x{private:x}")));
    }
}
