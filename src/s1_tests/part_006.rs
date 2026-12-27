
#[test]
fn instance_s1_mapping_and_caller_retirement_bound_current_authority() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.commit();
    let module = h.coordinator().registry().module_id_for(&m).unwrap();
    h.coordinator_mut()
        .registry_mut()
        .note_module_absent(c, module, false, 110);
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.semantics.as_ref().unwrap().unknown(), 1);
    assert!(row.lossy);
    assert_eq!(
        h.coordinator().registry().instances().next().unwrap().state,
        InstanceLifecycle::Uncertain
    );
    h.coordinator_mut()
        .registry_mut()
        .note_module_absent(c, module, true, 120);
    h.commit();
    assert_eq!(
        h.coordinator().registry().instances().next().unwrap().state,
        InstanceLifecycle::Retired
    );
    instance_feed(&mut h, &k, c, d, 2, op("C_Sign", 7, 130));
    h.commit();
    assert_eq!(
        h.coordinator()
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .historical_only_returns,
        1
    );
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.commit();
    h.coordinator_mut()
        .registry_mut()
        .retire_caller(c, "process exited".into(), 110);
    instance_feed(&mut h, &k, c, d, 2, op("C_Sign", 7, 120));
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.historical_only_returns, 1);
    assert_eq!(row.semantics.as_ref().unwrap().unknown(), 1);
    assert_eq!(
        h.coordinator().registry().instances().next().unwrap().state,
        InstanceLifecycle::Retired
    );
}

#[test]
fn instance_s1_staged_mapping_is_required_and_unidentified_refuses() {
    let mut h = harness();
    h.stage_scale(&ScaleSpec {
        name: "staged-instance",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9200,
    });
    let c = caller_of(&h, 9200);
    let d = NativeDomainId::mint();
    let id = instance_router_ids(d, 1)[0];
    let k = instance_key(d, id, &scale_key(0));
    instance_register(&mut h, &k, c, 100);
    assert_eq!(h.coordinator().registry().instances().count(), 0);
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 1);
    let missing = instance_key(d, id, &scale_key(1));
    instance_register(&mut h, &missing, c, 100);
    let unidentified = instance_key(
        d,
        id,
        &ModuleKey::Unidentified {
            path: "private-test-sentinel".into(),
        },
    );
    instance_register(&mut h, &unidentified, c, 100);
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 1);
    assert!(
        h.coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|g| g.reason == "provider_instance_unproven")
    );
    assert!(
        h.coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|g| g.reason == "caller_unbound")
    );
}

#[test]
fn instance_s1_pre_registration_negatives_are_inherited() {
    for scope_kind in 0..5 {
        let (mut h, c, m) = single_edge();
        let d = NativeDomainId::mint();
        let ids = instance_router_ids(d, 2);
        let old = instance_key(d, ids[0], &m);
        h.coordinator_mut()
            .registry_mut()
            .note_instance_semantic_loss(instance::loss(
                match scope_kind {
                    0 => instance::Scope::Domain(d),
                    1 => instance::Scope::Image(
                        d,
                        ImageIdentity {
                            task_cookie: 71,
                            exec_id: 0,
                        },
                    ),
                    2 => instance::Scope::Module(
                        d,
                        ImageIdentity {
                            task_cookie: 71,
                            exec_id: 0,
                        },
                        m.clone(),
                    ),
                    3 => instance::Scope::Exact(old.clone()),
                    _ => instance::Scope::Module(
                        d,
                        ImageIdentity {
                            task_cookie: 71,
                            exec_id: 0,
                        },
                        scale_key(99),
                    ),
                },
                instance::position(d, 3),
                InstanceReason::SemanticLoss,
            ));
        h.coordinator_mut()
            .registry_mut()
            .note_instance(instance::registration(
                old.clone(),
                c,
                120,
                if scope_kind == 4 {
                    Some(instance::position(d, 1))
                } else {
                    None
                },
            ));
        instance_feed(&mut h, &old, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
        instance_feed(&mut h, &old, c, d, 2, op("C_Sign", 7, 110));
        let safe_domain = if scope_kind == 0 {
            NativeDomainId::mint()
        } else {
            d
        };
        let new = instance::key(
            safe_domain,
            ImageIdentity {
                task_cookie: 71,
                exec_id: 1,
            },
            ids[0],
            m.clone(),
        );
        instance_register(&mut h, &new, c, 120);
        instance_feed(
            &mut h,
            &new,
            c,
            safe_domain,
            4,
            init("C_SignInit", 7, ECDSA, 120),
        );
        instance_feed(&mut h, &new, c, safe_domain, 5, op("C_Sign", 7, 130));
        h.commit();
        let rows: Vec<_> = h
            .coordinator()
            .registry()
            .instance_semantic_edges()
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].api_returns, Some(2));
        assert_eq!(rows[0].historical_only_returns, 2);
        assert!(rows[0].semantics.is_none());
        assert_eq!(rows[1].semantics.as_ref().unwrap().completed(), 1);
        assert!(!rows[1].lossy);
        assert_eq!(h.coordinator().registry().module_count(), 1);
        instance_feed(&mut h, &old, c, d, 8, init("C_SignInit", 7, RSA_PSS, 140));
        instance_feed(&mut h, &old, c, d, 9, op("C_Sign", 7, 150));
        h.commit();
        let row = h
            .coordinator()
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap();
        assert_eq!(row.api_returns, Some(4));
        assert_eq!(row.historical_only_returns, 2);
        assert_eq!(row.semantics.as_ref().unwrap().completed(), 1);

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
                instance::position(d, 10),
                InstanceReason::ImageRetired,
            ));
        let another_old = instance_key(d, ids[1], &m);
        instance_register(&mut h, &another_old, c, 140);
        h.commit();
        assert_eq!(h.coordinator().registry().instances().count(), 2);
        assert!(
            h.coordinator()
                .registry()
                .gaps()
                .iter()
                .any(|g| g.reason == "image_retired")
        );
    }
}

#[test]
fn instance_s1_negative_scope_n_and_n_plus_one() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    let k = instance_key(d, ids[0], &m);
    h.coordinator_mut()
        .registry_mut()
        .reference_negative_limit(1);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Domain(d),
            instance::position(d, 3),
            InstanceReason::SemanticLoss,
        ));
    // Same scope coalesces; it cannot consume a second negative record.
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Domain(d),
            instance::position(d, 2),
            InstanceReason::SemanticLoss,
        ));
    instance_feed(&mut h, &k, c, d, 4, init("C_SignInit", 7, ECDSA, 120));
    h.commit();
    assert_eq!(h.coordinator().registry().reference_negative_occupied(), 1);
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
            instance::position(d, 5),
            InstanceReason::SemanticLoss,
        ));
    instance_feed(&mut h, &k, c, d, 6, op("C_Sign", 7, 130));
    let new = instance_key(d, ids[1], &m);
    instance_register(&mut h, &new, c, 140);
    h.commit();
    assert_eq!(h.coordinator().registry().reference_negative_occupied(), 1);
    assert_eq!(h.coordinator().registry().instances().count(), 1);
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(3));
    assert_eq!(row.historical_only_returns, 1);
    let s = row.semantics.as_ref().unwrap();
    assert_eq!(s.started(), 2);
    assert_eq!(s.unknown(), 2);
    assert!(!s.has_live_operations());
    assert!(row.reasons.contains(&InstanceReason::NegativeStateCapacity));
    assert!(
        h.coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|g| g.reason == "negative_state_capacity")
    );
    // The production bound itself, including updates at exactly N.
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 2);
    for n in 0..instance::MAX_INSTANCE_NEGATIVE_SCOPES {
        h.coordinator_mut()
            .registry_mut()
            .note_instance_semantic_loss(instance::loss(
                instance::Scope::Image(
                    d,
                    ImageIdentity {
                        task_cookie: 100_000 + n as u64,
                        exec_id: 0,
                    },
                ),
                instance::position(d, 1),
                InstanceReason::SemanticLoss,
            ));
    }
    h.commit();
    assert_eq!(
        h.coordinator().registry().reference_negative_occupied(),
        4096
    );
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Image(
                d,
                ImageIdentity {
                    task_cookie: 100_000,
                    exec_id: 0,
                },
            ),
            instance::position(d, 3),
            InstanceReason::SemanticLoss,
        ));
    let k = instance_key(d, ids[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 4, init("C_SignInit", 7, RSA_PSS, 100));
    h.coordinator_mut()
        .registry_mut()
        .note_counted_use(None, c, &m, 17, 100, 100, 0);
    h.commit();
    assert_eq!(h.coordinator().registry().instances().count(), 1);
    let physical = h.coordinator().registry().edges().next().unwrap();
    let physical_count = physical.entry_count;
    let physical_coverage = h.coordinator().registry().coverage(physical);
    for _ in 0..2 {
        h.coordinator_mut()
            .registry_mut()
            .note_instance_semantic_loss(instance::loss(
                instance::Scope::Image(
                    d,
                    ImageIdentity {
                        task_cookie: 999_999,
                        exec_id: 0,
                    },
                ),
                instance::position(d, 5),
                InstanceReason::SemanticLoss,
            ));
    }
    instance_feed(&mut h, &k, c, d, 6, op("C_Sign", 7, 110));
    let another = instance_key(d, ids[1], &m);
    instance_register(&mut h, &another, c, 120);
    h.commit();
    h.commit();
    assert_eq!(
        h.coordinator().registry().reference_negative_occupied(),
        4096
    );
    assert_eq!(h.coordinator().registry().instances().count(), 1);
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(2));
    assert_eq!(row.historical_only_returns, 1);
    assert_eq!(row.semantics.as_ref().unwrap().unknown(), 1);
    assert!(!row.semantics.as_ref().unwrap().has_live_operations());
    let physical = h.coordinator().registry().edges().next().unwrap();
    assert_eq!(physical.entry_count, physical_count);
    assert_eq!(
        h.coordinator().registry().coverage(physical),
        physical_coverage
    );
}

#[test]
fn instance_s1_pre_registration_retirement_never_reopens() {
    for kind in 0..5 {
        let (mut h, c, m) = single_edge();
        let d = NativeDomainId::mint();
        let other = NativeDomainId::mint();
        let ids = instance_router_ids(d, 2);
        let old = instance_key(d, ids[0], &m);
        if kind == 4 {
            h.coordinator_mut()
                .registry_mut()
                .note_instance_semantic_loss(instance::exhausted_domain(d));
        } else {
            let scope = match kind {
                0 => instance::Retirement::Domain(d),
                1 => instance::Retirement::Image(
                    d,
                    ImageIdentity {
                        task_cookie: 71,
                        exec_id: 0,
                    },
                ),
                2 => instance::Retirement::Exact(old.clone()),
                _ => instance::Retirement::Task(d, 71),
            };
            h.coordinator_mut()
                .registry_mut()
                .retire_instance(instance::retirement(
                    scope,
                    instance::position(d, 3),
                    if kind == 1 {
                        InstanceReason::ImageRetired
                    } else {
                        InstanceReason::TaskRetired
                    },
                ));
        }
        instance_register(&mut h, &old, c, 100);
        h.commit();
        assert_eq!(
            h.coordinator().registry().instances().count(),
            0,
            "pre-registration retirement kind {kind}"
        );
        let (safe_domain, safe_image) = if kind == 0 || kind == 4 {
            (
                other,
                ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
            )
        } else {
            (
                d,
                ImageIdentity {
                    task_cookie: if kind == 3 { 72 } else { 71 },
                    exec_id: 1,
                },
            )
        };
        let safe = instance::key(safe_domain, safe_image, ids[1], m.clone());
        instance_register(&mut h, &safe, c, 110);
        instance_feed(
            &mut h,
            &safe,
            c,
            safe_domain,
            4,
            init("C_SignInit", 7, RSA_PSS, 110),
        );
        instance_feed(&mut h, &safe, c, safe_domain, 5, op("C_Sign", 7, 120));
        h.commit();
        assert_eq!(h.coordinator().registry().instances().count(), 1);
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
        if kind == 3 {
            let forbidden = instance::key(
                d,
                ImageIdentity {
                    task_cookie: 71,
                    exec_id: 1,
                },
                ids[1],
                m,
            );
            instance_register(&mut h, &forbidden, c, 130);
            h.commit();
            assert_eq!(
                h.coordinator().registry().instances().count(),
                1,
                "terminal task cannot mint successor exec"
            );
        }
    }
}

#[test]
fn instance_s1_negative_record_payload_is_bounded_and_private() {
    assert_eq!(instance::MAX_INSTANCE_NEGATIVE_SCOPES, 4096);
    let domain = NativeDomainId::mint();
    let image = ImageIdentity {
        task_cookie: 0xdead_beef_1313,
        exec_id: 0xcafe_1313,
    };
    let (size, needs_drop, debug) = instance::negative_payload_debug(domain, image);
    assert!(size <= 64);
    assert!(!needs_drop);
    assert!(size * instance::MAX_INSTANCE_NEGATIVE_SCOPES <= 256 * 1024);
    assert!(!debug.contains(&image.task_cookie.to_string()));
    assert!(!debug.contains(&image.exec_id.to_string()));
    assert!(!debug.contains("NativeDomainId("));
}

#[test]
fn instance_s1_shared_capacity_reports_total_requested() {
    let mut limits = RegistryLimits::default_limits();
    limits.max_semantic_states = 1;
    let mut h = Harness::new(limits).unwrap();
    h.stage_scale(&ScaleSpec {
        name: "shared-instance-cap",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 9300,
    });
    h.commit();
    let c = caller_of(&h, 9300);
    let m = scale_key(0);
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.commit();
    h.observe_semantic(c, &m, init("C_SignInit", 8, ECDSA, 110));
    h.commit();
    let budget = h
        .coordinator()
        .registry()
        .gaps()
        .iter()
        .find_map(|g| g.budget.as_ref().filter(|b| b.resource == "semantic_state"))
        .unwrap();
    assert_eq!(budget.limit, 1);
    assert_eq!(budget.requested, 2);
}

#[test]
fn instance_s1_repeated_negative_preserves_post_boundary_operations() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Exact(k.clone()),
            instance::position(d, 2),
            InstanceReason::SemanticLoss,
        ));
    instance_feed(&mut h, &k, c, d, 3, init("C_SignInit", 7, ECDSA, 120));
    h.commit();
    for ordinal in [2, 1] {
        h.coordinator_mut()
            .registry_mut()
            .note_instance_semantic_loss(instance::loss(
                instance::Scope::Exact(k.clone()),
                instance::position(d, ordinal),
                InstanceReason::SemanticLoss,
            ));
        instance_register(&mut h, &k, c, 130);
        h.commit();
        let row = h
            .coordinator()
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap();
        let s = row.semantics.as_ref().unwrap();
        assert!(s.has_live_operations());
        assert_eq!(s.unknown(), 1);
        assert_eq!(row.api_returns, Some(2));
    }
    instance_feed(&mut h, &k, c, d, 4, op("C_Sign", 7, 140));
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
fn instance_s1_projection_agrees_across_consumers() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let ids = instance_router_ids(d, 3);
    let keys: Vec<_> = ids.into_iter().map(|id| instance_key(d, id, &m)).collect();
    for k in &keys {
        instance_register(&mut h, k, c, 100);
    }
    h.coordinator_mut()
        .registry_mut()
        .note_counted_use(None, c, &m, 100, 100, 100, 0);
    instance_feed(
        &mut h,
        &keys[0],
        c,
        d,
        1,
        init("C_SignInit", 7, RSA_PSS, 100),
    );
    instance_feed(&mut h, &keys[1], c, d, 2, init("C_SignInit", 7, ECDSA, 105));
    instance_feed(&mut h, &keys[0], c, d, 4, op("C_Sign", 7, 110));
    let mut fail = op("C_Sign", 7, 115);
    fail.rv = CkRv::GENERAL_ERROR.0;
    instance_feed(&mut h, &keys[1], c, d, 5, fail);
    h.coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(instance::loss(
            instance::Scope::Exact(keys[0].clone()),
            instance::position(d, 7),
            InstanceReason::SemanticLoss,
        ));
    h.coordinator_mut()
        .registry_mut()
        .retire_instance(instance::retirement(
            instance::Retirement::Exact(keys[0].clone()),
            instance::position(d, 8),
            InstanceReason::InstanceRetired,
        ));
    instance_feed(&mut h, &keys[0], c, d, 3, op("C_SignUpdate", 7, 108));
    h.commit();
    let p = Presentation::capture(h.coordinator(), "system", 0, 200, 1);
    let document = crate::inventory::render_json_from_presentation(&p);
    assert_eq!(document["instances"].as_array().map(Vec::len), Some(3));
    assert_eq!(document["semantic_edges"].as_array().map(Vec::len), Some(3));
    assert_eq!(document["edges"][0]["entries"]["count"], 100);
    let rows = document["semantic_edges"].as_array().unwrap();
    assert_eq!(rows[0]["api_returns"]["count"], 3);
    assert_eq!(rows[0]["api_returns"]["historical_only_returns"], 1);
    assert_eq!(rows[0]["operations"]["completed"], 1);
    assert_eq!(rows[0]["operations"]["calls"], 2);
    assert_eq!(rows[0]["coverage"]["lossy"], true);
    assert_eq!(document["instances"][0]["state"], "retired");
    assert_eq!(rows[1]["api_returns"]["count"], 2);
    assert_eq!(rows[1]["operations"]["failed"], 1);
    assert!(rows[2]["api_returns"]["count"].is_null());
    assert!(rows[2]["mechanisms"].is_null());
    assert!(rows[2]["operations"].is_null());
    assert!(
        rows[2]["semantics"]
            .as_str()
            .unwrap()
            .starts_with("unknown")
    );
    for (n, row) in rows.iter().enumerate() {
        assert_eq!(row["instance"], format!("i{n}"));
        assert_eq!(row["caller"], "c0");
        assert_eq!(row["module"], "m0");
        assert_eq!(
            row["entries"],
            serde_json::json!({"unit":"api_entries","count":null,"observation":"unavailable"})
        );
        assert_eq!(row["api_returns"]["unit"], "api_returns");
        let reasons: Vec<_> = row["coverage"]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        assert!(reasons.windows(2).all(|p| p[0] < p[1]));
        for private in [
            "task_cookie",
            "exec_id",
            "domain",
            "session",
            "slot_id",
            "async_value",
            "entry_ip",
            "router",
        ] {
            assert!(row.get(private).is_none());
            assert!(document["instances"][n].get(private).is_none());
        }
    }
    assert_eq!(document["budgets"]["instances"]["occupied"], 3);
    assert_eq!(
        document["budgets"]["instance_semantic_state"]["occupied"],
        2
    );
    assert_eq!(
        document["budgets"]["instance_semantic_state"]["unknown_edges"],
        1
    );
    assert_eq!(
        document["budgets"]["instance_semantic_state"]["shared_occupied"],
        2
    );
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 0);
    assert_eq!(
        document["budgets"]["instance_negative_state"]["occupied"],
        1
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = dir.path().join("instance-events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 30, 5).unwrap();
    emit_snapshot_as_events(&mut writer, &p, 200).unwrap();
    writer.finish(serde_json::json!({}), 200).unwrap();
    let events: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for (array, kind, key) in [
        ("instances", "instance_observed", "id"),
        ("semantic_edges", "semantic_edge_observed", "instance"),
    ] {
        let streamed: Vec<_> = events.iter().filter(|e| e["kind"] == kind).collect();
        assert_eq!(streamed.len(), 3);
        for row in document[array].as_array().unwrap() {
            let event = streamed
                .iter()
                .find(|e| e["event"][key] == row[key])
                .unwrap();
            assert_eq!(event["event"], *row);
        }
    }
    let snapshot = render_snapshot_with_verbosity(&p, crate::cli::TextVerbosity::Verbose);
    let frame = crate::inventory_dashboard::DisplayFrame {
        presentation: std::sync::Arc::new(p),
        log: crate::inventory_dashboard::LogTail::bounded().snapshot(),
    };
    let wide = String::from_utf8(render_frame(
        &frame,
        Viewport {
            width: 200,
            height: 120,
        },
        &DashboardState::new(),
    ))
    .unwrap();
    for text in [&snapshot, &wide] {
        for id in ["i0", "i1", "i2"] {
            assert!(text.contains(&format!("instance {id}")));
        }
        assert!(text.contains("api_returns=3"));
        assert!(text.contains("historical_only_returns=1"));
        assert!(text.contains("completed=1"));
        assert!(text.contains("failed=1"));
    }
    assert_eq!(
        wide.matches("entries 100").count(),
        1,
        "physical entry total appears once"
    );
    let narrow = String::from_utf8(render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 14,
        },
        &DashboardState::new(),
    ))
    .unwrap();
    assert!(narrow.contains("instances +3 hidden"), "{narrow}");
}

#[test]
fn instance_s1_unscanned_member_invalidates_current_operations() {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    h.coordinator_mut()
        .registry_mut()
        .note_counted_use(None, c, &m, 12, 100, 100, 0);
    h.commit();
    h.coordinator_mut().registry_mut().note_member_unscanned(c);
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    let state = row.semantics.as_ref().unwrap();
    assert!(!state.has_live_operations());
    assert_eq!(state.unknown(), 1);
    assert_eq!(row.api_returns, Some(1));
    assert!(row.lossy);
    assert_eq!(
        h.coordinator().registry().instances().next().unwrap().state,
        InstanceLifecycle::Uncertain
    );
    let document = crate::inventory::render_json_from_presentation(&Presentation::capture(
        h.coordinator(),
        "system",
        0,
        200,
        1,
    ));
    assert_eq!(document["edges"][0]["entries"]["count"], 12);
}
