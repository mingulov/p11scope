
fn instance_physical_gap_trace(recover: bool) {
    let (mut h, c, m) = single_edge();
    let d = NativeDomainId::mint();
    let k = instance_key(d, instance_router_ids(d, 1)[0], &m);
    instance_register(&mut h, &k, c, 100);
    instance_feed(&mut h, &k, c, d, 1, init("C_SignInit", 7, RSA_PSS, 100));
    instance_feed(&mut h, &k, c, d, 2, op("C_Sign", 7, 105));
    h.commit();
    // This test-only factory can fabricate continuity authority. In H3 held
    // envelopes still need the finalization barrier before publication.
    let held_init = instance::call(
        k.clone(),
        c,
        instance::position(d, 3),
        init("C_SignInit", 7, ECDSA, 108),
        None,
    );
    let held_sign = instance::call(
        k.clone(),
        c,
        instance::position(d, 4),
        op("C_Sign", 7, 109),
        None,
    );
    {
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
                instance::position(d, 5),
                InstanceReason::SemanticLoss,
            ));
    }
    let module = h.coordinator().registry().module_id_for(&m).unwrap();
    h.coordinator_mut()
        .registry_mut()
        .note_module_absent(c, module, false, 110);
    h.coordinator_mut().registry_mut().note_mapping(
        c,
        9000,
        ModuleInfo {
            path: "/scale/m0.so".into(),
            key: m,
            double_loaded: false,
            build_id: None,
            identity_source: Some("workload".into()),
            admission: crate::discovery::caller_registry::AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        120,
    );
    instance_register(&mut h, &k, c, 120);
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(held_init);
    h.coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(held_sign);
    h.commit();
    let row = h
        .coordinator()
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(4));
    assert_eq!(row.historical_only_returns, 2);
    assert_eq!(row.semantics.as_ref().unwrap().started(), 1);
    assert_eq!(row.semantics.as_ref().unwrap().completed(), 1);
    assert!(!row.semantics.as_ref().unwrap().has_live_operations());
    if recover {
        // A separately fresh recovery receipt authorizes these original records.
        instance_feed(&mut h, &k, c, d, 6, init("C_SignInit", 7, ECDSA, 130));
        instance_feed(&mut h, &k, c, d, 7, op("C_Sign", 7, 140));
        h.commit();
        let row = h
            .coordinator()
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap();
        assert_eq!(row.api_returns, Some(6));
        assert_eq!(row.historical_only_returns, 2);
        assert_eq!(row.semantics.as_ref().unwrap().completed(), 2);
        assert_eq!(row.semantics.as_ref().unwrap().started(), 2);
        assert!(row.lossy);
    }
}

#[test]
fn instance_s1_physical_gap_barrier_blocks_preminted_returns_after_remap() {
    instance_physical_gap_trace(false);
}

#[test]
fn instance_s1_physical_gap_recovery_reduces_fresh_pair() {
    instance_physical_gap_trace(true);
}
