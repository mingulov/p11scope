
#[test]
fn counted_use_for_a_refused_module_stages_no_count() {
    // Counted needs an admitted module: the backstop drops the
    // count (the witness stands); the absolute staging self-heals
    // on the next refresh after admission.
    let (mut native, caller) = NativeScene::new();
    let refused = ModuleKey::physical(8, 1, 77, Some("sha0077".into()), "/lib/r.so");
    let info = ModuleInfo {
        path: "/lib/r.so".into(),
        key: refused.clone(),
        double_loaded: false,
        build_id: None,
        identity_source: None,
        admission: AdmissionState::Refused,
        admission_class: None,
        admission_endpoints: None,
        admission_reasons: Vec::new(),
    };
    native
        .scene
        .coordinator
        .registry_mut()
        .note_mapping(caller, 7, info, 60);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.stage_pair_count(
        caller,
        &refused,
        PairCount {
            count: 5,
            first_ns: 100,
            anchor_ns: 100,
            last_ns: 200,
            retirement_usable: false,
            diagnostic_observation: 0,
            diagnostic_transition: 0,
        },
        100,
        0,
        None,
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let id = registry.module_id_for(&refused).expect("edge retained");
    let edge = registry.edge(caller, id).expect("edge retained");
    assert_eq!(edge.entry_count, 0);
    assert_eq!(
        registry.coverage(edge),
        UseCoverage::Unknown(UnknownReason::NotAdmitted)
    );
}

#[test]
fn a_pair_insert_failure_reads_absent_pairs_uncounted() {
    // C7 C4: CALLER_EVIDENCE[2] fires, so some pair has use but no
    // row — absence proves nothing. The edge reads `uncounted`
    // (never 0), the uncounted reason wins over the coincident
    // loss demotion, and no later pass starts a watch.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(7, 500));
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(7, 120);
    scene.coordinator.registry.publish();
    assert!(watched(&scene.coverage(caller)));
    let mut bad = witness_batch();
    bad.health.caller_evidence = Some([0, 0, 1, 0]);
    bad.health_regression =
        Some("native capture health counters rose: CALLER_EVIDENCE[2] 0->1".into());
    bad.health_baseline_ns = 120;
    bad.health_read_ns = 160;
    scene.coordinator.note_witness_batch(&bad);
    scene.coordinator.registry.publish();
    match scene.coverage(caller) {
        UseCoverage::Unknown(UnknownReason::Uncounted(evidence)) => {
            assert!(
                evidence.contains("PairInsertFailure"),
                "points at the evidence: {evidence}"
            );
        }
        other => panic!("an absent pair reads uncounted, got {other:?}"),
    }
    let registry = &scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 0);
    assert_eq!(
        registry.entry_observation(edge),
        crate::discovery::caller_registry::EntryObservation::UnknownUnavailable,
        "a zero under uncounted is never observed"
    );
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "usage coverage pair insert failure"),
        "{:?}",
        registry.gaps()
    );
    // A later pass withholds the watch: still uncounted, not watched.
    scene.project(7, 170);
    scene.coordinator.registry.publish();
    assert!(
        matches!(
            scene.coverage(caller),
            UseCoverage::Unknown(UnknownReason::Uncounted(_))
        ),
        "{:?}",
        scene.coverage(caller)
    );
}

#[test]
fn a_rising_count_reads_recent_on_the_dashboard_display_while_in_window() {
    // Dashboard display only: a counted edge reads recently-observed
    // on screen while its rise is in the trailing window, quiet once
    // stale — and a fresh rise always beats quiet. (Each capture is
    // an independent snapshot; only the stamps order them. The
    // recorded signal is per-pass; see
    // `per_pass_activity_reads_a_rise_then_quiet_on_unchanged_passes`.)
    use crate::inventory_present::{Activity, Presentation};
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    let activity_at = |native: &NativeScene, now_ns: u64, window_ns: u64| {
        Presentation::capture_dashboard(
            &native.scene.coordinator,
            "s",
            0,
            now_ns,
            1,
            now_ns,
            window_ns,
        )
        .edges
        .into_iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge")
        .activity
    };
    assert_eq!(activity_at(&native, 1500, 1000), Activity::RecentlyObserved);
    assert_eq!(
        activity_at(&native, 3000, 1000),
        Activity::Quiet,
        "stale with no fresh rise"
    );
    native.counts_read(Vec::new(), vec![(41, 1, 0, 6)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        activity_at(&native, 1571, 1000),
        Activity::RecentlyObserved,
        "the rise at 1071 beats quiet"
    );
}

#[test]
fn a_late_mapped_module_keeps_its_first_use_count() {
    // P1-3: a caller already bound through module A loads module B;
    // the pass that stages B's mapping also reads B's first-use row
    // (bound at once through the cached caller identity) before
    // committing the mapping. The witness resolves onto the committed
    // edge — and so must the count: later refreshes advance it,
    // never skip a permanently dropped pair.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    // Bound through A first: the image's identity is cached.
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    assert!(
        matches!(native.scene.coverage(caller), UseCoverage::Counted { .. }),
        "the A edge is counted: {:?}",
        native.scene.coverage(caller)
    );
    // The late module: absorbed (attach set knows it at once, like
    // the scan's absorb_lowering) but mapped only in the same
    // staging window as its first-use row.
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &b, &fx::offsets(2))),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    let endpoint_b = absorbed_b.delta.endpoints[0];
    native.scene.verdicts.extend(absorbed_b.verdicts);
    // One staging window, no commit between: project A+B (B's mapping
    // stages, uncommitted) then read B's first-use row (immediate
    // bind through the cached identity).
    native.scene.project_paths(7, &[&a_path, &b], 200);
    let row_b = WitnessRow::scripted(
        native.domain,
        41,
        1,
        endpoint_b.object,
        endpoint_b.id,
        7,
        210,
    );
    native.read(vec![row_b]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge_b = |native: &NativeScene| {
        let registry = &native.scene.coordinator.registry;
        let edge = registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|p| p.contains("b.so")))
            })
            .expect("the caller has its B edge");
        (edge.entry_count, registry.coverage(edge))
    };
    // Premise: the witness resolved onto the committed edge.
    assert!(
        matches!(
            edge_b(&native).1,
            UseCoverage::Witnessed { .. } | UseCoverage::Counted { .. }
        ),
        "the B witness resolved: {:?}",
        edge_b(&native).1
    );
    // A later count increase must advance the edge, not skip it.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: endpoint_b.object,
        count: 9,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let (count, coverage) = edge_b(&native);
    assert_eq!(count, 9, "the B edge advanced to 9");
    assert!(
        matches!(coverage, UseCoverage::Counted { .. }),
        "the B edge reads counted: {coverage:?}"
    );
}

#[test]
fn a_count_never_lands_where_its_witness_reads_ambiguous() {
    // P3 commit-visibility (astra#1, round 2 F7): the caller is
    // already cached — bound through a DIFFERENT physical object
    // (C) whose edge is committed — then B's mapping stages in the
    // same window as the shared object's ACTUAL FIRST-EVER row
    // (production delivers first sights once: the reader skips
    // seen rows and sends rises as count updates, never a second
    // first sight). The witness resolves ambiguous at publication
    // — and so must the count: a Bound(A) cached from the
    // pre-publish committed snapshot would attribute the shared
    // use to A.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    // Cache the caller through C, a separate physical object with
    // its own endpoint: C's edge commits with its first-sight
    // count before the shared object is ever seen.
    let c = fx::provider(&native.scene._dir, "c.so", "provider-c");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&c, "sha-c")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_c = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &c, &fx::offsets(1))),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed_c.verdicts);
    let endpoint_c = absorbed_c.delta.endpoints[0];
    native.scene.project_paths(7, &[&a_path, &c], 140);
    let row_c = WitnessRow::scripted(
        native.domain,
        41,
        1,
        endpoint_c.object,
        endpoint_c.id,
        7,
        150,
    );
    native.witness(vec![row_c]);
    // B shares A's first endpoint: its table targets A's object.
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&c, "sha-c"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module_with_targets(
                &native.scene.pins,
                &b,
                &[(&a_path, 0x1000)],
            )),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed_b.verdicts);
    let shared = native.scene.delta.endpoints[0];
    let members: Vec<_> = native
        .scene
        .coordinator
        .attach_set
        .modules_with_member(shared.id)
        .collect();
    assert_eq!(
        members.len(),
        2,
        "A and B share the witnessed endpoint: {members:?}"
    );
    // One staging window, no commit between: project A+B+C (B's
    // mapping stages, uncommitted — the committed snapshot sees A
    // and C only) then read the shared endpoint's first-ever row
    // with a risen first-sight count.
    native.scene.project_paths(7, &[&a_path, &b, &c], 200);
    let mut row = WitnessRow::scripted(native.domain, 41, 1, shared.object, shared.id, 7, 210);
    row.entry_count = 9;
    native.read(vec![row]);
    native.scene.coordinator.commit_batch(false).unwrap();
    // Premise: the witness resolved ambiguous at publication.
    let placement = native.scene.coordinator.registry.witness_placement();
    assert_eq!(
        placement.ambiguous, 1,
        "the shared-endpoint witness reads ambiguous: {placement:?}"
    );
    let counts = |native: &NativeScene| {
        let registry = &native.scene.coordinator.registry;
        let mut counts: Vec<(String, u64)> = registry
            .edges()
            .filter(|edge| edge.caller == caller)
            .map(|edge| {
                let path = registry
                    .module(edge.module)
                    .map(|module| module.paths.iter().next().cloned().unwrap_or_default())
                    .unwrap_or_default();
                (path, edge.entry_count)
            })
            .collect();
        counts.sort();
        counts
    };
    let counts = counts(&native);
    assert_eq!(counts.len(), 3, "all three edges exist: {counts:?}");
    assert!(
        counts.iter().all(|(_, count)| *count <= 1),
        "no edge carries the ambiguous use's count: {counts:?}"
    );
    assert_eq!(
        counts
            .iter()
            .find(|(path, _)| path.contains("c.so"))
            .map(|(_, count)| *count),
        Some(1),
        "C keeps only its own first-sight count: {counts:?}"
    );
    assert_eq!(
        counts
            .iter()
            .find(|(path, _)| path.contains("a.so"))
            .map(|(_, count)| *count),
        Some(0),
        "the shared use's count never lands on A: {counts:?}"
    );
}

#[test]
fn count_only_growth_after_sharing_appears_is_withheld() {
    // P3 sharing (round 2, F7/S5): the pair binds to A while A is
    // the sole owner and commits Bound(A) with its history; then B
    // appears sharing the endpoint and commits. A
    // production-shaped count-only update (the reader skips the
    // seen row — rises ride as updates, never a second first
    // sight) preserves history while withholding attribution of
    // the now-ambiguous growth.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module_with_targets(
                &native.scene.pins,
                &b,
                &[(&a_path, 0x1000)],
            )),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed_b.verdicts);
    let shared = native.scene.delta.endpoints[0];
    // Sharing appears and commits: B's edge exists alongside A's.
    native.scene.project_paths(7, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge_count = |native: &NativeScene, needle: &str| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| edge.entry_count)
    };
    assert_eq!(edge_count(&native, "a.so"), Some(1), "history stands");
    assert_eq!(edge_count(&native, "b.so"), Some(0), "B starts unused");
    // Production-shaped count-only growth: no rows (seen), only
    // the risen count — twice, so stickiness is pinned too.
    for count in [9u64, 20] {
        let at = native.stamps.tick();
        let mut batch = witness_batch();
        batch.domain = native.domain;
        batch.counts = vec![crate::attach::capture::CallerCountUpdate {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 41,
                exec_id: 1,
            },
            object: shared.object,
            count,
        }];
        batch.health.discovery_counters = Some([0; 5]);
        batch.health_read_ns = at;
        batch.rows_read_ns = at + 1;
        batch.counts_read_ns = at + 1;
        native.stage(NativeBatch::Witness(Box::new(batch)));
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    assert_eq!(
        edge_count(&native, "a.so"),
        Some(1),
        "history is preserved while ambiguous growth is withheld"
    );
    assert_eq!(
        edge_count(&native, "b.so"),
        Some(0),
        "ambiguous growth never lands on B either"
    );
}

#[test]
fn recovery_sighting_refusal_waits_only_for_a_missing_cookie() {
    // Every unbound reason names its recovery side explicitly: only a
    // missing cookie waits; an incomparable completion clock cancels,
    // since it supplies no authority to wait for. Moving any reason
    // across the classifier arms must fail here.
    assert_eq!(
        classify_recovery_sighting_refusal(UnboundReason::CookieUnavailable),
        RecoverySightingRefusal::Wait,
    );
    for reason in [
        UnboundReason::NoLiveCaller,
        UnboundReason::CallerExited,
        UnboundReason::CookieMismatch,
        UnboundReason::BeforeAdmission,
        UnboundReason::ExecAfterAdmission,
        UnboundReason::LifecycleLoss,
        UnboundReason::ExecAmbiguous,
        UnboundReason::ExecTransition,
        UnboundReason::ExecCoverageGap,
        UnboundReason::ClocksIncomparable,
        UnboundReason::EvidenceIncomplete,
        UnboundReason::Capacity,
    ] {
        assert_eq!(
            classify_recovery_sighting_refusal(reason),
            RecoverySightingRefusal::Cancel,
            "{reason:?} must cancel the retirement candidate, never wait",
        );
    }
}

#[test]
fn diagnostic_binding_reason_maps_every_unbound_reason() {
    // The diagnostic projection of each census reason, pinned per
    // variant: an incomparable completion clock reads unproven, never
    // changed-identity. Dropping any explicit arm must fail here.
    for (reason, expected) in [
        (
            UnboundReason::CookieUnavailable,
            DiagnosticReason::BindingUnproven,
        ),
        (
            UnboundReason::ExecCoverageGap,
            DiagnosticReason::BindingUnproven,
        ),
        (
            UnboundReason::ClocksIncomparable,
            DiagnosticReason::BindingUnproven,
        ),
        (
            UnboundReason::EvidenceIncomplete,
            DiagnosticReason::BindingUnproven,
        ),
        (UnboundReason::LifecycleLoss, DiagnosticReason::CaptureLoss),
        (UnboundReason::Capacity, DiagnosticReason::BudgetRefused),
        (
            UnboundReason::NoLiveCaller,
            DiagnosticReason::IdentityChanged,
        ),
        (
            UnboundReason::CallerExited,
            DiagnosticReason::IdentityChanged,
        ),
        (
            UnboundReason::CookieMismatch,
            DiagnosticReason::IdentityChanged,
        ),
        (
            UnboundReason::BeforeAdmission,
            DiagnosticReason::IdentityChanged,
        ),
        (
            UnboundReason::ExecAfterAdmission,
            DiagnosticReason::IdentityChanged,
        ),
        (
            UnboundReason::ExecAmbiguous,
            DiagnosticReason::IdentityChanged,
        ),
        (
            UnboundReason::ExecTransition,
            DiagnosticReason::IdentityChanged,
        ),
    ] {
        assert_eq!(
            diagnostic_binding_reason(reason),
            expected,
            "{reason:?} must project to {expected:?}",
        );
    }
}

#[test]
fn shared_cancel_cites_the_held_read_instead_of_an_unknown_prefix() {
    // The live G21 transition pilot folds every shared unit's retained
    // read into the unknown withheld prefix (after=32, through=33,
    // absolute=null) while the classified held emit is suppressed, so
    // no shared unit keeps its original-read citation. A cancel whose
    // held read covers the flushed tip must emit the classified unit
    // and leave no unknown row overlapping it.
    use crate::inventory_diagnostics::{CaptureOutcome, CaptureSettlement, RetainedIdentityView};
    struct SilentView;
    impl RetainedIdentityView for SilentView {
        fn application(&self, _: u32) -> Option<&str> {
            None
        }
        fn module(&self, _: u32) -> Option<&str> {
            None
        }
    }
    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator
        .enable_diagnostics(DiagnosticConfig {
            ordinary_capacity: 8,
            exceptional_capacity: 8,
            ..DiagnosticConfig::default()
        })
        .unwrap();
    let key = PairKey {
        image: DomainCookie::scripted(NativeDomainId::mint(), 41),
        exec: 7,
        object: 3,
    };
    // The retained original observation for the shared unit.
    let mut observation =
        DiagnosticRecord::new(DiagnosticKind::CountObservation).with_pair(key.diagnostic_key());
    observation.absolute = Some(33);
    observation.pre = Some(100);
    observation.post = Some(110);
    let observed = coordinator
        .diag.diagnostics
        .as_mut()
        .unwrap()
        .record(observation)
        .unwrap();
    let read = PairCount {
        count: 33,
        first_ns: 90,
        anchor_ns: 100,
        last_ns: 110,
        retirement_usable: true,
        diagnostic_observation: observed,
        diagnostic_transition: 0,
    };
    // Live cancel state: the watermark is behind the shared unit while
    // a folded read already advanced the withheld tip onto it.
    let mut recovery = PairRecovery {
        caller: CallerId(1),
        endpoint: EndpointId(1),
        carrier: ModuleId(1),
        ordinary_checkpoint: 0,
        epoch: None,
        scan: None,
        sighting: None,
        fence: None,
        pending_reads: [None, None, None],
        withheld_through: 33,
        discarded_through: 32,
        watermark: 32,
        blocked: true,
        recovered: false,
        deferred_count: false,
        receipt_refused: false,
        counted_until_ns: 0,
        epoch_pending: false,
        diagnostic: RecoveryDiagnostics::default(),
    };
    coordinator.cancel_retirement_candidate(
        key,
        &mut recovery,
        Some(read),
        DiagnosticReason::SharedOwner,
    );
    let finished = coordinator
        .take_diagnostics(DiagnosticOutcome {
            capture_outcome: CaptureOutcome::Completed,
            capture_settlement: CaptureSettlement::Unsettled,
        })
        .unwrap();
    let mut buf = Vec::new();
    finished
        .write_jsonl(&mut buf, &SilentView, || false)
        .unwrap();
    let rows: Vec<serde_json::Value> = buf
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(serde_json::from_slice)
        .collect::<Result<_, _>>()
        .unwrap();
    let withheld: Vec<_> = rows
        .iter()
        .filter(|row| row["kind"] == "count_decision" && row["decision"] == "withheld")
        .collect();
    assert_eq!(
        withheld.len(),
        1,
        "one classified unit, no unknown prefix: {withheld:?}"
    );
    let unit = withheld[0];
    assert_eq!(unit["reason"], "shared_owner");
    assert_eq!(unit["after"], 32);
    assert_eq!(unit["through"], 33);
    assert_eq!(unit["absolute"], 33);
    assert_eq!(unit["pre"], 100);
    assert_eq!(unit["post"], 110);
    assert_eq!(unit["observation_ref"]["status"], "retained");
    assert_eq!(unit["observation_ref"]["seq"], observed);
}

#[test]
fn staged_but_unpublished_sharer_withholds_count_only_growth() {
    // P3 sharing window (round 3, F3-01): the pair binds to A while
    // A is the sole owner and commits Bound(A) with its history;
    // then B is admitted (extend) and its mapping stages but does
    // NOT commit before a production-shaped count-only update
    // arrives in the same window. Admitted [A, B] but edged [A]:
    // the cached arm must NOT confirm — the growth withholds from
    // A and the publication (which commits B's mapping alongside)
    // resolves the pair ambiguous.
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module_with_targets(
                &native.scene.pins,
                &b,
                &[(&a_path, 0x1000)],
            )),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed_b.verdicts);
    let shared = native.scene.delta.endpoints[0];
    // One staging window, no commit between: B's mapping stages
    // (admitted, uncommitted — the committed snapshot still sees A
    // only), then the risen count arrives.
    native.scene.project_paths(7, &[&a_path, &b], 200);
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 20,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge_count = |native: &NativeScene, needle: &str| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| edge.entry_count)
    };
    assert_eq!(
        edge_count(&native, "a.so"),
        Some(1),
        "staged-but-unpublished sharing withholds the window's growth from the cached edge"
    );
    assert_eq!(
        edge_count(&native, "b.so"),
        Some(0),
        "the window's growth never lands on B either"
    );
}

#[test]
fn ownership_transfer_forwards_only_post_demotion_growth() {
    // P3 ownership transfer (round 3, F3-03): the pair binds to A
    // while A is the sole owner and builds history; then B shares
    // the endpoint and commits edged, and A's endpoint membership
    // is removed (per-pass re-lowering re-records A memberless)
    // while B stays the sole admitted member. The next count
    // advance demotes: B must carry only post-demotion growth and
    // A keeps exactly its history — never `Placed`-elsewhere with
    // the absolute count (duplication plus backdated `first_ns`).
    use crate::discovery::inventory_attach_set::tests as fx;
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row_a = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row_a]);
    // History while A is the sole owner.
    native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
    let a_path = native.scene.path.clone();
    native.scene.pins = fx::pass_pins(&[(&a_path, "sha-a"), (&b, "sha-b")]);
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let absorbed_b = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module_with_targets(
                &native.scene.pins,
                &b,
                &[(&a_path, 0x1000)],
            )),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(absorbed_b.verdicts);
    let shared = native.scene.delta.endpoints[0];
    // Sharing appears and commits: B's edge exists alongside A's.
    native.scene.project_paths(7, &[&a_path, &b], 200);
    native.scene.coordinator.commit_batch(false).unwrap();
    // A's membership is removed (re-record memberless); B stays
    // the sole admitted member, edged.
    let policy =
        crate::plan::AdmissionPolicy::Inventory(native.scene.coordinator.attach_set.budget());
    let relowered = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(
            std::slice::from_ref(&fx::module(&native.scene.pins, &a_path, &[])),
            &native.scene.pins,
            policy,
        ),
        &native.scene.pins,
    );
    native.scene.verdicts.extend(relowered.verdicts);
    let members: Vec<_> = native
        .scene
        .coordinator
        .attach_set
        .modules_with_member(shared.id)
        .collect();
    assert_eq!(
        members.len(),
        1,
        "B is the sole admitted member after A's membership is removed: {members:?}"
    );
    // One advance past the history.
    let at = native.stamps.tick();
    let mut batch = witness_batch();
    batch.domain = native.domain;
    batch.counts = vec![crate::attach::capture::CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: shared.object,
        count: 6,
    }];
    batch.health.discovery_counters = Some([0; 5]);
    batch.health_read_ns = at;
    batch.rows_read_ns = at + 1;
    batch.counts_read_ns = at + 1;
    native.stage(NativeBatch::Witness(Box::new(batch)));
    native.scene.coordinator.commit_batch(false).unwrap();
    let edge_of = |native: &NativeScene, needle: &str| {
        let registry = &native.scene.coordinator.registry;
        registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.iter().any(|path| path.contains(needle)))
            })
            .map(|edge| (edge.entry_count, edge.entry_first_seen_ns))
    };
    let (a_count, _) = edge_of(&native, "a.so").expect("A keeps its edge");
    assert_eq!(a_count, 5, "A keeps exactly its history");
    let (b_count, b_first) = edge_of(&native, "b.so").expect("B keeps its edge");
    assert_eq!(b_count, 1, "B carries only post-demotion growth");
    assert_eq!(
        a_count + b_count,
        6,
        "no duplication: the edges sum to the pair's absolute count"
    );
    assert_eq!(
        b_first,
        Some(at + 1),
        "B's first sight is the demoting read, never the pair's backdated history"
    );
}
