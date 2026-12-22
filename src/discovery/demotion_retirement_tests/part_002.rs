
impl Scene {
    fn shared() -> Self {
        let mut scene = Self::placed();
        scene.observe(true, true, 200);
        scene.count(7);
        assert_eq!(edge_count(&scene.native, scene.caller, "a.so"), 5);
        scene
    }

    pub(super) fn placed() -> Self {
        Self::placed_with_diagnostics(None)
    }

    pub(super) fn placed_with_diagnostics(
        config: Option<crate::inventory_diagnostics::DiagnosticConfig>,
    ) -> Self {
        let (mut native, caller) = NativeScene::new();
        if let Some(config) = config {
            native.scene.coordinator.enable_diagnostics(config).unwrap();
        }
        native
            .scene
            .coordinator
            .binder
            .set_current_binding_clock(query_clock);
        native.answer(7, 500, 41);
        let row = native.row(41, 1, 7, 100, 0);
        native.witness(vec![row]);
        native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        let a = native.scene.path.clone();
        let b = fx::provider(&native.scene._dir, "b.so", "provider-b");
        let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
        let generation = crate::inspect_system::MemberGeneration {
            start_time: Some(500),
            exe: native
                .scene
                .coordinator
                .adapter
                .record(caller)
                .unwrap()
                .exe
                .clone(),
        };
        Self {
            native,
            caller,
            a,
            b,
            pins,
            generation,
        }
    }

    fn catalog(&self, a_present: bool, complete: bool, at: u64) -> crate::inspect_system::Catalog {
        let paths: Vec<&std::path::Path> = if a_present {
            vec![&self.a, &self.b]
        } else {
            vec![&self.b]
        };
        let mut catalog = capture_catalog(&self.pins, &paths, 7, Some(self.generation.clone()));
        if complete {
            catalog.processes[0].complete_scan =
                Some(crate::inspect_system::CompleteMemberScan::scripted(
                    self.generation.clone(),
                    at,
                    at + 1,
                ));
        }
        let modules: Vec<_> = paths
            .iter()
            .map(|path| fx::module_with_targets(&self.pins, path, &[(&self.a, 0x1000)]))
            .collect();
        catalog.lowering = Some(crate::inspect_system::CatalogLowering {
            plan: fx::lower_named(
                &modules,
                &self.pins,
                crate::plan::AdmissionPolicy::Inventory(
                    self.native.scene.coordinator.attach_set.budget(),
                ),
            ),
            pins: fx::pass_pins(&[(&self.a, "sha-a"), (&self.b, "sha-b")]),
            modules: Vec::new(),
        });
        catalog
    }

    fn apply(&mut self, catalog: crate::inspect_system::Catalog, at: u64) {
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native.scene.coordinator.apply_catalog(
            catalog,
            &mut crate::discovery::engine::inventory::UnavailableImageGuard,
            &mut self.native.cookies,
            at + 100,
            at,
        );
        self.native.scene.coordinator.commit_batch(false).unwrap();
    }

    pub(super) fn observe(&mut self, a_present: bool, complete: bool, at: u64) {
        self.apply(self.catalog(a_present, complete, at), at);
    }

    pub(super) fn count(&mut self, absolute: u64) {
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native
            .counts_read(Vec::new(), vec![(41, 1, 0, absolute)]);
        self.native.scene.coordinator.commit_batch(false).unwrap();
    }

    pub(super) fn horizons(&mut self) {
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native.drain();
        self.native.read(Vec::new());
        self.native.scene.coordinator.commit_batch(false).unwrap();
    }

    pub(super) fn bracketed_count(&mut self, absolute: u64, pre: u64, post: u64, failed: bool) {
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        let NativeBatch::Witness(mut batch) =
            self.native.stamps.read(self.native.domain, Vec::new())
        else {
            unreachable!()
        };
        batch.counts = vec![CallerCountUpdate {
            image: p11scope_ebpf_common::ImageIdentity {
                task_cookie: 41,
                exec_id: 1,
            },
            object: self.native.scene.delta.endpoints[0].object,
            count: absolute,
        }];
        batch.counts_read_ns = pre;
        batch.rows_read_ns = post;
        if failed {
            batch.refresh_sweep_gaps = true;
        }
        self.native.stage(NativeBatch::Witness(batch));
        self.native.scene.coordinator.commit_batch(false).unwrap();
    }

    pub(super) fn counts(&self) -> (u64, u64) {
        (
            edge_count(&self.native, self.caller, "a.so"),
            edge_count(&self.native, self.caller, "b.so"),
        )
    }
}

#[test]
fn demotion_retirement_invalid_original_bracket_and_refresh_never_fence() {
    for (pre, post, failed) in [
        (301, 302, false),
        (0, 400, false),
        (400, 399, false),
        (400, u64::MAX, false),
        (400, 401, true),
    ] {
        let mut scene = Scene::shared();
        scene.observe(false, true, 300);
        scene.bracketed_count(8, pre, post, failed);
        scene.horizons();
        scene.count(8); // An equal read cannot replace the bad original bracket.
        scene.horizons();
        assert_eq!(scene.counts(), (5, 0));
        scene.count(10);
        scene.horizons();
        assert_eq!(
            scene.counts(),
            (5, 0),
            "the first healthy advance is the fence"
        );
        scene.count(12);
        scene.horizons();
        assert_eq!(
            scene.counts(),
            (5, 2),
            "healthy input must recover after its own fence"
        );
    }
    let mut saturated = Scene::shared();
    saturated.observe(false, true, 300);
    saturated.count(u64::MAX);
    saturated.horizons();
    assert_eq!(
        saturated.counts(),
        (5, 0),
        "a saturated absolute cannot fence or allocate"
    );
}

#[test]
fn demotion_retirement_another_endpoint_of_same_object_keeps_ownership_shared() {
    let mut scene = Scene::shared();
    let c = fx::provider(&scene.native.scene._dir, "c.so", "provider-c");
    scene.pins = fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b"), (&c, "sha-c")]);
    for at in [300, 350] {
        let mut catalog = capture_catalog(
            &scene.pins,
            &[&scene.b, &c],
            7,
            Some(scene.generation.clone()),
        );
        catalog.processes[0].complete_scan =
            Some(crate::inspect_system::CompleteMemberScan::scripted(
                scene.generation.clone(),
                at,
                at + 1,
            ));
        let modules = [
            fx::module_with_targets(&scene.pins, &scene.b, &[(&scene.a, 0x1000)]),
            fx::module_with_targets(&scene.pins, &c, &[(&scene.a, 0x2000)]),
        ];
        catalog.lowering = Some(crate::inspect_system::CatalogLowering {
            plan: fx::lower_named(
                &modules,
                &scene.pins,
                crate::plan::AdmissionPolicy::Inventory(
                    scene.native.scene.coordinator.attach_set.budget(),
                ),
            ),
            pins: fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b"), (&c, "sha-c")]),
            modules: Vec::new(),
        });
        scene.apply(catalog, at);
    }
    scene.count(8);
    scene.horizons();
    scene.count(10);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 0),
        "all retained endpoints of the physical object participate"
    );
    assert!(matches!(
        scene.native.scene.coordinator.pairs.count_ownership.candidates(
            scene.caller,
            scene.native.scene.delta.endpoints[0].object.index()
        ),
        CurrentCandidates::Shared
    ));
    scene.observe(false, true, 500);
    scene.count(11);
    scene.horizons();
    scene.count(13);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 2),
        "removing the other current root eventually permits its own fence"
    );
}

#[test]
fn demotion_retirement_pending_handles_and_epochs_are_checked() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(8);
    scene.horizons();
    scene.native.scene.coordinator.placement.next_pending_id = u64::MAX;
    scene.count(10);
    scene.horizons();
    scene.count(12);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 0),
        "handle exhaustion is sticky and never aliases an older decision"
    );
    let mut scene = Scene::shared();
    scene
        .native
        .scene
        .coordinator
        .pairs.count_ownership
        .exhaust_epochs();
    scene.observe(false, true, 300);
    scene.count(8);
    scene.horizons();
    scene.count(10);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 0),
        "catalog/eligibility exhaustion refuses recovery permanently"
    );
}

// This uses catalog absence, never fabricated empty-A relowering or a second witness.
#[test]
fn demotion_retirement_absent_owner_resumes_after_real_advance_fence() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(8);
    scene.horizons();
    assert_eq!(scene.counts(), (5, 0), "fence growth stays unallocated");
    scene.count(10);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 2),
        "only growth beyond the advancing fence resumes"
    );
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .attach_set
            .modules_with_member(scene.native.scene.delta.endpoints[0].id)
            .count(),
        2,
        "historical membership remains"
    );
}

#[test]
fn demotion_retirement_fence_gap_does_not_double_disclose_shared_history() {
    let mut scene = Scene::shared();
    let before = scene.native.scene.coordinator.registry.gaps().len();
    scene.observe(false, true, 300);
    scene.count(8);
    scene.horizons();
    let gaps: Vec<_> = scene
        .native
        .scene
        .coordinator
        .registry
        .gaps()
        .iter()
        .skip(before)
        .filter(|gap| gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_REJECTED)
        .collect();
    assert_eq!(gaps.len(), 1, "the fence has one new gap-only disposition");
    assert!(gaps[0].reason.contains("(7, 8]") && gaps[0].reason.contains("1 unattributed calls"));
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .witness_placement()
            .total(),
        1,
        "the boundary never invents a witness"
    );
    scene.count(10);
    scene.horizons();
    assert_eq!(scene.counts(), (5, 2));
}

#[test]
fn demotion_retirement_pending_observations_and_historical_range_union_are_immutable() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(8);
    scene.horizons();
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 12)]);
    let mut observations: Vec<_> = scene
        .native
        .scene
        .coordinator
        .placement.pending_ids
        .values()
        .map(|pending| pending.observation.count)
        .collect();
    observations.sort_unstable();
    assert_eq!(
        observations,
        vec![10, 12],
        "each handle keeps the exact read that staged its range"
    );
    scene.native.scene.source.kill(7);
    scene.native.scene.coordinator.observe_empty_pass(
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        "owned caller ended before publication",
        350,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene.counts(),
        (5, 4),
        "already staged historical ranges publish once despite current cancellation"
    );
    for _ in 0..3 {
        scene.native.scene.coordinator.commit_batch(false).unwrap();
    }
    assert_eq!(
        scene.counts(),
        (5, 4),
        "repeated publication cannot duplicate either range"
    );
    scene.count(14);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 4),
        "stale decisions cannot authorize newer growth"
    );
}

#[test]
fn demotion_retirement_incomplete_observation_never_shrinks_candidates() {
    for mutation in 0..6 {
        let mut scene = Scene::shared();
        let mut catalog = scene.catalog(false, true, 300);
        match mutation {
            0 => catalog.processes[0].complete_scan = None,
            1 => catalog.processes[0].status = crate::inspect_system::MemberStatus::MapsMatched,
            2 => catalog.processes[0].generation = None,
            3 => catalog.processes[0].generation.as_mut().unwrap().start_time = Some(501),
            4 => {
                catalog.processes[0].status =
                    crate::inspect_system::MemberStatus::MemoryUnavailable {
                        reason: "unavailable",
                    }
            }
            _ => catalog.processes.clear(),
        }
        scene.apply(catalog, 300);
        scene.count(8);
        scene.horizons();
        scene.count(10);
        scene.horizons();
        assert_eq!(
            scene.counts(),
            (5, 0),
            "incomplete or missing observation {mutation} retains ambiguity"
        );
    }
}

#[test]
fn demotion_retirement_pending_proof_reuses_first_fence_and_supporting_scan() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(8);
    let queries = scene.native.cookies.queries;
    scene.observe(false, true, 400);
    scene.count(10);
    scene.observe(false, true, 500);
    assert_eq!(
        scene.native.cookies.queries, queries,
        "equivalent scans reuse the fresh sighting"
    );
    let recovery = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .values()
        .next()
        .unwrap();
    assert_eq!(recovery.fence.unwrap().count, 8);
    assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
    assert_eq!(scene.counts(), (5, 0), "horizons still pending");
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 2),
        "settling without a further increase must keep the fence at eight"
    );
}

#[test]
fn demotion_retirement_adapter_retirement_and_finish_cancel_saved_sightings() {
    for finish in [false, true] {
        let mut scene = Scene::shared();
        scene.observe(false, true, 300);
        scene.count(8);
        if finish {
            scene.native.stage(NativeBatch::Finish {
                domain: scene.native.domain,
            });
            scene.native.stage(NativeBatch::Finish {
                domain: scene.native.domain,
            });
        } else {
            scene.native.scene.source.kill(7);
            scene.native.scene.coordinator.observe_empty_pass(
                &mut crate::discovery::engine::inventory::UnavailableImageGuard,
                &mut scene.native.cookies,
                "owned process exited",
                350,
            );
            assert!(
                scene
                    .native
                    .scene
                    .coordinator
                    .adapter
                    .record(scene.caller)
                    .unwrap()
                    .retired
            );
        }
        scene.horizons();
        scene.count(10);
        scene.horizons();
        assert_eq!(
            scene.counts(),
            (5, 0),
            "explicit cancellation blocks a saved proof"
        );
    }
}

#[test]
fn demotion_retirement_stale_or_equal_read_cannot_fence() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(7);
    scene.horizons();
    scene.count(6);
    scene.horizons();
    assert_eq!(scene.counts(), (5, 0));
    scene.count(8);
    scene.horizons();
    scene.count(10);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 2),
        "only a later actual strict advance establishes a fence"
    );
}

#[test]
fn demotion_retirement_membership_pages_and_recovery_work_are_resumable() {
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let budget = InventoryBudget::new(4096, 32768).unwrap();
    let mut attach = InventoryAttachSet::new(budget);
    let plan = fx::lower_named(
        &[fx::module(&pins, &a, &fx::offsets(300))],
        &pins,
        crate::plan::AdmissionPolicy::Inventory(budget),
    );
    attach.absorb(&plan, &pins);
    let revision = attach.count_revision();
    let mut cursor = None;
    let mut total_visits = 0;
    let mut members = 0;
    loop {
        let page = match attach.count_membership_page(cursor, revision, 128) {
            Ok(page) => page,
            Err(_) => panic!("healthy indexed traversal must progress"),
        };
        assert!(page.visited <= 128);
        assert_eq!(
            page.visited,
            page.items.len(),
            "headers, skipped and unknown entries are charged"
        );
        members += page
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item,
                    crate::discovery::inventory_attach_set::CountMembershipItem::Module { .. }
                )
            })
            .count();
        total_visits += page.visited;
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
        assert!(total_visits < 2000, "cursor cannot rescan a prefix");
    }
    assert_eq!(members, 300, "every membership examined exactly once");
    assert!(
        total_visits >= 600,
        "endpoint headers and members both cost visits"
    );
    let first = match attach.count_membership_page(None, revision, 1) {
        Ok(page) => page,
        Err(_) => panic!("first page"),
    };
    attach.absorb(&plan, &pins);
    let next = match attach.count_membership_page(first.cursor, revision, 128) {
        Ok(page) => page,
        Err(_) => panic!("equivalent scans must not restart a long index"),
    };
    let smaller = fx::lower_named(
        &[fx::module(&pins, &a, &fx::offsets(299))],
        &pins,
        crate::plan::AdmissionPolicy::Inventory(budget),
    );
    attach.absorb(&smaller, &pins);
    assert!(
        attach
            .count_membership_page(next.cursor, revision, 128)
            .is_err(),
        "an actual membership change invalidates a saved prefix"
    );
}

#[test]
fn demotion_retirement_current_owners_require_latest_complete_pass() {
    use super::count_eligibility::{CountOwnership, CurrentCandidates, RecoveryWorkBudget};
    let scene = Scene::shared();
    let coordinator = &scene.native.scene.coordinator;
    let object = coordinator
        .attach_set
        .endpoints()
        .next()
        .unwrap()
        .object
        .index();
    let b = coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("b.so")))
        .unwrap()
        .key
        .clone();
    let mut ownership = CountOwnership::new(coordinator.registry.limits());
    ownership.register_pair(scene.caller, object);
    ownership.invalidate_memberships(coordinator.attach_set.count_revision());
    ownership.begin_catalog_pass();
    ownership.queue_observation(
        scene.caller,
        vec![b.clone()],
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            300,
            301,
        )),
    );
    for _ in 0..20 {
        let mut budget = RecoveryWorkBudget::new();
        ownership.advance(&coordinator.attach_set, &coordinator.registry, &mut budget);
        assert!(budget.visited <= 128);
        assert!(budget.queries <= 4);
    }
    assert!(
        matches!(ownership.candidates(scene.caller, object), CurrentCandidates::Sole { module, .. } if module == b),
        "bounded healthy input must reach B-only eligibility"
    );
    ownership.begin_catalog_pass();
    assert!(
        matches!(
            ownership.candidates(scene.caller, object),
            CurrentCandidates::Unknown
        ),
        "omission cannot retain an earlier Sole result"
    );
    ownership.queue_observation(scene.caller, vec![b], None);
    for _ in 0..20 {
        ownership.advance(
            &coordinator.attach_set,
            &coordinator.registry,
            &mut RecoveryWorkBudget::new(),
        );
    }
    assert!(
        matches!(
            ownership.candidates(scene.caller, object),
            CurrentCandidates::Unknown
        ),
        "failed absence authority stays unknown"
    );
}

#[test]
fn demotion_retirement_long_stable_index_and_repeated_observations_keep_first_fence() {
    let mut scene = Scene::shared();
    let plan = fx::lower_named(
        &[fx::module(&scene.pins, &scene.a, &fx::offsets(300))],
        &scene.pins,
        crate::plan::AdmissionPolicy::Inventory(scene.native.scene.coordinator.attach_set.budget()),
    );
    scene
        .native
        .scene
        .coordinator
        .attach_set
        .absorb(&plan, &scene.pins);
    scene.observe(false, true, 300);
    scene.count(8);
    scene.count(10);
    let before = scene.native.cookies.queries;
    for at in 400..560 {
        scene.observe(false, true, at);
        let mut budget = RecoveryWorkBudget::new();
        scene
            .native
            .scene
            .coordinator
            .reconcile_count_eligibility(&mut scene.native.cookies, &mut budget);
        assert!(
            budget.visited <= 128,
            "inner/cleanup work shares the invocation bound"
        );
        assert!(
            budget.queries <= 4,
            "failed queries consume the same allowance"
        );
        scene.horizons();
        let (observations, index, pairs) = scene
            .native
            .scene
            .coordinator
            .pairs.count_ownership
            .retained_cells();
        let max = scene.native.scene.coordinator.registry.limits().max_edges;
        assert!(observations <= max && index <= max && pairs <= max);
    }
    assert_eq!(
        scene.counts(),
        (5, 2),
        "bounded stable work eventually recovers without another count increase"
    );
    assert_eq!(
        scene.native.cookies.queries - before,
        1,
        "one fresh query survives equivalent observations"
    );
    let recovery = scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .values()
        .next()
        .unwrap();
    assert_eq!(recovery.fence.unwrap().count, 8);
    assert_eq!(recovery.scan.as_ref().unwrap().started_ns(), 300);
}

#[test]
fn demotion_retirement_observation_capacity_plateaus_and_healthy_input_recovers() {
    let scene = Scene::shared();
    let coordinator = &scene.native.scene.coordinator;
    let b = coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("b.so")))
        .unwrap()
        .key
        .clone();
    let object = coordinator
        .attach_set
        .endpoints()
        .next()
        .unwrap()
        .object
        .index();
    let mut limits = coordinator.registry.limits();
    limits.max_edges = 8;
    let mut ownership = CountOwnership::new(limits);
    ownership.register_pair(scene.caller, object);
    ownership.invalidate_memberships(coordinator.attach_set.count_revision());
    for at in 300..360 {
        ownership.begin_catalog_pass();
        assert!(!ownership.queue_observation(
            scene.caller,
            vec![b.clone(); 9],
            Some(crate::inspect_system::CompleteMemberScan::scripted(
                scene.generation.clone(),
                at,
                at + 1
            ))
        ));
        let mut budget = RecoveryWorkBudget::new();
        ownership.advance(&coordinator.attach_set, &coordinator.registry, &mut budget);
        let (observations, index, pairs) = ownership.retained_cells();
        assert!(observations <= 8 && index <= 8 && pairs <= 8);
        assert!(matches!(
            ownership.candidates(scene.caller, object),
            CurrentCandidates::Unknown
        ));
    }
    ownership.begin_catalog_pass();
    assert!(ownership.queue_observation(
        scene.caller,
        vec![b.clone()],
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            400,
            401
        ))
    ));
    for _ in 0..30 {
        ownership.advance(
            &coordinator.attach_set,
            &coordinator.registry,
            &mut RecoveryWorkBudget::new(),
        );
    }
    assert!(
        matches!(ownership.candidates(scene.caller,object),CurrentCandidates::Sole { module, .. } if module==b),
        "healthy bounded input is not permanently poisoned by observation refusal"
    );
    let mut budget = RecoveryWorkBudget::new();
    for _ in 0..4 {
        assert!(budget.query());
    }
    assert!(
        !budget.query(),
        "the fifth attempt is refused even when earlier attempts failed"
    );
}

#[test]
fn demotion_retirement_aba_uses_a_new_fence_and_retains_both_histories() {
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.count(8);
    scene.horizons();
    scene.count(10);
    scene.horizons();
    assert_eq!(scene.counts(), (5, 2));
    let at = scene.native.stamps.tick();
    let mut catalog = capture_catalog(&scene.pins, &[&scene.a], 7, Some(scene.generation.clone()));
    catalog.processes[0].complete_scan = Some(crate::inspect_system::CompleteMemberScan::scripted(
        scene.generation.clone(),
        at,
        at + 1,
    ));
    catalog.lowering = Some(crate::inspect_system::CatalogLowering {
        plan: fx::lower_named(
            &[fx::module_with_targets(
                &scene.pins,
                &scene.a,
                &[(&scene.a, 0x1000)],
            )],
            &scene.pins,
            crate::plan::AdmissionPolicy::Inventory(
                scene.native.scene.coordinator.attach_set.budget(),
            ),
        ),
        pins: fx::pass_pins(&[(&scene.a, "sha-a"), (&scene.b, "sha-b")]),
        modules: Vec::new(),
    });
    scene.apply(catalog, at);
    scene.count(11);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (5, 2),
        "returning A must cross its own new fence"
    );
    scene.count(13);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (7, 2),
        "A accumulates only its new segment onto retained history"
    );
    let at = scene.native.stamps.tick();
    scene.observe(false, true, at);
    scene.count(14);
    scene.horizons();
    scene.count(16);
    scene.horizons();
    assert_eq!(
        scene.counts(),
        (7, 4),
        "a third epoch cannot reuse either older boundary"
    );
}
