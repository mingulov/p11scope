
#[test]
fn native_semantic_convert_maps_invalidations_and_tail_losses() {
    // A fault-era cut ends live operations unknown while history stays.
    let mut conv = ConversionScene::new();
    let (p0, s0) = (conv.ids[0], conv.ids[2]);
    let coverage = conv.coverage(vec![p0, s0]);
    conv.register(&coverage, p0, 100, None);
    conv.register(&coverage, s0, 100, None);
    let init = conv.evidence(1, p0, conv.init_slot, conv.init_event(110));
    conv.feed(init, CallStanding::Current(&coverage), None);
    conv.commit();
    assert_eq!(conv.edge_rows()[0], (Some(1), 0, false, 1, 0));
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::FaultEra,
        Some(5),
        conv.detailed(),
        None,
        &[],
    )
    .unwrap();
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    let rows = conv.edge_rows();
    assert_eq!(rows[0], (Some(1), 0, true, 1, 0));
    assert!(rows[1].2, "the domain cut is deliberately wide");
    assert!(
        conv.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .reasons
            .contains(&InstanceReason::SemanticLoss)
    );

    // Image retirement names its scope; a missing position dominates
    // every scope into permanent domain authority refusal.
    let mut conv = ConversionScene::new();
    let p0 = conv.ids[0];
    let coverage = conv.coverage(vec![p0]);
    conv.register(&coverage, p0, 100, None);
    conv.commit();
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::ImageRetired(conv.image),
        Some(6),
        conv.detailed(),
        None,
        &[],
    )
    .unwrap();
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert!(
        conv.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .next()
            .unwrap()
            .reasons
            .contains(&InstanceReason::ImageRetired)
    );
    let rows = conv.scene.coordinator.registry().instances().count();
    let (losses, _) = finalize_invalidation(
        &InvalidationScope::File {
            image: conv.image,
            file_slot: 0,
        },
        None,
        conv.detailed(),
        None,
        &[],
    )
    .unwrap();
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    let fresh = conv.coverage(vec![conv.ids[1]]);
    conv.register(&fresh, conv.ids[1], 200, None);
    conv.commit();
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        rows,
        "exhaustion refuses new registration"
    );
    assert!(
        conv.scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "instance semantics refused"
                && gap.reason == "authority_exhausted"),
        "exhaustion refusal is disclosed, got {:?}",
        conv.scene.coordinator.registry().gaps()
    );
    assert_eq!(
        refusal(finalize_invalidation(
            &InvalidationScope::FaultEra,
            Some(0),
            conv.detailed(),
            None,
            &[]
        )),
        Err(ConversionRefusal::Position)
    );

    // A fresh disjoint partition retires exactly the superseded ids: the
    // sibling stays observed with no fake retirement.
    let mut conv = ConversionScene::new();
    let (p0, p1, s0, f0) = (conv.ids[0], conv.ids[1], conv.ids[2], conv.ids[3]);
    let old = conv.coverage(vec![p0, p1]);
    conv.register(&old, p0, 100, None);
    conv.register(&old, p1, 100, None);
    let sibling = conv.coverage(vec![s0]);
    conv.register(&sibling, s0, 100, None);
    conv.commit();
    let fresh = conv.coverage(vec![f0]);
    let binding_image = conv.image;
    let (losses, retirements) = {
        let binding = conv.binding();
        assert_eq!(binding.image(), binding_image);
        finalize_invalidation(
            &InvalidationScope::InstancesRetired {
                image: conv.image,
                file_slot: 0,
                ids: vec![p0, p1],
            },
            Some(7),
            conv.detailed(),
            Some(binding),
            std::slice::from_ref(&fresh),
        )
        .unwrap()
    };
    assert!(losses.is_empty());
    assert_eq!(retirements.len(), 2);
    for retirement in retirements {
        conv.scene
            .coordinator
            .registry_mut()
            .retire_instance(retirement);
    }
    conv.commit();
    let states: Vec<InstanceLifecycle> = conv
        .scene
        .coordinator
        .registry()
        .instances()
        .map(|row| row.state)
        .collect();
    assert_eq!(
        states,
        vec![
            InstanceLifecycle::Retired,
            InstanceLifecycle::Retired,
            InstanceLifecycle::Observed
        ]
    );

    // Without a fresh partition the same observation is exact loss, not
    // retirement: the sibling is untouched.
    let mut conv = ConversionScene::new();
    let (p0, s0) = (conv.ids[0], conv.ids[2]);
    let old = conv.coverage(vec![p0]);
    conv.register(&old, p0, 100, None);
    let sibling = conv.coverage(vec![s0]);
    conv.register(&sibling, s0, 100, None);
    conv.commit();
    let (losses, retirements) = {
        let binding = conv.binding();
        finalize_invalidation(
            &InvalidationScope::InstancesRetired {
                image: conv.image,
                file_slot: 0,
                ids: vec![p0],
            },
            Some(7),
            conv.detailed(),
            Some(binding),
            &[],
        )
        .unwrap()
    };
    assert!(retirements.is_empty());
    assert_eq!(losses.len(), 1);
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    let rows = conv.edge_rows();
    assert!(rows[0].2);
    assert!(!rows[1].2, "exact loss spares the sibling");

    // Lane negatives: a cut barrier stages domain loss, a refused
    // collection is no H2 loss at all.
    assert!(matches!(
        tail_loss_from_negative(conv.detailed(), &LaneNegative::CutBarrier { ordinal: 0 }),
        Some(Err(ConversionRefusal::Position))
    ));
    for (reason, code) in [
        (LaneCollectionRefusal::Backpressure, "backpressure"),
        (LaneCollectionRefusal::CollectionFailed, "collection_failed"),
    ] {
        assert_eq!(reason.code(), code);
        assert!(
            tail_loss_from_negative(conv.detailed(), &LaneNegative::CollectionRefused { reason })
                .is_none(),
            "collection refusals never mint instance losses"
        );
    }
    let loss = tail_loss_from_negative(conv.detailed(), &LaneNegative::CutBarrier { ordinal: 9 })
        .unwrap()
        .unwrap();
    conv.scene
        .coordinator
        .registry_mut()
        .note_instance_semantic_loss(loss);
    conv.commit();
    assert!(
        conv.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .all(|row| row.lossy),
        "the tail barrier fences every unpublished instance"
    );
}

// ---- H3 Task 3: physical-gap finalization fencing ----

#[test]
fn native_semantic_physical_gap_finalization_fences_unpublished_calls() {
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);

    // A published pair reduces cleanly before any physical cut.
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert_eq!(conv.instance_states(), vec![InstanceLifecycle::Observed]);

    // Conversion admits the call pre-cut (admission evidence only): the
    // converted input drops without staging, so this leg cannot evidence
    // finalizer fencing of a pre-minted call.
    // TASK5-CARRYOVER: preminted-through-finalizer fencing needs the
    // H0-driven batch test once the lane loop stages queued calls.
    let preminted = conv.convert(
        conv.evidence(3, r0, conv.init_slot, conv.init_event(130)),
        CallStanding::Current(&coverage),
        None,
    );
    drop(preminted);
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "one proven bound caller mints exactly one gap"
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        1,
        "an unstaged input stages no record"
    );
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, true, 1, 1)]);
    assert_eq!(conv.edge_reasons(0), vec![InstanceReason::SemanticLoss]);
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain],
        "the cut invalidates with the flesh intact"
    );

    // Replaying the same cut never re-invalidates: the fence is sticky
    // and the disclosure stays exactly once.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_recorded_gaps().len(), 1);
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, true, 1, 1)]);
    assert_eq!(conv.edge_reasons(0), vec![InstanceReason::SemanticLoss]);

    // A fresh pair above the barrier recovers: it reduces through the
    // fence while the inherited loss stays disclosed.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 500, None);
    conv.feed(
        conv.evidence(5, r1, conv.init_slot, conv.init_event(510)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.feed(
        conv.evidence(6, r1, conv.sign_slot, conv.sign_event(520)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert_eq!(
        conv.edge_rows()[1],
        (Some(2), 0, true, 1, 1),
        "fresh calls reduce; the inherited cut stays disclosed"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Observed],
        "reducing flesh revives the record; the edge keeps the disclosure"
    );
    assert_eq!(conv.edge_reasons(1), vec![InstanceReason::SemanticLoss]);

    // A late Init after the completed Final counts but never restarts:
    // the cut fence keeps it historical-only.
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(610)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 1, true, 1, 1),
        "late Init counts but never restarts"
    );
    assert_eq!(
        conv.edge_reasons(0),
        vec![
            InstanceReason::SemanticLoss,
            InstanceReason::BeforeSemanticBoundary
        ]
    );

    // An unknown instance never fences its way in: no record, honest
    // refusal through the audited path.
    let r9 = conv.ids[9];
    let coverage9 = conv.coverage(vec![r9]);
    let gaps_before = conv.gap_pairs().len();
    conv.feed(
        conv.evidence(9, r9, conv.init_slot, conv.init_event(710)),
        CallStanding::Current(&coverage9),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        2,
        "unknown calls never mint records"
    );
    assert!(
        conv.gap_pairs()[gaps_before..].contains(&(
            "instance semantics refused".into(),
            "instance_unproven".into()
        )),
        "unknown calls refuse honestly, got {:?}",
        conv.gap_pairs()
    );

    // An empty tick stages nothing: no gaps, no cuts, no disturbance.
    let gaps_before = conv.gap_pairs().len();
    conv.commit_with_lane();
    assert_eq!(conv.gap_pairs().len(), gaps_before);
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // A tail mark for an unbound caller mints nothing and refuses
    // nothing: only bound callers carry gaps.
    conv.scene
        .coordinator
        .reference_mark_tail(crate::discovery::caller_registry::CallerId(999_999));
    conv.commit_with_lane();
    assert_eq!(conv.gap_pairs().len(), gaps_before);
    assert!(conv.lane.take_recorded_gaps().is_empty());
}

#[test]
fn native_semantic_physical_gap_refuses_before_first_scan() {
    // No accepted H0 scan proves the image yet: no mint, no cut, only
    // conservative audited disclosure, while broad Inventory continues.
    let mut conv = ConversionScene::new();
    conv.scene.coordinator.reference_mark_tail(conv.caller);
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert!(
        conv.gap_pairs().contains(&(
            "semantic gap refused before first scan".into(),
            "no accepted H0 scan proves this image yet; the physical uncertainty stands \
             without a semantic cut"
                .into()
        )),
        "pre-first-scan gaps refuse conservatively, got {:?}",
        conv.gap_pairs()
    );
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped
    );

    // A superseded exec proves nothing either: the proof must name the
    // binding's exact current image.
    let gaps_before = conv.gap_pairs().len();
    conv.scene.coordinator.reference_prove_image(
        conv.detailed(),
        ImageIdentity {
            task_cookie: 7,
            exec_id: 99,
        },
    );
    conv.scene.coordinator.reference_mark_tail(conv.caller);
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert_eq!(conv.gap_pairs().len(), gaps_before);
}

#[test]
fn native_semantic_physical_gap_cut_failure_ends_domain_authority() {
    // A failed cut ends semantic authority in the domain permanently:
    // later quanta refuse loudly while broad Inventory continues.
    let mut conv = ConversionScene::new();
    conv.prove_and_mark_tail();
    conv.lane.fail_cut_once();
    conv.commit_with_lane();
    assert!(
        conv.gap_pairs().contains(&(
            "semantic authority ended for domain".into(),
            "the physical cut failed; new semantic authority in this domain refuses permanently"
                .into()
        )),
        "cut failure ends the domain loudly, got {:?}",
        conv.gap_pairs()
    );
    let batch = SemanticBatch::scripted(conv.detailed(), Vec::new(), 700);
    {
        let scene = &mut conv.scene;
        scene
            .coordinator
            .stage_native(NativeBatch::Semantic(batch), &mut scene.identity, 800);
    }
    conv.commit_with_lane();
    assert!(
        conv.gap_pairs().contains(&(
            "semantic batch refused for an ended domain".into(),
            "the domain's semantic authority ended permanently; the batch was refused through \
             the audited path"
                .into()
        )),
        "ended domains refuse later quanta, got {:?}",
        conv.gap_pairs()
    );
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped
    );
}

// ---- H3 Task 3: cgroup provisional remap ----

use crate::discovery::engine::inventory_coordinator::tests::cgroup_provider_scene;
use crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome;
use crate::scope::inventory_cgroup::{CgroupWalkLimits, CgroupWalkState, CollectionControl};

struct CgroupScene {
    dir: tempfile::TempDir,
    child: OwnedStoppedChild,
    coordinator: InventoryCoordinator<OsProcessSource>,
    // Live TempDir guard: the lane's attested subset pins files under
    // it, so the fixture must outlive the scene.
    #[allow(dead_code)]
    fixture: ProviderFixture,
    lane: AttestedSemanticLane,
    caller: CallerId,
    module: ModuleKey,
}

impl CgroupScene {
    fn new() -> Self {
        set_sight(2_005);
        let (dir, child, mut coordinator) = cgroup_provider_scene();
        let pid = child.id();
        coordinator.set_semantic_binding_clock(sight_clock);
        let fixture = ProviderFixture::new();
        // The shell ignores scope/backend; Task 5 starts the Session.
        let mut lane =
            AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
                .expect("shell lane starts");
        let detailed = lane.domain();
        // Pass 1: admit, deep-scan and map the held provider child.
        Self::run_pass(
            &mut coordinator,
            &mut lane,
            CgroupWalkLimits::default(),
            1_000,
        );
        let caller = coordinator
            .adapter()
            .live_id(pid)
            .expect("pass 1 admits the held child");
        let mid = coordinator
            .registry()
            .edges_of(caller)
            .find(|edge| edge.mapping == MappingState::Mapped)
            .map(|edge| edge.module)
            .expect("pass 1 maps the provider module");
        let module = coordinator
            .registry()
            .module(mid)
            .expect("retained module")
            .key
            .clone();
        // Detailed binder proof for the semantic binding.
        coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let mut identity = ScriptedPidIdentity::default();
        identity.answers.insert(
            (pid, detailed),
            CookieQuery::Cookie(DomainCookie::scripted(detailed, 7)),
        );
        // The row's t0 must not predate the caller's pass-1 admission.
        let rows = vec![WitnessRow::scripted(
            detailed,
            7,
            1,
            AttachObjectId::scripted(0),
            EndpointId(0),
            pid,
            1_500,
        )];
        stage_witness_read(&mut coordinator, &mut identity, detailed, rows, 2_000);
        stage_lifecycle_drain(&mut coordinator, &mut identity, detailed, 2_010);
        stage_witness_read(&mut coordinator, &mut identity, detailed, Vec::new(), 2_020);
        coordinator.commit_batch(false).unwrap();
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        coordinator
            .bind_semantic_caller(caller, module.clone(), detailed, image, &mut identity)
            .expect("bound caller with a mapped provider module");
        coordinator.reference_prove_image(detailed, image);
        Self {
            dir,
            child,
            coordinator,
            fixture,
            lane,
            caller,
            module,
        }
    }

    fn run_pass(
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        lane: &mut AttestedSemanticLane,
        limits: CgroupWalkLimits,
        now_ns: u64,
    ) -> ScopedCollectionOutcome {
        let collection = coordinator
            .cgroup_collector(
                CgroupWalkState::default(),
                limits,
                CollectionControl::new(None),
                None,
                crate::scope::inventory_cgroup::CollectionProgress::new(),
            )
            .unwrap()();
        coordinator
            .apply_cgroup_collection(collection, now_ns)
            .unwrap();
        coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
        coordinator
            .take_cgroup_completion()
            .expect("committed pass completes")
            .outcome
    }

    fn pass(&mut self, limits: CgroupWalkLimits, now_ns: u64) -> ScopedCollectionOutcome {
        let Self {
            coordinator, lane, ..
        } = self;
        Self::run_pass(coordinator, lane, limits, now_ns)
    }

    fn set_procs(&self, pid: Option<u32>) {
        let contents = pid.map_or(String::new(), |pid| format!("{pid}\n"));
        std::fs::write(self.dir.path().join("cgroup.procs"), contents).unwrap();
    }

    fn mapping(&self) -> MappingState {
        let mid = self
            .coordinator
            .registry()
            .module_id_for(&self.module)
            .unwrap();
        self.coordinator
            .registry()
            .edge(self.caller, mid)
            .unwrap()
            .mapping
    }

    fn mapping_reason(&self) -> Option<String> {
        let mid = self
            .coordinator
            .registry()
            .module_id_for(&self.module)
            .unwrap();
        self.coordinator
            .registry()
            .edge(self.caller, mid)
            .unwrap()
            .mapping_reason
            .clone()
    }

    fn gap_pairs(&self) -> Vec<(String, String)> {
        self.coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect()
    }
}

#[test]
fn native_semantic_cgroup_physical_remap_does_not_renew_suspended_semantics() {
    let mut scene = CgroupScene::new();
    let pid = scene.child.id();

    // A complete same-custody pass suppresses the provisional marker:
    // the edge stays mapped and no tail gap mints.
    let outcome = scene.pass(CgroupWalkLimits::default(), 3_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Mapped);
    assert!(scene.lane.recorded_gaps().is_empty());
    assert!(
        !scene
            .gap_pairs()
            .iter()
            .any(|(subject, _)| subject == "semantic gap refused before first scan"),
        "a proven image never refuses, got {:?}",
        scene.gap_pairs()
    );

    // A mapped edge alone never suppresses: an empty census stages the
    // genuine uncertainty even though the publication completes.
    scene.lane.script_cut_barrier(50);
    scene.set_procs(None);
    let outcome = scene.pass(CgroupWalkLimits::default(), 4_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(
        scene.mapping(),
        MappingState::Uncertain,
        "the unscanned member demotes despite a complete publication"
    );
    assert_eq!(
        scene.mapping_reason().as_deref(),
        Some("member was not scanned this pass; the mapping is neither confirmed nor refuted")
    );
    assert_eq!(
        scene.lane.recorded_gaps().len(),
        1,
        "the unresolved marker mints exactly one tail cut"
    );
    assert_eq!(
        scene.coordinator.registry().instance_negative_occupied(),
        1,
        "the tail cut fences the semantic domain"
    );

    // Remap recovers without erasing gaps: the edge maps again, the
    // marker suppresses, and the earlier cut stands untouched.
    scene.set_procs(Some(pid));
    let outcome = scene.pass(CgroupWalkLimits::default(), 5_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Mapped);
    assert_eq!(
        scene.lane.recorded_gaps().len(),
        1,
        "recovery mints no new cut and erases none"
    );
    assert_eq!(
        scene.coordinator.registry().instance_negative_occupied(),
        1,
        "the earlier cut fence persists through recovery"
    );

    // The shell cannot supply a new owner receipt. Physical remap alone
    // must not renew current semantic authority or another cut episode.
    assert!(
        !scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller)
            .unwrap()
            .scope_current()
    );
    scene.set_procs(None);
    let outcome = scene.pass(CgroupWalkLimits::default(), 6_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Uncertain);
    assert_eq!(scene.lane.recorded_gaps().len(), 1);

    // Physical recovery again: the original semantic suspension still holds.
    scene.set_procs(Some(pid));
    let outcome = scene.pass(CgroupWalkLimits::default(), 7_000);
    assert_eq!(outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(scene.mapping(), MappingState::Mapped);
    assert_eq!(scene.lane.recorded_gaps().len(), 1);

    // A failed publication stages through the other branch: the
    // transaction gap discloses the failure and the marker stands.
    let failed = CgroupWalkLimits {
        work_units: 0,
        ..CgroupWalkLimits::default()
    };
    let outcome = scene.pass(failed, 8_000);
    assert!(
        matches!(outcome, ScopedCollectionOutcome::Incomplete(_)),
        "an exhausted walk cannot complete, got {outcome:?}"
    );
    assert!(
        scene.gap_pairs().contains(&(
            "cgroup scope transaction incomplete".into(),
            outcome.reason().into()
        )),
        "failed publications disclose loudly, got {:?}",
        scene.gap_pairs()
    );
    assert_eq!(scene.mapping(), MappingState::Uncertain);
    assert_eq!(scene.lane.recorded_gaps().len(), 1);

    // Markers stay bounded across passes: repeated complete passes
    // suppress every time without multiplying gaps or cuts.
    let gaps_before = scene.gap_pairs().len();
    for now_ns in [9_000, 10_000] {
        let outcome = scene.pass(CgroupWalkLimits::default(), now_ns);
        assert_eq!(outcome, ScopedCollectionOutcome::Complete);
        assert_eq!(scene.mapping(), MappingState::Mapped);
    }
    assert_eq!(scene.lane.recorded_gaps().len(), 1);
    assert_eq!(
        scene.gap_pairs().len(),
        gaps_before,
        "complete passes add no gaps once suppressed"
    );
}

// ---- H3 Task 3 fix loop: bounded retention and adjudication arms ----

#[test]
fn native_semantic_proven_images_bounded_by_live_bindings() {
    let mut conv = ConversionScene::new();
    let detailed = conv.detailed();
    let module = conv.scene.module.clone();

    // Bind/retire churn: a second caller binds and proves, then its
    // process exits and the incarnation retires (the binding persists).
    let child = OwnedStoppedChild::new();
    let churned = conv.scene.admit(child.id(), 200);
    conv.scene.map(churned, child.id(), 210);
    conv.scene.answer(child.id(), detailed, 21);
    conv.scene
        .bind_image(detailed, vec![(21, 1, child.id(), 300)], 3_000);
    let churned_image = ImageIdentity {
        task_cookie: 21,
        exec_id: 1,
    };
    assert_eq!(
        conv.scene.bind(churned, &module, detailed, churned_image),
        Ok(())
    );
    conv.scene
        .coordinator
        .reference_prove_image(detailed, churned_image);
    drop(child);
    conv.scene.coordinator.adapter_mut().reconcile(
        &std::collections::BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        4_000,
    );
    conv.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        conv.scene
            .coordinator
            .adapter()
            .record(churned)
            .unwrap()
            .retired,
        "the reaped child retires"
    );
    assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 2);

    // Fill far beyond the binding cap with unbound tickets: none persist.
    for ticket in 1_000..1_000 + MAX_INSTANCES as u64 + 64 {
        conv.scene.coordinator.reference_prove_image(
            detailed,
            ImageIdentity {
                task_cookie: ticket,
                exec_id: 1,
            },
        );
    }
    assert!(
        conv.scene.coordinator.proven_image_count()
            <= conv.scene.coordinator.semantic_bindings().len(),
        "proven images stay bounded by live bindings, got {} over {}",
        conv.scene.coordinator.proven_image_count(),
        conv.scene.coordinator.semantic_bindings().len()
    );

    // Gap minting still works for the bound survivor.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "one proven bound caller mints exactly one gap"
    );
    assert!(
        conv.scene.coordinator.proven_image_count()
            <= conv.scene.coordinator.semantic_bindings().len(),
        "minting keeps the bound"
    );
}
