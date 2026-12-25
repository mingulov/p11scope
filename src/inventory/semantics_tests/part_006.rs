
#[test]
fn native_semantic_pending_batch_bounds_and_refuses() {
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let mid = scene
        .coordinator
        .registry()
        .module_id_for(&scene.module.clone())
        .unwrap();

    // An empty commit without a lane is a no-op: no gaps, no disturbance.
    scene.coordinator.commit_batch(false).unwrap();
    assert!(gap_subjects(&scene).is_empty());

    // One staged quantum without a lane cannot validate: it is refused
    // loudly through the audited path, never silently kept or published.
    let batch = SemanticBatch::scripted(scene.detailed, Vec::new(), 100);
    {
        let scene_ref = &mut scene;
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(batch),
            &mut scene_ref.identity,
            200,
        );
    }
    scene.coordinator.commit_batch(false).unwrap();
    assert!(
        gap_subjects(&scene)
            .iter()
            .any(|subject| subject == "semantic batch dropped without lane authority"),
        "unvalidated batches refuse loudly, got {:?}",
        gap_subjects(&scene)
    );

    // A second quantum while one is still unpublished refuses at staging.
    let first = SemanticBatch::scripted(scene.detailed, Vec::new(), 300);
    let second = SemanticBatch::scripted(scene.detailed, Vec::new(), 400);
    {
        let scene_ref = &mut scene;
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(first),
            &mut scene_ref.identity,
            500,
        );
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(second),
            &mut scene_ref.identity,
            600,
        );
    }
    scene.coordinator.commit_batch(false).unwrap();
    let subjects = gap_subjects(&scene);
    assert!(
        subjects
            .iter()
            .any(|subject| subject == "semantic collection backpressure"),
        "backpressured collections refuse at staging, got {subjects:?}"
    );

    // Broad Inventory is preserved through every refusal.
    assert_eq!(
        scene
            .coordinator
            .registry()
            .edge(caller, mid)
            .unwrap()
            .mapping,
        MappingState::Mapped
    );
    // `commit_batch_with_semantics` with `None` delegates identically.
    let batch = SemanticBatch::scripted(scene.detailed, Vec::new(), 700);
    {
        let scene_ref = &mut scene;
        scene_ref.coordinator.stage_native(
            NativeBatch::Semantic(batch),
            &mut scene_ref.identity,
            800,
        );
    }
    // `commit_batch_with_semantics` with `None` delegates identically:
    // identical gaps coalesce with a repeat count.
    let dropped = |scene: &BindingScene| {
        let index = gap_subjects(scene)
            .iter()
            .position(|subject| subject == "semantic batch dropped without lane authority")
            .unwrap();
        scene.coordinator.registry().gap_repeats()[index]
    };
    let before = dropped(&scene);
    scene
        .coordinator
        .commit_batch_with_semantics(false, None)
        .unwrap();
    assert_eq!(dropped(&scene), before + 1);
}

#[test]
fn native_semantic_lane_shell_documents_task5_wiring() {
    let fixture = ProviderFixture::new();
    let subset = fixture.subset();
    let mut lane = AttestedSemanticLane::start(
        subset,
        &Scope::Pid(std::process::id()),
        BackendSelection::Auto,
    )
    .expect("an attested subset starts the shell lane");
    assert_eq!(lane.subset().plan().slots.len(), 2);
    assert!(
        matches!(lane.tick(&[]), Err(SemanticRefusal::Unavailable)),
        "Task 5 owns H0 driving; the shell never invents calls"
    );
    // The shell consumes cuts and serves scripted barriers in tests;
    // production runs the H0 atomic fault cut here instead.
    let cut = lane.apply_physical_gaps(Vec::new()).unwrap();
    assert!(cut.into_parts().2.is_empty());
    assert!(lane.recorded_gaps().is_empty());
    lane.script_cut_barrier(41);
    let cut = lane.apply_physical_gaps(Vec::new()).unwrap();
    assert_eq!(
        cut.into_parts().2,
        vec![LaneNegative::CutBarrier { ordinal: 41 }]
    );
    lane.fail_cut_once();
    assert!(
        matches!(
            lane.apply_physical_gaps(Vec::new()),
            Err(SemanticRefusal::Unavailable)
        ),
        "a failed cut refuses"
    );
    assert!(
        matches!(
            SemanticBatch::from_tick_report(
                lane.domain(),
                TickReport::default(),
                vec![LaneNegative::CutBarrier { ordinal: 1 }; 65],
                0,
            ),
            Err(SemanticRefusal::Unavailable)
        ),
        "lane negatives stay bounded"
    );
}

// ---- H3 Task 3: evidence-adapter conversion ----

use crate::discovery::caller_registry::instance_input::{
    self as instance, AdmittedInstanceCall, CallEvidence, CallStanding, ConversionRefusal,
    InstanceLifecycle, InstanceReason, admit_call_from_evidence, admit_registration_from_coverage,
    finalize_invalidation, tail_loss_from_negative,
};
use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;
use crate::discovery::instances::{
    CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route, RouterLimits,
    StableObservation,
};
use crate::inventory_semantics::{LaneCollectionRefusal, LaneCoverage};
use crate::semantic_capture::{Endpoint, InvalidationScope};
use p11scope_ebpf_common::capture;
use p11scope_ebpf_common::{Event, InstanceStamp, instance::STAMP_VALID};

fn refusal<T>(result: Result<T, ConversionRefusal>) -> Result<(), ConversionRefusal> {
    result.map(|_| ())
}

fn real_router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
    let mut router = InstanceRouter::new(domain, RouterLimits::default());
    let ranges = (0..count)
        .map(|n| {
            let base = 0x7000_0000 + n as u64 * 0x10000;
            MapRange::new(base, base + 0x3000, 0, true)
        })
        .collect();
    router.observe_legacy(StableObservation {
        file_slot: 0,
        reading: EpochReading {
            cookie: 71,
            local: 1,
            global: 0,
            fault: 0,
            record_flags: 0,
            sticky: 0,
        },
        ranges,
        fence: 0,
    });
    (0..count)
        .map(|n| {
            let stamp = InstanceStamp {
                epoch: 1,
                file_slot_plus1: 1,
                flags: STAMP_VALID,
                ..InstanceStamp::default()
            };
            match router.route(CallFacts {
                token: n as u64 + 1,
                domain,
                image: ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
                entry: stamp,
                ret: stamp,
                ip: EntryIp::new(0x7000_0000 + n as u64 * 0x10000 + 0x1000),
                attached_offset: Some(0x1000),
            }) {
                Route::Joined(id) => id,
                other => panic!("fixture must route a real instance: {other:?}"),
            }
        })
        .collect()
}

struct ConversionScene {
    scene: BindingScene,
    // Live TempDir guard: the lane's attested subset pins files under
    // it, so the fixture must outlive the scene.
    #[allow(dead_code)]
    fixture: ProviderFixture,
    lane: AttestedSemanticLane,
    caller: CallerId,
    image: ImageIdentity,
    init_slot: u32,
    sign_slot: u32,
    ids: Vec<InstanceId>,
}

impl ConversionScene {
    fn new() -> Self {
        set_sight(1_005);
        let mut scene = BindingScene::new();
        let pid = std::process::id();
        let fixture = ProviderFixture::new();
        scene.module = fixture.module_key();
        let caller = scene.admit(pid, 50);
        scene.map(caller, pid, 60);
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        // The lane starts first: bindings, coverages and batches all
        // carry the lane's own domain.
        let lane =
            AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
                .expect("shell lane starts");
        let detailed = lane.domain();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        scene.answer(pid, detailed, 7);
        scene.bind_image(detailed, vec![(7, 1, pid, 100)], 1_000);
        let module = scene.module.clone();
        assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
        let mut init_slot = None;
        let mut sign_slot = None;
        for slot in &lane.subset().plan().slots {
            if slot.names.len() == 1 && slot.names[0] == "C_SignInit" {
                init_slot = Some(slot.index);
            }
            if slot.names.len() == 1 && slot.names[0] == "C_Sign" {
                sign_slot = Some(slot.index);
            }
        }
        Self {
            scene,
            fixture,
            lane,
            caller,
            image,
            init_slot: init_slot.expect("attested C_SignInit slot"),
            sign_slot: sign_slot.expect("attested C_Sign slot"),
            ids: real_router_ids(detailed, 10),
        }
    }

    fn detailed(&self) -> NativeDomainId {
        self.lane.domain()
    }

    fn binding(&self) -> &SemanticCallerBinding {
        self.scene
            .coordinator
            .semantic_bindings()
            .get(self.caller)
            .unwrap()
    }

    fn endpoint(&self, slot_index: u32) -> Endpoint {
        let slot = self
            .lane
            .subset()
            .plan()
            .slots
            .iter()
            .find(|slot| slot.index == slot_index)
            .unwrap();
        Endpoint {
            object: slot.object,
            file_slot: 0,
            offset: slot.file_offset,
        }
    }

    fn coverage(&self, ids: Vec<InstanceId>) -> LaneCoverage {
        LaneCoverage::scripted(
            self.detailed(),
            self.image,
            self.endpoint(self.init_slot),
            ids,
        )
    }

    fn event(
        &self,
        slot_index: u32,
        session: u64,
        mechanism: u64,
        capture: u32,
        ts_ns: u64,
    ) -> Event {
        Event {
            slot: slot_index,
            session,
            mechanism,
            capture,
            rv: 0,
            ts_ns,
            ..Default::default()
        }
    }

    fn init_event(&self, ts_ns: u64) -> Event {
        self.event(
            self.init_slot,
            7,
            0x000d,
            capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ts_ns,
        )
    }

    fn sign_event(&self, ts_ns: u64) -> Event {
        self.event(
            self.sign_slot,
            7,
            0,
            capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
            ts_ns,
        )
    }

    fn evidence(
        &self,
        token: u64,
        router: InstanceId,
        slot_index: u32,
        event: Event,
    ) -> CallEvidence {
        let evidence = CallEvidence::scripted(
            self.detailed(),
            self.image,
            token,
            router,
            Some(self.endpoint(slot_index)),
            event,
        );
        // The event holds a raw session handle: a log of the evidence says
        // nothing of it.
        assert_eq!(format!("{evidence:?}"), "CallEvidence(<private>)");
        evidence
    }

    fn register(
        &mut self,
        coverage: &LaneCoverage,
        router: InstanceId,
        observed_ns: u64,
        boundary: Option<u64>,
    ) {
        let input = {
            let binding = self.binding();
            admit_registration_from_coverage(
                coverage,
                binding,
                self.lane.subset(),
                router,
                observed_ns,
                boundary,
            )
            .expect("scripted coverage registers")
        };
        self.scene.coordinator.registry_mut().note_instance(input);
    }

    fn convert(
        &self,
        evidence: CallEvidence,
        standing: CallStanding<'_>,
        barrier: Option<u64>,
    ) -> AdmittedInstanceCall {
        admit_call_from_evidence(
            evidence,
            self.binding(),
            self.lane.subset(),
            standing,
            barrier,
        )
        .expect("scripted evidence converts")
    }

    fn feed(&mut self, evidence: CallEvidence, standing: CallStanding<'_>, barrier: Option<u64>) {
        let input = {
            let binding = self.binding();
            admit_call_from_evidence(evidence, binding, self.lane.subset(), standing, barrier)
                .expect("scripted evidence converts")
        };
        self.scene
            .coordinator
            .registry_mut()
            .observe_instance_semantic(input);
    }

    fn commit(&mut self) {
        self.scene.coordinator.commit_batch(false).unwrap();
    }

    fn commit_with_lane(&mut self) {
        let Self { scene, lane, .. } = self;
        scene
            .coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
    }

    fn edge_rows(&self) -> Vec<(Option<u64>, u64, bool, u64, u64)> {
        self.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|row| {
                let started = row.semantics.as_ref().map(|s| s.started()).unwrap_or(0);
                let completed = row.semantics.as_ref().map(|s| s.completed()).unwrap_or(0);
                (
                    row.api_returns,
                    row.historical_only_returns,
                    row.lossy,
                    started,
                    completed,
                )
            })
            .collect()
    }

    fn edge_reasons(&self, index: usize) -> Vec<InstanceReason> {
        self.scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .nth(index)
            .expect("published edge")
            .reasons
            .iter()
            .copied()
            .collect()
    }

    fn instance_states(&self) -> Vec<InstanceLifecycle> {
        self.scene
            .coordinator
            .registry()
            .instances()
            .map(|record| record.state)
            .collect()
    }

    fn gap_pairs(&self) -> Vec<(String, String)> {
        self.scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect()
    }

    fn prove_and_mark_tail(&mut self) {
        let detailed = self.detailed();
        let image = self.image;
        let caller = self.caller;
        self.scene
            .coordinator
            .reference_prove_image(detailed, image);
        self.scene.coordinator.reference_mark_tail(caller);
    }
}

#[test]
fn native_semantic_convert_admits_registered_call() {
    let mut conv = ConversionScene::new();
    let (r0, r1, r2) = (conv.ids[0], conv.ids[1], conv.ids[2]);

    // A registered Init/Sign pair reduces to one completed operation, and
    // nothing is visible before publication.
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        0,
        "staged registrations stay invisible until publish"
    );
    let init = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));
    conv.feed(init, CallStanding::Current(&coverage), None);
    let sign = conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120));
    conv.feed(sign, CallStanding::Current(&coverage), None);
    conv.commit();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .instances()
            .next()
            .unwrap()
            .state,
        InstanceLifecycle::Observed
    );
    // No duplicate legacy reduction: the physical edge keeps no reducer.
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    let edge = conv
        .scene
        .coordinator
        .registry()
        .edge(conv.caller, mid)
        .unwrap();
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert!(
        edge.semantics.is_none(),
        "instance calls never feed the legacy physical reducer"
    );

    // An inherited registration boundary fences without a fresh loss: the
    // calls arrive with current standing yet stay historical-only, and the
    // inherited boundary discloses loss on the new record.
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 200, Some(4));
    let init = conv.evidence(3, r1, conv.init_slot, conv.init_event(210));
    conv.feed(init, CallStanding::Current(&coverage1), None);
    let sign = conv.evidence(4, r1, conv.sign_slot, conv.sign_event(220));
    conv.feed(sign, CallStanding::Current(&coverage1), None);
    conv.commit();
    assert_eq!(
        conv.edge_rows()[1],
        (Some(2), 2, true, 0, 0),
        "inherited boundary keeps the pair historical-only"
    );

    // A same-publication barrier converts directly to historical-only;
    // history-only reduction discloses loss on the record.
    let coverage2 = conv.coverage(vec![r2]);
    conv.register(&coverage2, r2, 300, None);
    let init = conv.evidence(5, r2, conv.init_slot, conv.init_event(310));
    conv.feed(init, CallStanding::Current(&coverage2), Some(6));
    let sign = conv.evidence(6, r2, conv.sign_slot, conv.sign_event(320));
    conv.feed(sign, CallStanding::Current(&coverage2), Some(6));
    conv.commit();
    assert_eq!(
        conv.edge_rows()[2],
        (Some(2), 2, true, 0, 0),
        "a call at or before the barrier is historical even when current"
    );

    // A late Init after the completed Final cannot restart the machine:
    // conversion admits what it cannot know, the registry's ordering
    // guard keeps it history-only and discloses the loss.
    let late = conv.evidence(1, r0, conv.init_slot, conv.init_event(410));
    conv.feed(late, CallStanding::Current(&coverage), None);
    conv.commit();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 1, true, 1, 1),
        "late Init counts but never restarts"
    );
}

#[test]
fn native_semantic_convert_refuses_unproven_call() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let binding = conv.binding();
    let subset = conv.lane.subset();
    let good = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));

    // Identity mismatches refuse before any descriptor work.
    let mut event = conv.init_event(110);
    let foreign_domain = NativeDomainId::mint();
    let foreign = CallEvidence::scripted(
        foreign_domain,
        conv.image,
        1,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            foreign,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Domain)
    );
    let rival_image = ImageIdentity {
        task_cookie: 7,
        exec_id: 99,
    };
    let rival = CallEvidence::scripted(
        conv.detailed(),
        rival_image,
        1,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            rival,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Custody)
    );
    let unpositioned = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        0,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            unpositioned,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Position)
    );

    // Endpoint and slot proofs must agree exactly.
    let no_endpoint = CallEvidence::scripted(conv.detailed(), conv.image, 1, r0, None, event);
    assert_eq!(
        refusal(admit_call_from_evidence(
            no_endpoint,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );
    event = conv.init_event(110);
    event.slot = 99;
    let unknown_slot = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        1,
        r0,
        Some(conv.endpoint(conv.init_slot)),
        event,
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            unknown_slot,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );
    let mut endpoint = conv.endpoint(conv.init_slot);
    endpoint.object = PinnedObjectId(4_242);
    let wrong_object = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        1,
        r0,
        Some(endpoint),
        conv.init_event(110),
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            wrong_object,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );
    endpoint = conv.endpoint(conv.init_slot);
    endpoint.offset += 1;
    let wrong_offset = CallEvidence::scripted(
        conv.detailed(),
        conv.image,
        1,
        r0,
        Some(endpoint),
        conv.init_event(110),
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            wrong_offset,
            binding,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot)
    );

    // Coverage must name this partition: image, file and id all match.
    let wrong_image = LaneCoverage::scripted(
        conv.detailed(),
        rival_image,
        conv.endpoint(conv.init_slot),
        vec![r0],
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&wrong_image),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
    let mut wrong_file = conv.endpoint(conv.init_slot);
    wrong_file.file_slot = 9;
    let wrong_file = LaneCoverage::scripted(conv.detailed(), conv.image, wrong_file, vec![r0]);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&wrong_file),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
    let missing_id = conv.coverage(vec![conv.ids[1]]);
    assert_eq!(
        refusal(admit_call_from_evidence(
            good,
            binding,
            subset,
            CallStanding::Current(&missing_id),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &coverage,
            binding,
            subset,
            conv.ids[1],
            100,
            None
        )),
        Err(ConversionRefusal::Coverage),
        "only ids the coverage carries can register"
    );
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &coverage,
            binding,
            subset,
            r0,
            100,
            Some(0)
        )),
        Err(ConversionRefusal::Position)
    );

    // Historical standing converts without coverage: old facts stay
    // admissible as history with a finite reason.
    let historical = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));
    assert!(
        admit_call_from_evidence(
            historical,
            binding,
            subset,
            CallStanding::Historical(InstanceReason::SemanticLoss),
            None
        )
        .is_ok()
    );

    // `prepare` admits no unauthorized slots in reachable shapes (it
    // refuses the subset instead): no endpoint, unknown slot index, and
    // object/offset mismatch all refuse above. The conversion's
    // authorized/unambiguous/count-only checks are defense-in-depth above
    // those proven Slot paths, pinned by scripted descriptor shapes in
    // `native_semantic_convert_refuses_unauthorized_descriptor_shapes`.
}
