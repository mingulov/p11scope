
#[test]
fn native_semantic_preminted_call_fenced_by_carried_floor() {
    // TASK3 CARRYOVER (b): a call minted before the cut meets the cut's
    // floor through the finalizer. Conversion admits the call pre-cut
    // (admission evidence only); the converted input drops unstaged.
    let mut conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    let preminted = conv.evidence(3, r0, conv.init_slot, conv.init_event(130));
    let admitted = conv.convert(preminted, CallStanding::Current(&coverage), None);
    drop(admitted);
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(None, 0, false, 0, 0)]);

    // The tail cut commits through the lane: the finalizer carries the
    // H0-timeline barrier into the publication.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(5);
    conv.commit_with_lane();
    assert_eq!(conv.lane.take_recorded_gaps().len(), 1);
    let floor = conv.lane.take_last_conversion_barrier();
    assert_eq!(floor, Some(5));

    // The preminted call fenced by the carried floor counts as history
    // only: no machine starts behind the cut.
    conv.feed(
        conv.evidence(3, r0, conv.init_slot, conv.init_event(130)),
        CallStanding::Current(&coverage),
        floor,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows(),
        vec![(Some(1), 1, true, 0, 0)],
        "a preminted call below the carried floor is history-only"
    );

    // A fresh pair above the floor still reduces: fencing is precise,
    // not a blanket refusal.
    conv.feed(
        conv.evidence(6, r0, conv.init_slot, conv.init_event(610)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(7, r0, conv.sign_slot, conv.sign_event(620)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows(),
        vec![(Some(3), 1, true, 1, 1)],
        "fresh calls above the floor reduce with loss disclosed"
    );
}

#[test]
fn native_semantic_live_stream_retention_matches_snapshot() {
    use crate::discovery::caller_registry::instance_input::{self as instance};
    use crate::inventory::{EventLogState, StreamState, finish_output};
    use crate::inventory_events::{EventWriter, InstanceEmitter};
    use crate::inventory_output::WriterStdout;
    fn event_records(path: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    fn last_by_kind<'a>(
        records: &'a [serde_json::Value],
        kind: &str,
    ) -> Vec<&'a serde_json::Value> {
        records
            .iter()
            .filter(|record| record["kind"] == kind)
            .map(|record| &record["event"])
            .collect()
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();

    // Three instances: a completed pair, a no-call row, and a retired
    // sibling, beside one physical edge and a repeated refusal gap.
    let mut conv = ConversionScene::new();
    let (r0, r1, r2) = (conv.ids[0], conv.ids[1], conv.ids[2]);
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
    let coverage1 = conv.coverage(vec![r1]);
    conv.register(&coverage1, r1, 140, None);
    conv.commit_with_lane();
    let coverage2 = conv.coverage(vec![r2]);
    conv.register(&coverage2, r2, 150, None);
    conv.commit_with_lane();
    let module = conv.scene.module.clone();
    let detailed = conv.detailed();
    conv.scene
        .coordinator
        .registry_mut()
        .retire_instance(instance::retirement(
            instance::Retirement::Exact(instance::key(detailed, conv.image, r2, module)),
            instance::position(detailed, 3),
            InstanceReason::InstanceRetired,
        ));
    // One refusal recorded twice: the stream must carry the exact
    // repeat count, and the sweep must not disturb it.
    let foreign = crate::attach::capture::NativeDomainId::mint();
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(foreign, Vec::new(), 160));
    conv.commit_with_lane();
    conv.scene
        .coordinator
        .stage_semantic_batch(SemanticBatch::scripted(foreign, Vec::new(), 170));
    conv.commit_with_lane();
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 200, 4);
    assert_eq!(presentation.instances.len(), 3);
    assert_eq!(presentation.semantic_edges.len(), 3);
    assert_eq!(presentation.edges.len(), 1);

    // Tiny per-pass quota: four rows wait behind two served, FIFO, with
    // exact per-kind deferred counts.
    let path = dir.path().join("live.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = InstanceEmitter::with_cap(2);
    let first = emitter
        .emit(
            &mut writer,
            &presentation.instances,
            &presentation.semantic_edges,
            presentation.budgets.instances_limit,
            200,
        )
        .unwrap();
    assert_eq!(first.instance_emitted, 2);
    assert_eq!(first.instance_deferred, 1);
    assert_eq!(first.edge_emitted, 0);
    assert_eq!(first.edge_deferred, 3);
    assert_eq!(emitter.tracked(), 3, "one tracked record per instance");
    let records = event_records(&path);
    assert_eq!(last_by_kind(&records, "instance_observed").len(), 2);
    assert_eq!(
        last_by_kind(&records, "instance_observed")[0],
        &crate::inventory::instance_json(&presentation.instances[0]),
        "instance rows serialize verbatim"
    );

    // A deferred row that changes again keeps its single queue place
    // and emits its current payload: no lost updates, no duplicates.
    conv.feed(
        conv.evidence(4, r0, conv.init_slot, conv.init_event(210)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.feed(
        conv.evidence(5, r0, conv.sign_slot, conv.sign_event(220)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    let presentation =
        crate::inventory_present::Presentation::capture(&conv.scene.coordinator, "test", 0, 300, 5);
    let second = emitter
        .emit(
            &mut writer,
            &presentation.instances,
            &presentation.semantic_edges,
            presentation.budgets.instances_limit,
            300,
        )
        .unwrap();
    assert_eq!(second.instance_emitted + second.edge_emitted, 2);
    assert_eq!(second.instance_emitted, 1);
    assert_eq!(second.edge_emitted, 1);
    assert_eq!(
        second.instance_deferred + second.edge_deferred,
        3,
        "a row that changes while queued rejoins nothing twice; the \
         call-advanced instance row re-dirties exactly once"
    );
    drop(writer);
    let live_records = event_records(&path);
    let edges = last_by_kind(&live_records, "semantic_edge_observed");
    assert_eq!(
        edges.len(),
        1,
        "the shared quota serves FIFO across both kinds"
    );
    assert_eq!(edges[0]["instance"], "i0");
    assert_eq!(
        edges[0]["api_returns"]["count"], 4,
        "a deferred row emits its current payload, exactly once"
    );

    // The exact sweep before ended settles all three kinds together:
    // every last retained record equals its snapshot row verbatim.
    let path = dir.path().join("swept.jsonl");
    let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &presentation,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    let instances = last_by_kind(&records, "instance_observed");
    let edges = last_by_kind(&records, "semantic_edge_observed");
    assert_eq!(instances.len(), 3);
    assert_eq!(edges.len(), 3);
    for (row, carried) in presentation.instances.iter().zip(instances.iter().copied()) {
        assert_eq!(
            carried,
            &crate::inventory::instance_json(row),
            "the live instance row equals its snapshot row"
        );
    }
    for (row, carried) in presentation
        .semantic_edges
        .iter()
        .zip(edges.iter().copied())
    {
        assert_eq!(
            carried,
            &crate::inventory::instance_semantic_json(row),
            "the live semantic row equals its snapshot row"
        );
    }
    // The no-call row carries nulls, never zeros; the retired row
    // carries its retirement; the completed row carries both pairs.
    assert_eq!(instances[1]["state"], "observed");
    assert_eq!(edges[1]["api_returns"]["count"], serde_json::Value::Null);
    assert_eq!(instances[2]["state"], "retired");
    assert_eq!(edges[0]["api_returns"]["count"], 4);
    let physical = last_by_kind(&records, "edge_observed");
    assert_eq!(physical.len(), 1);
    let ended = records.last().unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["edges_unretained"], 0);
    assert_eq!(ended["event"]["instances_unretained"], 0);
    assert_eq!(ended["event"]["semantic_edges_unretained"], 0);
    assert_eq!(ended["event"]["instance_events"], 3);
    assert_eq!(ended["event"]["semantic_edge_events"], 3);
    let repeats: Vec<u64> = records
        .iter()
        .filter(|record| record["kind"] == "gap_repeated")
        .map(|record| record["event"]["repeats"].as_u64().unwrap())
        .collect();
    assert_eq!(repeats.last(), Some(&2), "exact repeat counts survive");

    // Tiny rotation budgets disclose unavoidable loss exactly per kind:
    // nothing retained reads as zero, and no physical final row is
    // silently evicted by appended semantic rows.
    let path = dir.path().join("tiny.jsonl");
    let writer = EventWriter::create(&path, 1, 1).unwrap();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &presentation,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    let ended = records.last().unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["edges_unretained"], 1);
    assert_eq!(ended["event"]["instances_unretained"], 3);
    assert_eq!(ended["event"]["semantic_edges_unretained"], 3);
}

// ---- H3 Task 5 I2: per-candidate refresh binding across providers ----

impl BindingScene {
    /// Map one caller to an explicit registry module: the refresh-target
    /// tests retain the physical key and digest instead of treating an
    /// attachment pathname as provider authority.
    fn map_module(&mut self, caller: CallerId, pid: u32, key: &ModuleKey, path: &str, at_ns: u64) {
        let info = ModuleInfo {
            path: path.into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("task3".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        };
        self.coordinator
            .registry_mut()
            .note_mapping(caller, pid, info, at_ns);
        self.coordinator.commit_batch(false).unwrap();
    }
}

/// Two independent attested providers in one subset: two manifests over
/// two provider files, pinned and prepared together. The subset carries
/// one required slot set per provider.
fn dual_provider_subset() -> (ProviderFixture, ProviderFixture, AttestedSubset) {
    let first = ProviderFixture::new();
    let second = ProviderFixture::new();
    let mut pins = first.pins.clone();
    assert!(
        pins.absorb(second.pins.clone()).is_empty(),
        "distinct provider files pin without collisions"
    );
    let mut engine = engine_for_test(Vec::new(), Vec::new(), pins);
    let prepared = prepare_attested_subset(
        &mut engine,
        &[first.write_manifest(), second.write_manifest()],
    );
    let subset = prepared
        .subset
        .expect("two complete providers attest together");
    assert_eq!(
        subset.required().len(),
        2,
        "one required slot set per provider"
    );
    assert_eq!(
        subset.plan().slots.len(),
        4,
        "two attested endpoints per provider"
    );
    (first, second, subset)
}

/// Preparation at the existing coordinator binding-proof seam. These tests use
/// held physical providers and the real mapping/sight/re-sight decisions, but
/// do not qualify prepared H0 owner receipts, native attachment or cgroup scope.
struct SameCallerProviders {
    _files: (ProviderFixture, ProviderFixture),
    scene: BindingScene,
    lane: AttestedSemanticLane,
    caller: CallerId,
    image: ImageIdentity,
    image_published: bool,
    providers: Vec<(String, ModuleKey)>,
}

impl SameCallerProviders {
    fn new() -> Self {
        set_sight(1_005);
        let (first, second, subset) = dual_provider_subset();
        let mut scene = BindingScene::new();
        let pid = std::process::id();
        let lane = AttestedSemanticLane::start(subset, &Scope::Pid(pid), BackendSelection::Auto)
            .expect("two physically held providers form a shell lane");
        let domain = lane.domain();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, 0)),
                ..ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let providers: Vec<_> = lane
            .subset()
            .required()
            .keys()
            .map(|object| {
                let pin = lane
                    .subset()
                    .pins()
                    .pinned()
                    .find(|pin| pin.id == *object)
                    .expect("each provider has an original held target");
                (
                    pin.path.to_owned(),
                    ModuleKey::physical(
                        pin.key.device.major,
                        pin.key.device.minor,
                        pin.key.inode,
                        Some(pin.sha256.to_owned()),
                        pin.path,
                    ),
                )
            })
            .collect();
        assert_eq!(providers.len(), 2);
        assert_ne!(
            providers[0].1, providers[1].1,
            "separately held physical files cannot share provider authority"
        );
        let caller = scene.admit(pid, 7_000);
        scene.answer(pid, domain, 100);
        set_sight(7_100);
        Self {
            _files: (first, second),
            scene,
            lane,
            caller,
            image: ImageIdentity {
                task_cookie: 100,
                exec_id: 1,
            },
            image_published: false,
            providers,
        }
    }

    fn map(&mut self, provider: usize) {
        let (path, module) = &self.providers[provider];
        self.scene.map_module(
            self.caller,
            std::process::id(),
            module,
            path,
            7_100 + provider as u64,
        );
    }

    fn bind(&mut self, provider: usize) -> Result<(), SemanticBindingRefusal> {
        if !self.image_published {
            self.scene.bind_image(
                self.lane.domain(),
                vec![(100, 1, std::process::id(), 7_200)],
                7_300,
            );
            self.image_published = true;
        }
        self.scene.bind(
            self.caller,
            &self.providers[provider].1,
            self.lane.domain(),
            self.image,
        )
    }

    fn original_pin(&self) -> Arc<PidPin> {
        self.scene
            .coordinator
            .semantic_bindings()
            .get(self.caller)
            .expect("accepted caller retains custody")
            .pin()
    }
}

#[test]
fn native_semantic_same_caller_two_provider_refreshes_reuse_one_process_custody() {
    for first in [0, 1] {
        let mut fixture = SameCallerProviders::new();
        fixture.map(first);
        fixture.map(1 - first);
        assert_eq!(fixture.bind(first), Ok(()));
        let original = fixture.original_pin();
        let attempts =
            fixture
                .scene
                .coordinator
                .semantic_refresh_attempts(&fixture.lane, None, |_| true);
        assert_eq!(attempts.len(), 2);
        for (_, provider) in &fixture.providers {
            assert!(attempts.iter().any(|attempt| {
                attempt.caller == fixture.caller && attempt.module.as_ref() == Some(provider)
            }));
        }
        let targets = fixture
            .scene
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick();
        assert_eq!(targets.len(), 1, "providers must not duplicate H0 targets");
        assert!(Arc::ptr_eq(&original, &targets[0].pin()));
        // The legacy reference fixture deliberately remains single-provider;
        // only the genuine prepared-owner child qualifies B's admission.
        assert_eq!(
            fixture.bind(1 - first),
            Err(SemanticBindingRefusal::ModuleConflict)
        );
    }
}

#[test]
fn native_semantic_same_caller_late_provider_refresh_follows_mapping() {
    let mut fixture = SameCallerProviders::new();
    fixture.map(0);
    assert_eq!(fixture.bind(0), Ok(()));
    let original = fixture.original_pin();
    let attempts = fixture
        .scene
        .coordinator
        .semantic_refresh_attempts(&fixture.lane, None, |_| true);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].module.as_ref(), Some(&fixture.providers[0].1));
    fixture.map(1);
    let attempts = fixture
        .scene
        .coordinator
        .semantic_refresh_attempts(&fixture.lane, None, |_| true);
    assert_eq!(attempts.len(), 2);
    assert!(
        attempts
            .iter()
            .any(|attempt| attempt.module.as_ref() == Some(&fixture.providers[1].1))
    );
    assert_eq!(fixture.bind(0), Ok(()));
    assert!(Arc::ptr_eq(&original, &fixture.original_pin()));
}

#[test]
fn native_semantic_same_caller_bound_a_keeps_b_refresh_eligible() {
    let mut fixture = SameCallerProviders::new();
    fixture.map(0);
    fixture.map(1);
    assert_eq!(fixture.bind(0), Ok(()));
    let original = fixture.original_pin();
    let attempts = fixture
        .scene
        .coordinator
        .semantic_refresh_attempts(&fixture.lane, None, |_| true);
    assert_eq!(
        attempts.len(),
        2,
        "the selector cannot invent current file-slot proof"
    );
    assert!(
        attempts
            .iter()
            .all(|attempt| attempt.caller == fixture.caller)
    );
    assert!(
        attempts
            .iter()
            .any(|attempt| attempt.module.as_ref() == Some(&fixture.providers[1].1))
    );
    let targets = fixture
        .scene
        .coordinator
        .semantic_bindings_mut()
        .bindings_for_tick();
    assert_eq!(targets.len(), 1);
    assert!(Arc::ptr_eq(&original, &targets[0].pin()));
}

#[test]
fn native_semantic_multiprovider_candidates_bind_per_provider() {
    set_sight(1_005);
    let (_first, _second, subset) = dual_provider_subset();
    let mut scene = BindingScene::new();
    let pid_a = std::process::id();
    let child_b = OwnedStoppedChild::new();
    let child_c = OwnedStoppedChild::new();
    let lane = AttestedSemanticLane::start(subset, &Scope::Pid(pid_a), BackendSelection::Auto)
        .expect("shell lane starts over two providers");
    let detailed = lane.domain();
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            activated_roots: true,
            exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
            ..ExtendReceipt::default()
        },
        crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
    );
    // One actual physical registry module per retained provider, plus
    // a foreign inode no provider claims.
    let providers: Vec<(PinnedObjectId, String, ModuleKey)> = lane
        .subset()
        .required()
        .keys()
        .map(|object| {
            let pin = lane
                .subset()
                .pins()
                .pinned()
                .find(|pin| pin.id == *object)
                .unwrap();
            (
                *object,
                pin.path.to_owned(),
                ModuleKey::physical(
                    pin.key.device.major,
                    pin.key.device.minor,
                    pin.key.inode,
                    Some(pin.sha256.to_owned()),
                    pin.path,
                ),
            )
        })
        .collect();
    assert_eq!(providers.len(), 2);
    let module_a = providers[0].2.clone();
    let module_b = providers[1].2.clone();
    let foreign = ModuleKey::physical(7, 7, 773, None, "/task3/foreign.so");
    let caller_a = scene.admit(pid_a, 7_000);
    let caller_b = scene.admit(child_b.id(), 7_001);
    let caller_c = scene.admit(child_c.id(), 7_002);
    scene.map_module(caller_a, pid_a, &module_a, &providers[0].1, 7_100);
    scene.map_module(caller_b, child_b.id(), &module_b, &providers[1].1, 7_101);
    scene.map_module(caller_c, child_c.id(), &foreign, "/task3/foreign.so", 7_102);
    scene.answer(pid_a, detailed, 100);
    scene.answer(child_b.id(), detailed, 101);
    scene.answer(child_c.id(), detailed, 102);
    scene.bind_image(
        detailed,
        vec![
            (100, 1, pid_a, 7_200),
            (101, 1, child_b.id(), 7_201),
            (102, 1, child_c.id(), 7_202),
        ],
        7_300,
    );
    set_sight(7_100);
    let image_a = ImageIdentity {
        task_cookie: 100,
        exec_id: 1,
    };
    let image_b = ImageIdentity {
        task_cookie: 101,
        exec_id: 1,
    };
    // Each candidate resolves ITS provider's slot and registry module.
    let target_a =
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller_a);
    let target_b =
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller_b);
    let target_c =
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller_c);
    let (slot_a, resolved_a) = target_a.expect("caller A resolves provider 1");
    let (slot_b, resolved_b) = target_b.expect("caller B resolves provider 2");
    assert_eq!(resolved_a, module_a, "caller A binds provider 1");
    assert_eq!(resolved_b, module_b, "caller B binds provider 2");
    assert_ne!(
        slot_a, slot_b,
        "each provider refreshes through its own slot"
    );
    assert!(
        lane.subset().required()[&providers[0].0].contains(&slot_a),
        "caller A's slot is provider 1's required slot"
    );
    assert!(
        lane.subset().required()[&providers[1].0].contains(&slot_b),
        "caller B's slot is provider 2's required slot"
    );
    assert_eq!(
        target_c, None,
        "a caller no provider claims stays unresolvable"
    );
    // The bug mode refuses: caller B against provider 1's module has no
    // mapping proof, so the old single-module refresh left it silently
    // unbound.
    assert_eq!(
        scene.bind(caller_b, &module_a, detailed, image_b),
        Err(SemanticBindingRefusal::MappingIncomplete),
        "the wrong-provider module proves nothing for caller B"
    );
    // Both candidates bind through the real proof against their own
    // provider; the unresolvable caller stays unbound with no positive.
    assert_eq!(scene.bind(caller_a, &resolved_a, detailed, image_a), Ok(()));
    assert_eq!(scene.bind(caller_b, &resolved_b, detailed, image_b), Ok(()));
    assert_eq!(scene.coordinator.semantic_bindings().len(), 2);
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller_a)
            .unwrap()
            .reference_single_provider_module(),
        &module_a
    );
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller_b)
            .unwrap()
            .reference_single_provider_module(),
        &module_b
    );
    assert!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller_c)
            .is_none(),
        "no positive without proof"
    );
}

#[test]
fn native_semantic_refresh_unattested_mappings_do_not_consume_attempts() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let children: Vec<_> = (0..5).map(|_| OwnedStoppedChild::new()).collect();
    for (index, child) in children.iter().enumerate() {
        let caller = scene.admit(child.id(), 100 + index as u64);
        scene.map(caller, child.id(), 200 + index as u64);
    }
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    assert!(
        scene
            .coordinator
            .semantic_refresh_attempts(&lane, None, |_| true)
            .is_empty(),
        "mapped providers outside the attested subset are not refresh candidates"
    );
}

#[test]
fn native_semantic_refresh_late_attested_caller_is_not_starved_by_unrelated_mappings() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let children: Vec<_> = (0..6).map(|_| OwnedStoppedChild::new()).collect();
    for (index, child) in children[..5].iter().enumerate() {
        let caller = scene.admit(child.id(), 100 + index as u64);
        scene.map(caller, child.id(), 200 + index as u64);
    }
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let caller = scene.admit(children[5].id(), 105);
    scene.map_module(caller, children[5].id(), &module, pin.path, 205);
    let attempts = scene
        .coordinator
        .semantic_refresh_attempts(&lane, None, |_| true);
    assert_eq!(
        attempts
            .iter()
            .map(|attempt| attempt.caller)
            .collect::<Vec<_>>(),
        vec![caller],
        "the actual attested pair must reach the unchanged four-attempt service"
    );
    assert_eq!(attempts[0].module.as_ref(), Some(&module));
}

#[test]
fn native_semantic_failed_refresh_attempts_remain_bounded_and_fair() {
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let mut lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::System, BackendSelection::Auto)
            .unwrap();
    let pin = lane.subset().pins().pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let children: Vec<_> = (0..5).map(|_| OwnedStoppedChild::new()).collect();
    let callers: Vec<_> = children
        .iter()
        .enumerate()
        .map(|(index, child)| {
            let caller = scene.admit(child.id(), 100 + index as u64);
            // Genuine exact mapped candidates still consume one slot when
            // their owner/H0 refresh refuses to establish current authority.
            scene.map_module(caller, child.id(), &module, pin.path, 200 + index as u64);
            caller
        })
        .collect();
    let first = scene
        .coordinator
        .semantic_refresh_attempts(&lane, None, |_| true);
    assert_eq!(first.len(), 4);
    assert!(
        first
            .iter()
            .all(|attempt| attempt.module.as_ref() == Some(&module))
    );
    assert_eq!(
        first
            .iter()
            .map(|attempt| attempt.caller)
            .collect::<Vec<_>>(),
        callers[..4]
    );
    for attempt in &first {
        let pid = scene
            .coordinator
            .adapter()
            .record(attempt.caller)
            .unwrap()
            .pid;
        let pin = scene
            .coordinator
            .adapter()
            .live_pin(pid)
            .unwrap()
            .1
            .try_clone()
            .unwrap();
        assert!(
            lane.prepare_caller_admission(Arc::new(pin), attempt.slot, &module, |bytes| {
                scene.coordinator.registry().reserve_semantic_storage(bytes)
            })
            .is_err(),
            "a shell lane without H0 I/O cannot mint current owner proof"
        );
    }
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    let second = scene
        .coordinator
        .semantic_refresh_attempts(&lane, None, |_| true);
    assert_eq!(second.len(), 4);
    assert_eq!(second[0].caller, callers[4]);
    assert!(
        scene
            .coordinator
            .semantic_refresh_attempts(&lane, None, |_| false)
            .is_empty()
    );
    let mut charged = 0;
    assert!(
        scene
            .coordinator
            .semantic_refresh_attempts(&lane, None, |units| {
                charged += units;
                charged <= 6
            })
            .is_empty(),
        "partial traversal charge exhaustion cannot dispatch a refresh"
    );
}
