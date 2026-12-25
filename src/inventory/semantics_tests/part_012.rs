
impl SharedScanScene {
    /// Charge schedule, pinned by the tests below (caller ids ascend in
    /// admit order; even-index callers map the first-minted module):
    /// - pick 1 scans live: entry 5 + 6 record + 12 object + 21 module
    ///   charges (even records visit 1 + 2, odd records 2 + 2) = 44.
    /// - picks resolve the four smallest candidates with visit counts
    ///   1, 2, 1, 2, so replays cost 20, 18, 17: full call = 153.
    /// - the last (record, object) pair is never selected and always
    ///   visits both modules, live or replayed.
    fn build() -> Self {
        let (first, second, subset) = dual_provider_subset();
        let mut scene = BindingScene::new();
        let lane =
            AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto).unwrap();
        let providers: Vec<(PinnedObjectId, String, ModuleKey, u32)> = lane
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
                let slot = lane.subset().required()[object]
                    .first()
                    .copied()
                    .expect("each provider requires a slot");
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
                    slot,
                )
            })
            .collect();
        assert_eq!(providers.len(), 2);
        let children: Vec<_> = (0..6).map(|_| OwnedStoppedChild::new()).collect();
        let mut admitted = Vec::new();
        for (index, child) in children.iter().enumerate() {
            let caller = scene.admit(child.id(), 100 + index as u64);
            let (object, path, module, _) = &providers[index % 2];
            scene.map_module(caller, child.id(), module, path, 200 + index as u64);
            admitted.push((caller, *object));
        }
        let built = Self {
            _fixtures: (first, second),
            _children: children,
            scene,
            lane,
            providers,
            admitted,
        };
        let records = built.scene.coordinator.adapter().records().count();
        let objects = built.lane.subset().required().len();
        let modules = built.scene.coordinator.registry().modules().count();
        assert_eq!(
            (records, objects, modules),
            (6, 2, 2),
            "the charge schedule below needs this exact scene shape"
        );
        built
    }

    /// Matching (caller, object) pairs in service order.
    fn candidates(&self) -> Vec<(CallerId, PinnedObjectId)> {
        let mut candidates = self.admitted.clone();
        candidates.sort();
        candidates
    }

    /// The expected module and slot for one matching pair.
    fn expect(&self, object: PinnedObjectId) -> (ModuleKey, u32) {
        let (_, _, module, slot) = self
            .providers
            .iter()
            .find(|(candidate, _, _, _)| *candidate == object)
            .unwrap();
        (module.clone(), *slot)
    }

    /// One pick must match the candidate (caller, module, slot) exactly.
    fn check_pick(&self, attempt: &SemanticRefreshAttempt, candidate: (CallerId, PinnedObjectId)) {
        assert_eq!(attempt.caller, candidate.0);
        let (module, slot) = self.expect(candidate.1);
        assert_eq!(attempt.module.as_ref(), Some(&module));
        assert_eq!(attempt.slot, slot);
    }
}

#[test]
fn native_semantic_refresh_replay_charges_match_unshared_scan() {
    // Full budget: the memoised call must pay exactly the unshared-scan
    // schedule — entry 5 + 4 picks x (6 record + 12 object) + module
    // visits 21 + 20 + 18 + 17 = 153 — with 21 live registry visits
    // (pick 1 only; later picks replay). A replay that skipped its
    // charges, or charged the wrong count, pays a different total.
    let mut scene = SharedScanScene::build();
    let mut charged = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            charged += units;
            true
        });
    let candidates = scene.candidates();
    assert_eq!(attempts.len(), 4, "the service cap still dispatches four");
    for (attempt, candidate) in attempts.iter().zip(candidates.iter().take(4)) {
        scene.check_pick(attempt, *candidate);
    }
    assert_eq!(charged, 153, "replay charges every stored visit");
    assert_eq!(
        scene.scene.coordinator.semantic_refresh_find_visits(),
        21,
        "one live scan; picks 2-4 replay without registry visits"
    );
}

#[test]
fn native_semantic_refresh_replay_exhaustion_returns_prefix() {
    // Budget fails on the last charge of pick 2's scan — a replayed
    // module visit of the last pair (pick-2 end: 44 + 18 + 20 = 82) —
    // so exactly pick 1 survives, with the same pick and charges as the
    // unshared scan. A replay that skipped or under-counted its
    // charges would complete pick 2 and return more than one pick.
    // Budgeted scene first: a mutant that under-charges replay must
    // fail on the picks below (it completes pick 2), not on calibration.
    let mut scene = SharedScanScene::build();
    let mut charged = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            charged += units;
            charged <= 81
        });
    assert_eq!(
        attempts.len(),
        1,
        "only pick 1 survives a pick-2 replay exhaustion"
    );
    scene.check_pick(&attempts[0], scene.candidates()[0]);
    assert_eq!(
        charged, 82,
        "every charge through the failing replay visit is paid"
    );
    let mut full = SharedScanScene::build();
    let mut full_charged = 0;
    let full_attempts =
        full.scene
            .coordinator
            .semantic_refresh_attempts(&full.lane, None, |units| {
                full_charged += units;
                true
            });
    assert_eq!(full_attempts.len(), 4);
    assert_eq!(
        full_charged, 153,
        "calibration scene pays the full schedule"
    );
}

#[test]
fn native_semantic_refresh_exhausted_scan_is_not_memoised() {
    // Budget fails on the first module visit of the last pair in pick 1
    // (charges before it: 44 - 2 = 42): the exhausted scan returns
    // before memoising, so nothing is picked and the wrong `Some`
    // sentinel from the find closure is never stored. A fresh budget
    // then re-scans live and resolves all four picks correctly.
    let mut scene = SharedScanScene::build();
    let mut charged = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            charged += units;
            charged <= 42
        });
    assert!(
        attempts.is_empty(),
        "an exhausted pick-1 scan picks nothing"
    );
    assert_eq!(charged, 43, "the failing module visit is still charged");
    assert_eq!(
        scene.scene.coordinator.semantic_refresh_find_visits(),
        20,
        "19 earlier visits plus the exhausted one"
    );
    // No pick means the cursor never advanced, so a fresh budget serves
    // the whole selection from the start: 21 more live visits (nothing
    // was memoised) and the same four picks as a fresh scene.
    let mut fresh = 0;
    let attempts = scene
        .scene
        .coordinator
        .semantic_refresh_attempts(&scene.lane, None, |units| {
            fresh += units;
            true
        });
    let candidates = scene.candidates();
    assert_eq!(attempts.len(), 4);
    for (attempt, candidate) in attempts.iter().zip(candidates.iter().take(4)) {
        scene.check_pick(attempt, *candidate);
    }
    assert_eq!(fresh, 153, "the re-run pays the full schedule again");
    assert_eq!(
        scene.scene.coordinator.semantic_refresh_find_visits(),
        41,
        "the re-run re-scans every pair live"
    );
}

#[test]
fn native_semantic_single_provider_refresh_target_preserved() {
    set_sight(1_005);
    let fixture = ProviderFixture::new();
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let child = OwnedStoppedChild::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .expect("shell lane starts over one provider");
    let detailed = lane.domain();
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            activated_roots: true,
            exec_coverage: Some(ExecCoverage::scripted(detailed, 0)),
            ..ExtendReceipt::default()
        },
        crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
    );
    // Retained physical identity and digest select the provider. The
    // registry path may differ from the attachment FD path.
    let subset = lane.subset();
    let slot = subset
        .required()
        .values()
        .flat_map(|slots| slots.iter().copied())
        .next()
        .expect("one provider has required slots");
    let object = subset
        .plan()
        .slots
        .iter()
        .find(|slot_info| slot_info.index == slot)
        .expect("required slot is planned")
        .object;
    let attach = subset
        .pins()
        .attach_path_for(object)
        .expect("required provider stays pinned")
        .to_string_lossy()
        .into_owned();
    let pin = subset.pins().pinned().find(|pin| pin.id == object).unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let foreign = ModuleKey::physical(7, 7, 778, None, "/task3/foreign.so");
    let caller = scene.admit(pid, 7_000);
    let stranger = scene.admit(child.id(), 7_001);
    scene.map_module(caller, pid, &module, &attach, 7_100);
    scene.map_module(stranger, child.id(), &foreign, &attach, 7_101);
    scene.answer(pid, detailed, 100);
    scene.answer(child.id(), detailed, 101);
    scene.bind_image(
        detailed,
        vec![(100, 1, pid, 7_200), (101, 1, child.id(), 7_201)],
        7_300,
    );
    set_sight(7_100);
    // An equal pathname carrying a foreign inode remains unresolvable.
    let expected = module.clone();
    assert_eq!(
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, caller),
        Some((slot, expected.clone())),
        "single-provider resolution requires the retained physical target"
    );
    assert_eq!(
        crate::inventory::refresh_target_for_candidate(&scene.coordinator, &lane, stranger),
        None,
        "a caller without the provider mapping stays unresolvable"
    );
    // The binds are unchanged: the mapped caller binds, and the
    // stranger's attempt refuses exactly as the old refresh attempt did.
    let image = ImageIdentity {
        task_cookie: 100,
        exec_id: 1,
    };
    assert_eq!(scene.bind(caller, &expected, detailed, image), Ok(()));
    assert_eq!(
        scene.bind(
            stranger,
            &expected,
            detailed,
            ImageIdentity {
                task_cookie: 101,
                exec_id: 1
            }
        ),
        Err(SemanticBindingRefusal::MappingIncomplete),
        "the stranger's bind attempt refuses exactly as before"
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 1);
}

// ---- H6 slice 3: runtime recovery and names ----

use crate::discovery::caller_registry::{BudgetRefusal, CallerEvent};

/// H6 slice 3: one witness wave (read, drain, read) with published events.
/// Mirrors `bind_image` but returns every native event (proven EXEC
/// transitions retire here) instead of discarding the receipts.
fn h6_witness_batch(domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64) -> WitnessBatch {
    WitnessBatch {
        domain,
        phase: CapturePhase::Active,
        rows,
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 65_536,
        health: CaptureHealth {
            discovery_counters: Some([0; 5]),
            ..CaptureHealth::default()
        },
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: at_ns,
        rows_anchor_ns: at_ns + 1,
        rows_read_ns: at_ns + 1,
        counts_read_ns: at_ns + 1,
        changed_objects: Vec::new(),
        files: Default::default(),
        custody: ScopeCustody::System,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    }
}

/// H6 slice 3: one witness wave over an explicit coordinator and
/// identity, returning every native event.
fn h6_native_wave(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    identity: &mut ScriptedPidIdentity,
    domain: NativeDomainId,
    rows: Vec<(u64, u64, u32, u64)>,
    at_ns: u64,
) -> Vec<CallerEvent> {
    let rows = rows
        .into_iter()
        .map(|(ticket, exec, tgid, t0)| {
            WitnessRow::scripted(
                domain,
                ticket,
                exec,
                AttachObjectId::scripted(0),
                EndpointId(0),
                tgid,
                t0,
            )
        })
        .collect();
    let mut events = Vec::new();
    let receipt = coordinator.stage_native(
        NativeBatch::Witness(Box::new(h6_witness_batch(domain, rows, at_ns))),
        identity,
        at_ns + 2,
    );
    events.extend(receipt.events);
    let batch = DiscoveryBatch::scripted(domain, Vec::new(), at_ns + 10);
    let receipt = coordinator.stage_native(NativeBatch::Lifecycle(batch), identity, at_ns + 11);
    events.extend(receipt.events);
    let receipt = coordinator.stage_native(
        NativeBatch::Witness(Box::new(h6_witness_batch(domain, Vec::new(), at_ns + 20))),
        identity,
        at_ns + 22,
    );
    events.extend(receipt.events);
    coordinator.commit_batch(false).unwrap();
    events
}

fn h6_wave(
    conv: &mut ConversionScene,
    domain: NativeDomainId,
    rows: Vec<(u64, u64, u32, u64)>,
    at_ns: u64,
) -> Vec<CallerEvent> {
    let scene = &mut conv.scene;
    h6_native_wave(
        &mut scene.coordinator,
        &mut scene.identity,
        domain,
        rows,
        at_ns,
    )
}

/// H6 slice 3: map one more caller onto the scene's provider module, the
/// way `BindingScene::map` maps the first caller.
fn h6_map(conv: &mut ConversionScene, caller: CallerId, pid: u32, at_ns: u64) {
    let module = conv.scene.module.clone();
    let info = ModuleInfo {
        path: "/task3/provider.so".into(),
        key: module,
        double_loaded: false,
        build_id: None,
        identity_source: Some("task3".into()),
        admission: AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(1),
        admission_reasons: Vec::new(),
    };
    conv.scene
        .coordinator
        .registry_mut()
        .note_mapping(caller, pid, info, at_ns);
    conv.scene.coordinator.commit_batch(false).unwrap();
}

/// H6 slice 3: register one exact instance under an explicit caller
/// binding (the scene helper always uses the original caller).
fn h6_register(
    conv: &mut ConversionScene,
    caller: CallerId,
    coverage: &LaneCoverage,
    router: InstanceId,
    observed_ns: u64,
    boundary: Option<u64>,
) {
    let input = {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap();
        admit_registration_from_coverage(
            coverage,
            binding,
            conv.lane.subset(),
            router,
            observed_ns,
            boundary,
        )
        .expect("scripted coverage registers")
    };
    conv.scene.coordinator.registry_mut().note_instance(input);
}

/// H6 slice 3: feed one converted call under an explicit caller binding.
fn h6_feed(
    conv: &mut ConversionScene,
    caller: CallerId,
    evidence: CallEvidence,
    standing: CallStanding<'_>,
    barrier: Option<u64>,
) {
    let input = {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap();
        admit_call_from_evidence(evidence, binding, conv.lane.subset(), standing, barrier)
            .expect("scripted evidence converts")
    };
    conv.scene
        .coordinator
        .registry_mut()
        .observe_instance_semantic(input);
}

fn h6_successor_image(exec_id: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie: 7,
        exec_id,
    }
}

/// H6 slice 3 H3 control (slice-2 review minor 8): a failed exec mints no
/// S1 physical-gap cut. Failed execs emit no coordinator signal (the
/// producer hooks `sched_process_exec`, success-only), so the lane records
/// no gap, carries no barrier, and the in-flight operation still matches
/// its return. The successful twin proves this test can see a cut.
#[test]
fn automatic_exec_failed_exec_mints_no_h3_cut() {
    let mut conv = ConversionScene::new();
    let r0 = conv.ids[0];

    // An in-flight Init stages before the failed exec attempt.
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
        CallStanding::Current(&coverage),
        None,
    );

    // The failed exec: no transition, no lifecycle signal, only ordinary
    // service around it. A failed leader/nonleader exec produces no
    // successor, no cut and no rearm.
    conv.scene.drain(conv.detailed(), 1_100);
    conv.commit_with_lane();
    assert!(
        conv.lane.take_recorded_gaps().is_empty(),
        "a failed exec mints no physical-gap cut"
    );
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        None,
        "a failed exec carries no timeline boundary"
    );

    // The original in-flight return still matches and the pair completes
    // cleanly, with no loss disclosed.
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(120)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // Successful twin: genuine uncertainty mints exactly one cut, and the
    // boundary fences a late call. This leg proves the control above is
    // not vacuous: the same scene mints and fences when proof requires it.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(9);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "genuine uncertainty mints exactly one cut"
    );
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        Some(9),
        "the cut carries its timeline boundary"
    );
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(610)),
        CallStanding::Current(&coverage),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 1, true, 1, 1),
        "the cut fence keeps the late call historical-only"
    );
    // No standing cut repeats: an empty commit mints nothing.
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
}
