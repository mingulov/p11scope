
#[test]
fn native_semantic_adjudicator_stages_genuine_unscanned() {
    let mut conv = ConversionScene::new();
    let pid = std::process::id();
    let detailed = conv.detailed();
    let image = conv.image;
    let mid = conv
        .scene
        .coordinator
        .registry()
        .module_id_for(&conv.scene.module.clone())
        .unwrap();
    let mapping = |conv: &ConversionScene| {
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping
    };

    // Control: with no marker the adjudicator stages nothing.
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.commit();
    assert_eq!(mapping(&conv), MappingState::Mapped);

    // A live marker in an incomplete publication stages the genuine
    // uncertainty itself: the edge demotes with its reason.
    conv.scene
        .coordinator
        .reference_stage_adjudication(conv.caller, pid);
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.commit();
    assert_eq!(
        mapping(&conv),
        MappingState::Uncertain,
        "the genuine arm demotes the unscanned member"
    );
    assert_eq!(
        conv.scene
            .coordinator
            .registry()
            .edge(conv.caller, mid)
            .unwrap()
            .mapping_reason
            .as_deref(),
        Some("member was not scanned this pass; the mapping is neither confirmed nor refuted")
    );

    // The same arm stages the tail too: adjudicating twice still mints
    // exactly one gap (markers drain; the tail never duplicates).
    conv.scene
        .coordinator
        .reference_stage_adjudication(conv.caller, pid);
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.scene
        .coordinator
        .adjudicate_provisional_unscanned(false);
    conv.scene
        .coordinator
        .reference_prove_image(detailed, image);
    conv.lane.script_cut_barrier(2);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "the adjudicated tail mints exactly one gap"
    );
}

#[test]
fn native_semantic_finalize_invalidation_covers_domain_reasons() {
    // Each positioned domain scope stages one domain loss with its own
    // reason and retires nothing: no fake retirement, no silent revival.
    let scopes: Vec<(InvalidationScope, Vec<InstanceReason>, Vec<InstanceReason>)> = vec![
        (
            InvalidationScope::CoverageFailed,
            vec![InstanceReason::SemanticLoss],
            vec![
                InstanceReason::CaptureStopped,
                InstanceReason::TaskRetired,
                InstanceReason::AuthorityExhausted,
            ],
        ),
        (
            InvalidationScope::AuthorityExhausted,
            vec![InstanceReason::AuthorityExhausted],
            vec![InstanceReason::SemanticLoss],
        ),
        (
            InvalidationScope::Stopped,
            vec![InstanceReason::SemanticLoss, InstanceReason::CaptureStopped],
            vec![
                InstanceReason::TaskRetired,
                InstanceReason::AuthorityExhausted,
            ],
        ),
        (
            InvalidationScope::FaultEra,
            vec![InstanceReason::SemanticLoss],
            vec![
                InstanceReason::CaptureStopped,
                InstanceReason::TaskRetired,
                InstanceReason::AuthorityExhausted,
            ],
        ),
    ];
    for (scope, present, absent) in scopes {
        let name = match scope {
            InvalidationScope::CoverageFailed => "coverage_failed",
            InvalidationScope::AuthorityExhausted => "authority_exhausted",
            InvalidationScope::Stopped => "stopped",
            InvalidationScope::FaultEra => "fault_era",
            _ => unreachable!("domain-scope legs only"),
        };
        let mut conv = ConversionScene::new();
        let r0 = conv.ids[0];
        let coverage = conv.coverage(vec![r0]);
        conv.register(&coverage, r0, 100, None);
        conv.commit();
        let (losses, retirements) =
            finalize_invalidation(&scope, Some(5), conv.detailed(), None, &[]).unwrap();
        assert!(retirements.is_empty(), "{name} never retires");
        assert_eq!(losses.len(), 1, "{name} stages one domain loss");
        for loss in losses {
            conv.scene
                .coordinator
                .registry_mut()
                .note_instance_semantic_loss(loss);
        }
        conv.commit();
        let reasons = conv.edge_reasons(0);
        for reason in &present {
            assert!(
                reasons.contains(reason),
                "{name} discloses {reason:?}, got {reasons:?}"
            );
        }
        for reason in &absent {
            assert!(
                !reasons.contains(reason),
                "{name} discloses no {reason:?}, got {reasons:?}"
            );
        }
        assert_eq!(
            conv.instance_states(),
            vec![InstanceLifecycle::Uncertain],
            "{name} ends the operation unknown"
        );
    }
}

/// Map one more provider module for the same caller, so partition-scope
/// legs can tell module-narrow losses from image-wide ones.
fn map_sibling_module(conv: &mut ConversionScene, key: &ModuleKey, path: &str, at_ns: u64) {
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
    conv.scene.coordinator.registry_mut().note_mapping(
        conv.caller,
        std::process::id(),
        info,
        at_ns,
    );
    conv.scene.coordinator.commit_batch(false).unwrap();
}

#[test]
fn native_semantic_finalize_invalidation_narrows_partition_scopes() {
    let other = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 778), None);

    // File invalidation with a position narrows to the bound module:
    // only that module's edge fences, the sibling module stays clean.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    map_sibling_module(&mut conv, &other, "/task3/other.so", 70);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    // This leg tests the H2 scoped consumer, not provider association:
    // the sibling is a reference registration and supplies no H3 proof.
    let input = instance::registration(
        instance::key(conv.detailed(), conv.image, r1, other.clone()),
        conv.caller,
        100,
        None,
    );
    conv.scene.coordinator.registry_mut().note_instance(input);
    conv.commit();
    let (losses, retirements) = {
        let binding = conv.binding();
        finalize_invalidation(
            &InvalidationScope::File {
                image: conv.image,
                file_slot: 0,
            },
            Some(5),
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
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, false],
        "module narrowing fences only the bound module"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Observed]
    );

    // Without a binding the same file scope widens to the image: both
    // modules fence.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    map_sibling_module(&mut conv, &other, "/task3/other.so", 70);
    let coverage = conv.coverage(vec![r0]);
    conv.register(&coverage, r0, 100, None);
    let input = instance::registration(
        instance::key(conv.detailed(), conv.image, r1, other.clone()),
        conv.caller,
        100,
        None,
    );
    conv.scene.coordinator.registry_mut().note_instance(input);
    conv.commit();
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::File {
            image: conv.image,
            file_slot: 0,
        },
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
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, true],
        "imageless file scope fences the whole image"
    );
    assert_eq!(
        conv.instance_states(),
        vec![InstanceLifecycle::Uncertain, InstanceLifecycle::Uncertain]
    );

    // A superseded partition without fresh proof is exact loss per id,
    // never retirement: listed ids fence, the sibling stays clean.
    let mut conv = ConversionScene::new();
    let (p0, p1, s0) = (conv.ids[0], conv.ids[1], conv.ids[2]);
    let coverage = conv.coverage(vec![p0, p1, s0]);
    conv.register(&coverage, p0, 100, None);
    conv.register(&coverage, p1, 100, None);
    conv.register(&coverage, s0, 100, None);
    conv.commit();
    let (losses, retirements) = {
        let binding = conv.binding();
        finalize_invalidation(
            &InvalidationScope::InstancesRetired {
                image: conv.image,
                file_slot: 0,
                ids: vec![p0, p1],
            },
            Some(7),
            conv.detailed(),
            Some(binding),
            &[],
        )
        .unwrap()
    };
    assert!(retirements.is_empty(), "no fresh proof retires nothing");
    assert_eq!(losses.len(), 2, "one exact loss per superseded id");
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, true, false],
        "exact loss spares the sibling"
    );
    assert_eq!(
        conv.instance_states(),
        vec![
            InstanceLifecycle::Uncertain,
            InstanceLifecycle::Uncertain,
            InstanceLifecycle::Observed
        ]
    );

    // Without a binding even a fresh partition cannot retire: the
    // fallback is one wide image loss, never exact retirement.
    let mut conv = ConversionScene::new();
    let (r0, r1) = (conv.ids[0], conv.ids[1]);
    let coverage = conv.coverage(vec![r0, r1]);
    conv.register(&coverage, r0, 100, None);
    conv.register(&coverage, r1, 100, None);
    conv.commit();
    let fresh = conv.coverage(vec![conv.ids[9]]);
    let (losses, retirements) = finalize_invalidation(
        &InvalidationScope::InstancesRetired {
            image: conv.image,
            file_slot: 0,
            ids: vec![r0],
        },
        Some(7),
        conv.detailed(),
        None,
        std::slice::from_ref(&fresh),
    )
    .unwrap();
    assert!(
        retirements.is_empty(),
        "no binding mints no exact retirement"
    );
    assert_eq!(losses.len(), 1, "the fallback is one image loss");
    for loss in losses {
        conv.scene
            .coordinator
            .registry_mut()
            .note_instance_semantic_loss(loss);
    }
    conv.commit();
    assert_eq!(
        conv.edge_rows().iter().map(|row| row.2).collect::<Vec<_>>(),
        vec![true, true],
        "the image fallback is deliberately wide"
    );
}

#[test]
fn native_semantic_convert_refuses_unbound_module_and_foreign_coverage() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let subset = conv.lane.subset();
    let binding = conv.binding();
    let good = conv.evidence(1, r0, conv.init_slot, conv.init_event(110));

    // A binding without an identified module refuses before any
    // descriptor work: production proof never accepts such bindings,
    // so conversion must not either.
    let unidentified = SemanticCallerBinding::scripted(
        conv.caller,
        ModuleKey::Unidentified {
            path: "/task3/unknown.so".into(),
        },
        conv.detailed(),
        conv.image,
        conv.binding().pin(),
    );
    assert_eq!(
        refusal(admit_call_from_evidence(
            good,
            &unidentified,
            subset,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Module)
    );

    // A coverage from another domain proves nothing here.
    let foreign = NativeDomainId::mint();
    let foreign_coverage =
        LaneCoverage::scripted(foreign, conv.image, conv.endpoint(conv.init_slot), vec![r0]);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&foreign_coverage),
            None
        )),
        Err(ConversionRefusal::Coverage)
    );
}

/// The attested plan with one scripted init-slot shape: descriptor
/// degradations `prepare` never admits, for the defense-in-depth arms.
fn subset_with_init_shape(
    conv: &ConversionScene,
    shape: impl FnOnce(&mut crate::plan::Slot),
) -> AttestedSubset {
    let lane_subset = conv.lane.subset();
    let mut plan = lane_subset.plan().clone();
    let slot = plan
        .slots
        .iter_mut()
        .find(|slot| slot.index == conv.init_slot)
        .expect("attested init slot");
    shape(slot);
    AttestedSubset::scripted(
        plan,
        lane_subset.pins().clone(),
        lane_subset.required().clone(),
    )
}

#[test]
fn native_semantic_convert_refuses_unauthorized_descriptor_shapes() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let binding = conv.binding();

    // Control: the unmodified attested plan converts.
    let proven = subset_with_init_shape(&conv, |_| {});
    assert!(
        admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &proven,
            CallStanding::Current(&coverage),
            None
        )
        .is_ok()
    );

    // Each degraded shape refuses through the slot arm.
    let unauthorized = subset_with_init_shape(&conv, |slot| slot.semantic_authorized = false);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &unauthorized,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "an unauthorized descriptor refuses"
    );
    let aliased = subset_with_init_shape(&conv, |slot| slot.aliased = true);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &aliased,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "an aliased descriptor refuses"
    );
    let ambiguous = subset_with_init_shape(&conv, |slot| slot.semantic_ambiguous = true);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &ambiguous,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "an ambiguous descriptor refuses"
    );
    let nameless = subset_with_init_shape(&conv, |slot| slot.names.clear());
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &nameless,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "a nameless descriptor refuses"
    );
    let count_only =
        subset_with_init_shape(&conv, |slot| slot.semantics = SlotSemantics::COUNT_ONLY);
    assert_eq!(
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            &count_only,
            CallStanding::Current(&coverage),
            None
        )),
        Err(ConversionRefusal::Slot),
        "a count-only descriptor refuses"
    );
}

/// A canonical count-only setup call (its own descriptor COUNT_ONLY,
/// one attested unambiguous name the journal proves irrelevant to
/// object proof) refuses with the dedicated disposed class: the same
/// public `slot` code, but H3 disposes its position. Every degraded
/// shape of the same slot, and a count-only shape of a modeled name,
/// keeps the ordinary `Slot` loss refusal.
#[test]
fn native_semantic_convert_count_only_setup_call_is_disposed_not_lost() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let coverage = conv.coverage(vec![r0]);
    let binding = conv.binding();
    let setup = |slot: &mut crate::plan::Slot| {
        slot.names = vec!["C_GetFunctionList".to_string()];
        slot.semantics = SlotSemantics::COUNT_ONLY;
    };
    let convert = |subset: &AttestedSubset| {
        refusal(admit_call_from_evidence(
            conv.evidence(1, r0, conv.init_slot, conv.init_event(110)),
            binding,
            subset,
            CallStanding::Current(&coverage),
            None,
        ))
    };
    let disposed = subset_with_init_shape(&conv, setup);
    assert_eq!(
        convert(&disposed),
        Err(ConversionRefusal::CountOnlyIrrelevant),
        "a canonical count-only setup call is disposed"
    );
    assert!(ConversionRefusal::CountOnlyIrrelevant.disposes_h3_position());
    assert_eq!(ConversionRefusal::CountOnlyIrrelevant.code(), "slot");
    for (label, shape) in [
        (
            "unauthorized",
            (|slot: &mut crate::plan::Slot| slot.semantic_authorized = false)
                as fn(&mut crate::plan::Slot),
        ),
        ("aliased", |slot| slot.aliased = true),
        ("ambiguous", |slot| slot.semantic_ambiguous = true),
        ("two names", |slot| {
            slot.names.push("C_GetInfo".to_string());
        }),
    ] {
        let degraded = subset_with_init_shape(&conv, |slot| {
            setup(slot);
            shape(slot);
        });
        assert_eq!(
            convert(&degraded),
            Err(ConversionRefusal::Slot),
            "a {label} count-only slot stays a loss refusal"
        );
    }
    let modeled = subset_with_init_shape(&conv, |slot| slot.semantics = SlotSemantics::COUNT_ONLY);
    assert_eq!(
        convert(&modeled),
        Err(ConversionRefusal::Slot),
        "a count-only shape of a modeled name stays a loss refusal"
    );
    for loss in [
        ConversionRefusal::Domain,
        ConversionRefusal::Custody,
        ConversionRefusal::Slot,
        ConversionRefusal::Coverage,
        ConversionRefusal::Position,
        ConversionRefusal::Module,
    ] {
        assert!(!loss.disposes_h3_position(), "{loss:?} stays loss");
    }
}

#[test]
fn native_semantic_register_refuses_domain_and_custody_mismatch() {
    let conv = ConversionScene::new();
    let r0 = conv.ids[0];
    let binding = conv.binding();

    // A foreign domain's coverage never registers here.
    let foreign = NativeDomainId::mint();
    let foreign_coverage =
        LaneCoverage::scripted(foreign, conv.image, conv.endpoint(conv.init_slot), vec![r0]);
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &foreign_coverage,
            binding,
            conv.lane.subset(),
            r0,
            100,
            None
        )),
        Err(ConversionRefusal::Domain)
    );

    // A superseded exec proves nothing for this binding either.
    let stale = LaneCoverage::scripted(
        conv.detailed(),
        ImageIdentity {
            task_cookie: 7,
            exec_id: 99,
        },
        conv.endpoint(conv.init_slot),
        vec![r0],
    );
    assert_eq!(
        refusal(admit_registration_from_coverage(
            &stale,
            binding,
            conv.lane.subset(),
            r0,
            100,
            None
        )),
        Err(ConversionRefusal::Custody)
    );
}

#[test]
fn native_semantic_binding_refuses_domain_conflict() {
    set_sight(1_005);
    let mut scene = BindingScene::new();
    let pid = std::process::id();
    let module = scene.module.clone();
    let (detailed, inventory) = (scene.detailed, scene.inventory);
    let caller = scene.admit(pid, 50);
    scene.map(caller, pid, 60);
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };
    scene.answer(pid, detailed, 7);
    scene.bind_image(detailed, vec![(7, 1, pid, 100)], 1_000);
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));

    // The same caller under a second domain refuses: one binding per
    // caller mirrors H0's per-cookie association.
    assert_eq!(
        scene.bind(caller, &module, inventory, image),
        Err(SemanticBindingRefusal::DomainConflict)
    );
    assert_eq!(
        scene
            .coordinator
            .semantic_bindings()
            .get(caller)
            .unwrap()
            .domain(),
        detailed,
        "the refused rebind keeps the original domain"
    );
    assert_eq!(scene.bind(caller, &module, detailed, image), Ok(()));
}

/// A scripted [`CommittingDrainBackend`]: the same production drain
/// phases the live lane runs, driven without a Session. Committed
/// drained batches carry ascending `observed_ns` markers; the Finish
/// batch carries `u64::MAX`, so batch order is observable without
/// forging H0 outcomes.
struct ScriptedStopIo {
    domain: crate::attach::capture::NativeDomainId,
    gated: std::cell::Cell<bool>,
    quiesce_after: usize,
    services: usize,
    quiesce_failures: usize,
    positions: [(usize, usize); 2],
    advance_per_service: [(usize, usize); 2],
    fail_positions: bool,
    position_reads: usize,
    drain_markers: Vec<u64>,
    committed: Vec<u64>,
    events_drain: LaneDrainOutcome,
    discovery_drain: LaneDrainOutcome,
    events_stops: Vec<usize>,
    discovery_stops: Vec<usize>,
    finish_calls: usize,
    next_marker: u64,
}

impl ScriptedStopIo {
    fn new(domain: crate::attach::capture::NativeDomainId) -> Self {
        Self {
            domain,
            gated: std::cell::Cell::new(false),
            quiesce_after: 0,
            services: 0,
            quiesce_failures: 0,
            positions: [(0, 0), (0, 0)],
            advance_per_service: [(0, 0), (0, 0)],
            fail_positions: false,
            position_reads: 0,
            drain_markers: Vec::new(),
            committed: Vec::new(),
            events_drain: LaneDrainOutcome::default(),
            discovery_drain: LaneDrainOutcome::default(),
            events_stops: Vec::new(),
            discovery_stops: Vec::new(),
            finish_calls: 0,
            next_marker: 1,
        }
    }

    fn batch(&mut self, marker: u64) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(self.domain, Vec::new(), marker)
    }

    fn finish_batch(&mut self) -> crate::inventory_semantics::SemanticBatch {
        self.finish_calls += 1;
        self.batch(u64::MAX)
    }
}

impl crate::inventory_semantics::CommittingDrainBackend for ScriptedStopIo {
    fn request_stop(&mut self) {
        self.gated.set(true);
    }

    fn quiescent(&mut self) -> bool {
        self.services >= self.quiesce_after
    }

    fn has_pending_evidence(&mut self) -> bool {
        false
    }

    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal> {
        self.services += 1;
        self.positions[0].0 = self.positions[0]
            .0
            .saturating_add(self.advance_per_service[0].0)
            .min(self.positions[0].1 + self.advance_per_service[0].1);
        self.positions[1].0 = self.positions[1]
            .0
            .saturating_add(self.advance_per_service[1].0)
            .min(self.positions[1].1 + self.advance_per_service[1].1);
        if self.services <= self.quiesce_failures {
            return Err(SemanticRefusal::Unavailable);
        }
        if self.drain_markers.is_empty() {
            return Ok(false);
        }
        let marker = self.drain_markers.remove(0);
        self.next_marker = self.next_marker.max(marker + 1);
        let observed = self.batch(marker).observed_ns();
        self.committed.push(observed);
        Ok(true)
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        self.position_reads += 1;
        if self.fail_positions {
            return None;
        }
        Some(self.positions)
    }

    fn drain_events_to(&mut self, stop: usize, _quantum: usize) -> LaneDrainOutcome {
        self.events_stops.push(stop);
        self.events_drain
    }

    fn drain_discovery_to(&mut self, stop: usize, _quantum: usize) -> LaneDrainOutcome {
        self.discovery_stops.push(stop);
        self.discovery_drain
    }
}
