use crate::discovery::caller_registry::{
    AdmissionState, ImageAuthority, ModuleInfo, OsProcessSource, RegistryLimits,
};
use crate::discovery::hooks::HookRegistry;
use crate::discovery::instances::{
    CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route, RouterLimits,
    StableObservation,
};
use crate::inventory_semantics::{AttestedSemanticLane, LaneCoverage, SemanticBatch};
use crate::semantic_capture::{Endpoint, RoutedCall, TickOutcome, TickReport};
use p11scope_ebpf_common::instance::STAMP_VALID;
use p11scope_ebpf_common::{Event, InstanceStamp, capture};
use p11scope_manifest::identity::{inspect_file, mapping_file_key};
use scopekit_heldfile::open_object;
use p11scope_manifest::manifest::*;

struct HistoryFixture {
    dir: tempfile::TempDir,
    manifest: Manifest,
    pins: PinnedObjects,
}

impl HistoryFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = open_object(&path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let start = inspected
            .executable_ranges
            .iter()
            .find(|(a, b)| b - a > 2)
            .unwrap()
            .0;
        let offsets = [start, start + 1];
        let functions =
            match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = match field.name {
                            "C_SignInit" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[0],
                            },
                            "C_Sign" => Resolution::Resolved {
                                object: 0,
                                file_offset: offsets[1],
                            },
                            _ => Resolution::NullPointer,
                        };
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("2.40 is a full standard table"),
            };
        let path = path.to_str().unwrap().to_string();
        let manifest = Manifest {
            schema: SCHEMA.into(),
            module_path: path.clone(),
            objects: vec![ObjectRecord {
                id: 0,
                path: path.clone(),
                identity: inspected.identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            }],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions,
            }],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: Default::default(),
            getters: Vec::new(),
        };
        assert!(crate::manifest_input::validate_structure(&manifest).is_empty());
        let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
        assert!(pinning.stale.is_empty());
        assert_eq!(pinning.pins.pinned().count(), 1);
        Self {
            dir,
            manifest,
            pins: pinning.pins,
        }
    }

    fn subset(&self) -> AttestedSubset {
        let path = self.dir.path().join("operator-input.json");
        std::fs::write(&path, serde_json::to_vec(&self.manifest).unwrap()).unwrap();
        let mut engine = engine_for_test(Vec::new(), Vec::new(), self.pins.clone());
        let prepared = prepare_attested_subset(&mut engine, &[path]);
        let subset = prepared.subset.expect("nonempty validated operator subset");
        assert_eq!(subset.plan().slots.len(), 2);
        subset
    }
}

/// A structurally valid 512-object manifest over 512 distinct real
/// files (same bytes, distinct inodes): the object-cap twin's input.
fn wide_manifest(dir: &std::path::Path) -> Manifest {
    let base = dir.join("obj-000.so");
    std::fs::copy("/bin/true", &base).unwrap();
    let file = open_object(&base).unwrap();
    let inspected = inspect_file(&file).unwrap();
    let mut objects = Vec::new();
    let mut provenance = Vec::new();
    for i in 0..512u32 {
        let path = dir.join(format!("obj-{i:03}.so"));
        if i > 0 {
            std::fs::copy(&base, &path).unwrap();
        }
        let spelling = path.to_str().unwrap().to_string();
        let open = open_object(&path).unwrap();
        let key = mapping_file_key(&open).unwrap();
        objects.push(ObjectRecord {
            id: i,
            path: spelling.clone(),
            identity: inspected.identity.clone(),
        });
        provenance.push(ProvenanceObject {
            path: spelling,
            device_major: key.device_major,
            device_minor: key.device_minor,
            inode: key.inode,
            identity: inspected.identity.clone(),
        });
    }
    Manifest {
        schema: SCHEMA.into(),
        module_path: objects[0].path.clone(),
        objects,
        provenance_objects: provenance,
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions: vec![FunctionRecord {
                name: "C_Initialize".into(),
                resolution: Resolution::NullPointer,
            }],
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: Default::default(),
        getters: Vec::new(),
    }
}

#[test]
fn semantic_manifest_pinning_charges_retained_prearm_objects() {
    // Packet 6.13 round-3 (re-audit finding 3, N+1 with both input
    // classes): one real retained pre-arm pin plus a 512-object
    // manifest exceeds the shared 512-object budget — the semantic
    // reader refuses at pinning, before opening anything.
    let dir = tempfile::tempdir().unwrap();
    let prearm_path = dir.path().join("prearm-real.so");
    std::fs::copy("/bin/true", &prearm_path).unwrap();
    let prearm = crate::discovery::identity::pin_prearm_objects_in_views_with_budget(
        std::slice::from_ref(&prearm_path),
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("one real pre-arm pin");
    let prior_objects = prearm.pins.pinned().count();
    let prior_bytes = prearm.pins.pinned_object_bytes();
    assert_eq!(prior_objects, 1);

    let wide_dir = tempfile::tempdir().unwrap();
    let manifest = wide_manifest(wide_dir.path());
    assert_eq!(manifest.objects.len(), 512);
    assert!(
        crate::manifest_input::validate_structure(&manifest).is_empty(),
        "the N+1 manifest is structurally valid, so only the budget can refuse it"
    );
    let input = wide_dir.path().join("operator-input.json");
    std::fs::write(&input, serde_json::to_vec(&manifest).unwrap()).unwrap();
    // The engine pins the first object independently, mirroring how
    // `subset` attests: pinning success must be reachable, so only
    // the budget refusal distinguishes the charged run.
    let first = crate::discovery::identity::pin_manifest_objects_deferred(&Manifest {
        objects: manifest.objects[..1].to_vec(),
        provenance_objects: manifest.provenance_objects[..1].to_vec(),
        ..manifest.clone()
    })
    .expect("the first wide object pins alone");
    let mut engine = engine_for_test(Vec::new(), Vec::new(), first.pins);
    let mut charged = SemanticInputs::new(vec![input]);
    charged.set_prearm_prior(prior_objects, prior_bytes);
    let refused = charged.prepare(&mut engine);
    assert_eq!(
        refused.refusals,
        vec![SemanticRefusal::ManifestInput],
        "1 retained + 512 manifest objects exceed the shared cap"
    );
    // Control: a small manifest with the same retained usage attests —
    // the charge refuses only the over-budget input.
    let small = HistoryFixture::new();
    let small_input = small.dir.path().join("operator-input.json");
    std::fs::write(&small_input, serde_json::to_vec(&small.manifest).unwrap()).unwrap();
    let mut small_engine = engine_for_test(Vec::new(), Vec::new(), small.pins.clone());
    let mut charged_small = SemanticInputs::new(vec![small_input]);
    charged_small.set_prearm_prior(prior_objects, prior_bytes);
    let accepted = charged_small.prepare(&mut small_engine);
    assert!(
        !accepted.refusals.contains(&SemanticRefusal::ManifestInput),
        "a small manifest with retained usage still pins"
    );
    assert!(
        accepted.subset.is_some(),
        "the charged small manifest attests like any other operator input"
    );
}

#[test]
fn selected_conversion_envelope_keeps_original_files_and_exact_closure() {
    let fixture = HistoryFixture::new();
    let attached = fixture.subset();
    let mut converted = fixture.subset();
    assert!(
        attached.same_retained_envelope(&converted),
        "fresh actual mints share the original retained files"
    );
    converted.plan.slots[0].file_offset += 1;
    assert!(
        !attached.same_retained_envelope(&converted),
        "a changed endpoint closure is refused"
    );
    let mut converted = fixture.subset();
    converted.required.values_mut().next().unwrap().clear();
    assert!(
        !attached.same_retained_envelope(&converted),
        "missing authorized slots are refused"
    );

    let path = fixture.dir.path().join("operator-input.json");
    let independent =
        crate::discovery::identity::pin_manifest_objects_deferred(&fixture.manifest).unwrap();
    let mut engine = engine_for_test(Vec::new(), Vec::new(), independent.pins);
    let independent = prepare_attested_subset(&mut engine, &[path])
        .subset
        .unwrap();
    assert_eq!(
        attached.plan, independent.plan,
        "same physical file and exact plan are insufficient alone"
    );
    assert_eq!(attached.required, independent.required);
    assert!(
        !attached.same_retained_envelope(&independent),
        "independent opening cannot substitute for original file Arc custody"
    );
}

fn router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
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

#[test]
fn receiptless_joined_call_admits_as_history() {
    receiptless_joined_case(None, Notice::Running, false);
}

#[test]
fn pending_leader_exit_refuses_receiptless_semantic_history() {
    receiptless_joined_case(Some(100), Notice::Running, false);
}

#[test]
fn pending_leader_exit_refuses_already_prepared_admission() {
    receiptless_joined_case(Some(100), Notice::Running, true);
}

/// The exit is noticed between preparing and staging, but it came after the
/// call: the call is still its caller's.
#[test]
fn pending_leader_exit_keeps_the_calls_made_before_it() {
    receiptless_joined_case(Some(120), Notice::Running, false);
    receiptless_joined_case(Some(120), Notice::Running, true);
}

/// The capture stops before the exit is settled. That changes nothing about
/// the calls: those before the exit are kept, those after it are refused.
#[test]
fn a_stop_with_an_unsettled_leader_exit_keeps_the_calls_made_before_it() {
    for notice in [Notice::ThenStopped, Notice::AfterStop] {
        for already_prepared in [false, true] {
            receiptless_joined_case(Some(120), notice, already_prepared);
            receiptless_joined_case(Some(100), notice, already_prepared);
        }
    }
}

/// When the leader exit is noticed.
#[derive(Clone, Copy)]
enum Notice {
    Running,
    ThenStopped,
    AfterStop,
}

/// The call returned at 110; its caller's leader exits at `exit_ns`.
fn receiptless_joined_case(exit_ns: Option<u64>, notice: Notice, already_prepared: bool) {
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
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let fixture = HistoryFixture::new();
    let pin = fixture.pins.pinned().next().unwrap();
    let module = ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/task3/provider.so".into(),
            key: module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("task3".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        60,
    );
    coordinator.commit_batch(false).unwrap();
    let mut lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .expect("shell lane starts");
    let detailed = lane.domain();
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 1,
    };
    // The journal follows this process and another one.
    let journal = coordinator.joint_capture.adapter_mut();
    journal.begin_history_for_test((7, 1));
    journal.begin_history_for_test((41, 1));
    coordinator
        .semantic_bindings_mut()
        .insert(SemanticCallerBinding::scripted(
            caller,
            module.clone(),
            detailed,
            image,
            Arc::new(PidPin::test_proc_only(pid)),
        ))
        .unwrap();
    let init_slot = lane
        .subset()
        .plan()
        .slots
        .iter()
        .find(|slot| slot.names.len() == 1 && slot.names[0] == "C_SignInit")
        .unwrap()
        .index;
    let slot = lane
        .subset()
        .plan()
        .slots
        .iter()
        .find(|slot| slot.index == init_slot)
        .unwrap();
    let endpoint = Endpoint {
        object: slot.object,
        file_slot: 0,
        offset: slot.file_offset,
    };
    let r0 = router_ids(detailed, 1)[0];
    // The instance registers through proven coverage first; the later
    // call arrives Joined but receiptless (cached, quiet provider).
    let coverage = LaneCoverage::scripted(detailed, image, endpoint, vec![r0]);
    let input = {
        let binding = coordinator.semantic_bindings().get(caller).unwrap();
        admit_registration_from_coverage(&coverage, binding, lane.subset(), r0, 100, None)
            .expect("scripted coverage registers")
    };
    coordinator.registry_mut().note_instance(input);
    coordinator.commit_batch(false).unwrap();
    let stamp = InstanceStamp {
        epoch: 1,
        file_slot_plus1: 1,
        flags: STAMP_VALID,
        ..InstanceStamp::default()
    };
    let routed = RoutedCall::scripted(
        detailed,
        crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                Event {
                    slot: init_slot,
                    session: 7,
                    mechanism: 0x000d,
                    capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
                    rv: 0,
                    ts_ns: 110,
                    image,
                    ..Default::default()
                },
                stamp,
                0x2200,
            ),
            object: None,
        },
        Route::Joined(r0),
        Some(endpoint),
        Some(1),
    );
    let batch = SemanticBatch::from_tick_report(
        detailed,
        TickReport::scripted(vec![TickOutcome::Call(routed)], Vec::new()),
        Vec::new(),
        130,
    )
    .unwrap();
    coordinator.stage_semantic_batch(batch);
    if already_prepared {
        coordinator
            .prepare_staged_semantic_batch(&mut lane, None)
            .unwrap();
    }
    if let Some(exit_ns) = exit_ns {
        if matches!(notice, Notice::AfterStop) {
            coordinator.stop();
            coordinator.adjudicate_stopped_leader_exit(
                caller,
                pid,
                exit_ns,
                detailed,
                &mut crate::process::leader_exit::LeaderExitReadBudget::for_test(0),
            );
        } else {
            coordinator.defer_leader_exit(caller, pid, exit_ns, detailed);
        }
        if matches!(notice, Notice::ThenStopped) {
            coordinator.stop();
        }
        assert!(coordinator.adapter().leader_exit_pending(caller));
    }
    if already_prepared {
        coordinator.dispose_prepared_claims_s1();
        while coordinator.stage_next_prepared_admission(false, true) {}
        assert!(coordinator.finish_prepared_semantic_batch(&lane));
    }
    coordinator
        .commit_batch_with_semantics(false, Some(&mut lane))
        .unwrap();
    if exit_ns.is_some_and(|exit| exit <= 110) {
        let refused: u64 = coordinator
            .registry()
            .gaps()
            .iter()
            .zip(coordinator.registry().gap_repeats())
            .filter(|(gap, _)| {
                gap.caller == Some(caller)
                    && gap.subject == "semantic input refused"
                    && gap.reason == "custody"
            })
            .map(|(_, count)| *count)
            .sum();
        let api: u64 = coordinator
            .registry()
            .instance_semantic_edges()
            .map(|row| row.api_returns.unwrap_or(0))
            .sum();
        let historical: u64 = coordinator
            .registry()
            .instance_semantic_edges()
            .map(|row| row.historical_only_returns)
            .sum();
        assert_eq!(
            (api, historical, refused),
            (0, 0, 1),
            "the one raw joined call is conserved as custody refusal, with no semantic positive"
        );
        // Its keys end there. The other process has no part in it.
        let ending = coordinator.joint_capture.adapter().ending_histories_for_test();
        assert_eq!(ending, [7]);
        let evidence = coordinator.take_h3_disposition();
        use crate::semantics_objects::journal::H3DispositionEvidence;
        assert!(
            matches!(
                evidence,
                H3DispositionEvidence::Clean {
                    staged_max: 1,
                    pending_floor: None
                }
            ),
            "{evidence:?}"
        );
        return;
    }
    let ending = coordinator.joint_capture.adapter().ending_histories_for_test();
    assert_eq!(ending, [0; 0], "no call was lost");
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    assert!(
        !gaps.contains(&("semantic input refused".into(), "coverage".into())),
        "receiptless Joined is history, not a coverage refusal: {gaps:?}"
    );
    let rows: Vec<_> = coordinator
        .registry()
        .instance_semantic_edges()
        .map(|row| {
            (
                row.api_returns,
                row.historical_only_returns,
                row.lossy,
                row.semantics.as_ref().map(|s| s.started()).unwrap_or(0),
                row.semantics.as_ref().map(|s| s.completed()).unwrap_or(0),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![(Some(1), 1, true, 0, 0)],
        "the receiptless call counts history-only without starting a machine"
    );
    let reasons: Vec<InstanceReason> = coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap()
        .reasons
        .iter()
        .copied()
        .collect();
    assert!(
        reasons.contains(&InstanceReason::SemanticLoss),
        "history-only admission discloses its reason: {reasons:?}"
    );
}

/// A staged registration refusal marks the caller refused and
/// still discloses through the audited path; an admission marks
/// nothing.
#[test]
fn staged_registration_refusal_marks_the_caller_refused() {
    use crate::discovery::caller_registry::instance_input::{
        AdmittedInstance, ConversionRefusal, InstanceKey,
    };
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
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let domain = NativeDomainId::mint();
    let key = InstanceKey::scripted(
        domain,
        ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        },
        InstanceId::from_raw(11),
        ModuleKey::physical(7, 7, 777, None, "/staged/provider.so"),
    );
    coordinator.apply_staged_registration(caller, Ok(AdmittedInstance::scripted(key, caller)));
    assert!(
        !coordinator.registry().registration_refused(caller),
        "an admitted registration marks nothing"
    );
    coordinator.apply_staged_registration(caller, Err(ConversionRefusal::Custody));
    assert!(
        coordinator.registry().registration_refused(caller),
        "a refused registration marks its caller"
    );
    coordinator.commit_batch(false).unwrap();
    assert!(
        coordinator.registry().gaps().iter().any(|gap| {
            gap.caller == Some(caller)
                && gap.subject == "semantic input refused"
                && gap.reason == "custody"
        }),
        "the refusal still discloses through the audited path"
    );
}

fn drop_test_lanes() -> (
    InventoryCoordinator<OsProcessSource>,
    AttestedSemanticLane,
    NativeDomainId,
) {
    let pid = std::process::id();
    let coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let fixture = HistoryFixture::new();
    let lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .expect("shell lane starts");
    let domain = lane.domain();
    (coordinator, lane, domain)
}

fn drop_test_batch(domain: NativeDomainId, routes: Vec<Route>) -> SemanticBatch {
    let outcomes = routes
        .into_iter()
        .enumerate()
        .map(|(n, route)| {
            let stamp = InstanceStamp::default();
            TickOutcome::Call(RoutedCall::scripted(
                domain,
                crate::events::DecodedEventRecord {
                    joint_resource: None,
                    base: crate::semantic_capture::event_record_with_routing(
                        Event::default(),
                        stamp,
                        0x2200,
                    ),
                    object: None,
                },
                route,
                None,
                Some(n as u64 + 1),
            ))
        })
        .collect();
    SemanticBatch::from_tick_report(
        domain,
        TickReport::scripted(outcomes, Vec::new()),
        Vec::new(),
        130,
    )
    .unwrap()
}

fn unrouted_gap_reasons(coordinator: &InventoryCoordinator<OsProcessSource>) -> Vec<(String, u64)> {
    let registry = coordinator.registry();
    registry
        .settled_gaps_for_test()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == "semantic calls unrouted")
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect()
}

#[test]
fn stage_ended_domain_drop_counts_unjoined_calls_into_shed() {
    use crate::discovery::instances::UnknownReason;
    // A batch refused at staging for an ended domain still sheds its
    // unjoined calls with the drop label at the next commit: joined
    // calls stay joined (already counted), unknown and pending calls
    // shed once with their route labels.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    // The stash needs the domain's live namespace: the shed waits
    // there for the commit flush.
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    let batch = drop_test_batch(
        domain,
        vec![
            Route::Joined(InstanceId::from_raw(1)),
            Route::Unknown(UnknownReason::Unobserved),
            Route::Unknown(UnknownReason::Unobserved),
            Route::Unknown(UnknownReason::Evicted),
            Route::Pending,
        ],
    );
    coordinator.joint_domain.refused_semantic_domains.insert(domain);
    coordinator.stage_semantic_batch(batch);
    assert_eq!(
        lane.shed_calls_disclosed(),
        0,
        "the staged drop waits for the commit flush"
    );
    coordinator
        .commit_batch_with_semantics(false, Some(&mut lane))
        .unwrap();
    assert_eq!(
        lane.shed_calls_disclosed(),
        4,
        "the three unknown plus the pending call shed once"
    );
    assert_eq!(
        unrouted_gap_reasons(&coordinator),
        vec![(
            "4 calls shed from a dropped ended_domain batch (evicted=1 pending=1 unobserved=2) with 0 bindings"
                .to_string(),
            1
        )],
        "the drop shed keeps its drop label and route labels"
    );
}

#[test]
fn abandon_stranded_collected_batch_drops_through_the_audited_path() {
    use crate::discovery::instances::UnknownReason;
    // A Collected batch stranded by the latched machine drops
    // through the audited path at abandon: its H3 shed shadow
    // lands immediately and its unjoined calls shed once with
    // the abandon label, so the stop-line identity holds without
    // a later commit.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    let batch = drop_test_batch(
        domain,
        vec![
            Route::Joined(InstanceId::from_raw(1)),
            Route::Unknown(UnknownReason::Unobserved),
            Route::Pending,
        ],
    );
    coordinator.stage_semantic_batch(batch);
    assert!(
        coordinator.joint_domain_has_pending_work(domain),
        "the staged batch pends its finalization"
    );
    coordinator.abandon_stranded_semantic_batches(&mut lane);
    // The drop shadow is real pending H3 work for the next mint
    // (its barrier voids there), so pending-work stays true by
    // design; the shadow and shed below prove the take consumed
    // this batch itself.
    assert_eq!(
        coordinator
            .semantic_finalizer
            .as_ref()
            .expect("the namespace survives the abandon")
            .pending_drop,
        Some((1, false)),
        "the drop shadows the batch's lowest position"
    );
    assert_eq!(
        lane.shed_calls_disclosed(),
        2,
        "the unknown plus the pending call shed once; the joined call stays joined"
    );
    coordinator
        .commit_batch_with_semantics(false, Some(&mut lane))
        .unwrap();
    assert_eq!(
        unrouted_gap_reasons(&coordinator),
        vec![(
            "2 calls shed from a dropped abandoned batch (pending=1 unobserved=1) with 0 bindings"
                .to_string(),
            1
        )],
        "the drop shed keeps its abandon label and route labels"
    );
}

#[test]
fn stray_batch_for_retired_domain_creates_no_namespace() {
    use crate::discovery::instances::UnknownReason;
    // A stray batch for a retired domain is refused through the
    // audited path without recreating a finalizer namespace: with
    // no live namespace the stash has nowhere to flush to, so
    // nothing is retained — and a later domain stages unrefused.
    let (mut coordinator, _lane, domain_a) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain_a));
    coordinator
        .retire_joint_domain(
            crate::inventory_promotion::lifecycle::SessionNativeCompletion::scripted(domain_a),
        )
        .expect("quiescent A retires");
    assert!(coordinator.semantic_finalizer.is_none());
    assert!(coordinator.joint_domain.refused_semantic_domains.contains(&domain_a));
    let stray = drop_test_batch(
        domain_a,
        vec![
            Route::Unknown(UnknownReason::Unobserved),
            Route::Unknown(UnknownReason::Unobserved),
        ],
    );
    coordinator.stage_semantic_batch(stray);
    assert!(
        coordinator.semantic_finalizer.is_none(),
        "the stray batch recreates no namespace for the retired domain"
    );
    // Gaps stage at refusal and publish at commit.
    coordinator.commit_batch(false).unwrap();
    let subjects: Vec<String> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect();
    assert!(
        subjects.contains(&"semantic batch refused for an ended domain".to_string()),
        "the stray refusal stays disclosed, got {subjects:?}"
    );
    // A later domain stages into a fresh namespace, unrefused.
    let domain_b = NativeDomainId::try_mint().expect("test domain mints");
    coordinator.stage_semantic_batch(drop_test_batch(
        domain_b,
        vec![Route::Joined(InstanceId::from_raw(1))],
    ));
    let state = coordinator
        .semantic_finalizer
        .as_ref()
        .expect("the later domain stages");
    assert_eq!(state.domain, domain_b);
    assert!(state.pending_semantic.is_some(), "B's batch stages");
    coordinator.commit_batch(false).unwrap();
    let subjects: Vec<String> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| gap.subject.clone())
        .collect();
    assert!(
        !subjects
            .iter()
            .any(|subject| subject == "semantic batch refused for another Session"),
        "the later domain is not refused, got {subjects:?}"
    );
}

#[test]
fn stage_backpressure_drop_counts_unjoined_calls_into_shed() {
    use crate::discovery::instances::UnknownReason;
    // A batch dropped for backpressure sheds its unjoined calls with
    // the drop label when the occupying batch commits.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let occupying = SemanticBatch::scripted(domain, Vec::new(), 120);
    let dropped = drop_test_batch(
        domain,
        vec![
            Route::Unknown(UnknownReason::Unobserved),
            Route::Unknown(UnknownReason::Unobserved),
        ],
    );
    coordinator.stage_semantic_batch(occupying);
    coordinator.stage_semantic_batch(dropped);
    coordinator
        .commit_batch_with_semantics(false, Some(&mut lane))
        .unwrap();
    assert_eq!(
        lane.shed_calls_disclosed(),
        2,
        "the backpressure drop sheds its unknown calls once"
    );
    assert_eq!(
        unrouted_gap_reasons(&coordinator),
        vec![(
            "2 calls shed from a dropped backpressure batch (unobserved=2) with 0 bindings"
                .to_string(),
            1
        )],
        "the drop shed keeps its drop label"
    );
}
