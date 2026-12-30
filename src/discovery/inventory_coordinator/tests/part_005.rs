
#[test]
fn native_and_catalog_projections_take_admission_only_from_the_attach_set() {
    // I1 (review): the engine plan admits `a`, the run's attach set
    // refused it. Both projections note the module each pass; the
    // attach set is the one admission source, so the module reads
    // refused — never a false `refused->admitted` rise.
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let module = fx::module(&pins, &a, &fx::offsets(3));
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    coordinator.engine.publish.plan = fx::lower_named(std::slice::from_ref(&module), &pins, policy);
    assert_eq!(
        coordinator.engine.publish.plan.refused_modules().count(),
        0,
        "the engine plan admits the module"
    );
    let refused = AttachVerdict::Refused {
        reason: "a.so needs 3 more endpoints; the attach set is full".into(),
    };
    let path = a.to_str().unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(module.scanned.key.device.major, module.scanned.key.device.minor, module.scanned.key.inode), Some("sha-a".into()));
    let object = crate::inspect_system::CatalogObject {
        path: path.into(),
        key: module.scanned.key,
        identity: Some(
            crate::discovery::identity::KernelFileIdentity::scripted(
                module.scanned.key.device.major,
                module.scanned.key.device.minor,
                module.scanned.key.inode,
            ),
        ),
        reported: true,
        sha256: Some("sha-a".into()),
        build_id: None,
        identity_source: Some("mountinfo"),
        note: None,
        pre_copy_up: false,
        mappings: Vec::new(),
        observations: Vec::new(),
        admission: crate::inspect_system::AdmissionRecord::Admitted {
            class: "exact",
            endpoints: 3,
        },
    };
    let pid = std::process::id();
    let caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    for pass in 0..2u64 {
        let native = native_module_info(&coordinator.engine, &module, key.clone(), Some(&refused));
        let catalog = catalog_module_info(&object, Some(&refused));
        assert_eq!(native.admission, AdmissionState::Refused, "native note");
        assert_eq!(catalog.admission, AdmissionState::Refused, "catalog note");
        // scan_pass order: the native projection first, then the catalog.
        coordinator
            .registry
            .note_mapping(caller, pid, native, 100 + pass);
        coordinator
            .registry
            .note_mapping(caller, pid, catalog, 100 + pass);
        coordinator.registry.publish();
    }
    let id = coordinator.registry.module_id_for(&key).unwrap();
    let record = coordinator.registry.module(id).unwrap();
    assert_eq!(record.admission, AdmissionState::Refused);
    assert!(
        record.admission_history.is_empty(),
        "{:?}",
        record.admission_history
    );
    assert!(
        !coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "module admission changed"),
        "{:?}",
        coordinator.registry.gaps()
    );
    // An object the attach set never judged: the native note has no
    // opinion and the catalog's own `admitted` is not taken over —
    // both read unresolved, never admitted.
    let native = native_module_info(&coordinator.engine, &module, key.clone(), None);
    assert_eq!(native.admission, AdmissionState::Unresolved);
    let catalog = catalog_module_info(&object, None);
    assert_eq!(catalog.admission, AdmissionState::Unresolved);
    assert_eq!(catalog.admission_endpoints, None);
    // No attach-set verdict: no catalog class either, matching the
    // native note, so the class cannot flip within one pass.
    assert_eq!(catalog.admission_class, None);
    assert_eq!(native.admission_class, None);
    assert!(
        catalog.admission_reasons[0].contains("did not judge"),
        "{:?}",
        catalog.admission_reasons
    );
    // A catalog refusal the attach set did not judge stays a refusal.
    let refused_object = crate::inspect_system::CatalogObject {
        admission: crate::inspect_system::AdmissionRecord::Refused {
            class: "closure-array",
            reason: "closure arrays are not attached".into(),
            kind: crate::plan::RefusalKind::CapacityWhole,
        },
        ..object
    };
    let catalog = catalog_module_info(&refused_object, None);
    assert_eq!(catalog.admission, AdmissionState::Refused);
    assert_eq!(catalog.admission_class, None);
}

/// One catalog object per path, each observed by `pid`, plus that
/// member's complete scan record.
pub(super) fn capture_catalog(
    pins: &crate::discovery::identity::PinnedObjects,
    paths: &[&std::path::Path],
    pid: u32,
    generation: Option<crate::inspect_system::MemberGeneration>,
) -> crate::inspect_system::Catalog {
    let objects = paths
        .iter()
        .map(|path| {
            let summary = pins
                .pinned()
                .find(|summary| summary.path == path.to_str().unwrap())
                .unwrap();
            crate::inspect_system::CatalogObject {
                path: summary.path.to_string(),
                key: summary.key,
                identity: Some(summary.identity),
                reported: pins.was_reported(summary.id),
                sha256: Some(summary.sha256.to_string()),
                build_id: None,
                identity_source: Some("mountinfo"),
                note: None,
                pre_copy_up: false,
                mappings: Vec::new(),
                observations: vec![crate::inspect_system::Observation {
                    pid,
                    path: summary.path.to_string(),
                    exports: Vec::new(),
                    tables: Vec::new(),
                    walks: Vec::new(),
                    interfaces: Vec::new(),
                    double_loaded: false,
                    evidence: crate::inspect_system::ObservationEvidence::DeepScan,
                }],
                admission: crate::inspect_system::AdmissionRecord::Admitted {
                    class: "exact",
                    endpoints: 3,
                },
            }
        })
        .collect::<Vec<_>>();
    crate::inspect_system::Catalog {
            collection_start_ns: None,
            collection_end_ns: None,
        scan_status: "complete",
        lowering: None,
        enumerated: 1,
        selected: 1,
        scanned: 1,
        maps_matched: 0,
        unexamined: 0,
        unexamined_objects: 0,
        snapshots_unavailable: 0,
        attribution_losses: std::collections::BTreeMap::new(),
        cap: 1,
        scan_ms: 0,
        wall_ms: None,
        processes: vec![crate::inspect_system::ProcessRecord {
            application: crate::inspect_identity::InspectApplicationResult::Unknown(
                crate::inspect_identity::InspectIdentityUnknown::NotExamined,
            ),
            complete_scan: None,
            hints_examined: true,
            pid,
            status: crate::inspect_system::MemberStatus::Scanned,
            work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            objects: (0..objects.len()).collect(),
            generation,
        }],
        objects,
        relationships: Vec::new(),
        admission: crate::inspect_system::AdmissionSummary {
            uncorroborated_candidates: 0,
            module_ambiguous: 0,
            admitted: paths.len(),
            partial: 0,
            refused: 0,
            unresolved: 0,
        },
        admission_scope: crate::plan::AdmissionScope::Shared,
        skipped: Vec::new(),
        notes: Vec::new(),
        explanation: None,
        excluded: Vec::new(),
        exclude_inputs: Vec::new(),
        stage_timings: crate::timing::StageTimings::new(),
        read_ns: Default::default(),
        sweep_digests: std::collections::BTreeMap::new(),
        seen: Default::default(),
        unchanged: std::collections::BTreeSet::new(),
        stopped: false,
    }
}

/// Review R3/R4: a pass notes the catalog's mapper counts into the
/// attach set (which sizes uprobe-multi links), from a whole-system
/// view only; a PID-scoped pass marks the counts scope-limited.
#[test]
fn a_pass_notes_mapper_counts_from_a_system_view_only() {
    use crate::attach::capture::MapperEstimate;
    use crate::discovery::inventory_attach_set::tests as fx;
    let pid = std::process::id();
    for (scope, expected) in [
        (Scope::System, MapperEstimate::System(3)),
        (Scope::Pid(pid), MapperEstimate::ScopeLimited),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let a = fx::provider(&dir, "a.so", "provider-a");
        let pins = fx::pass_pins(&[(&a, "sha-a")]);
        let modules = [fx::module(&pins, &a, &fx::offsets(3))];
        let mut coordinator = InventoryCoordinator::new(
            scope,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
        let plan = fx::lower_named(&modules, &pins, policy);
        let object = coordinator.attach_set.absorb(&plan, &pins).delta.endpoints[0].object;
        assert_eq!(
            coordinator.attach_set.mappers(object),
            MapperEstimate::Unknown
        );
        let mut catalog = capture_catalog(&pins, &[&a], pid, None);
        catalog.objects[0].mappings = vec![(pid, None), (pid + 1, None), (pid + 2, None)];
        coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut ScanOnlyIdentity,
            u64::MAX,
            100,
        );
        assert_eq!(coordinator.attach_set.mappers(object), expected);
    }
}

#[test]
fn capture_receipts_stage_watched_only_for_completely_attached_modules() {
    use crate::attach::capture::{AttachedEndpoint, EndpointFailure, ExtendReceipt};
    use crate::discovery::caller_registry::UseCoverage;
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let b = fx::provider(&dir, "b.so", "provider-b");
    let c = fx::provider(&dir, "c.so", "provider-c");
    let pins = fx::pass_pins(&[(&a, "sha-a"), (&b, "sha-b"), (&c, "sha-c")]);
    let modules = [
        fx::module(&pins, &a, &fx::offsets(3)),
        fx::module(&pins, &b, &fx::offsets(2)),
        fx::module(&pins, &c, &fx::offsets(1)),
    ];
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let plan = fx::lower_named(&modules, &pins, policy);
    let absorbed = coordinator.attach_set.absorb(&plan, &pins);
    let ids: Vec<u32> = absorbed.delta.endpoints.iter().map(|e| e.id.0).collect();
    assert_eq!(ids, [0, 1, 2, 3, 4, 5]);
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    // The generation collection reads for this (live) process.
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a, &b, &c], pid, generation);
    let coverage_of = |coordinator: &InventoryCoordinator<_>, path: &std::path::Path| {
        let edge = coordinator
            .registry
            .edges()
            .find(|edge| {
                edge.caller == caller
                    && coordinator
                        .registry
                        .module(edge.module)
                        .is_some_and(|module| module.paths.contains(path.to_str().unwrap()))
            })
            .unwrap();
        coordinator.registry.coverage(edge)
    };

    // Scan lane: no capture, every edge stays scan-only.
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    assert_eq!(
        coverage_of(&coordinator, &a),
        UseCoverage::Unknown(UnknownReason::ScanOnly)
    );

    // A capture scoped to another process stages nothing for this one.
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Pid(ScopeIncarnation {
        pid: pid + 1,
        start_time: crate::process::process_start_time(pid).ok(),
    }));
    coordinator.project_catalog(&catalog, &verdicts, 70);
    coordinator.registry.publish();
    assert_eq!(
        coverage_of(&coordinator, &a),
        UseCoverage::Unknown(UnknownReason::ScanOnly)
    );

    coordinator.begin_capture_coverage(CaptureScopeCoverage::Pid(ScopeIncarnation {
        pid,
        start_time: crate::process::process_start_time(pid).ok(),
    }));
    let endpoint = |id: u32| absorbed.delta.endpoints[id as usize];
    let attached = |id: u32, at_ns: u64| AttachedEndpoint {
        id: endpoint(id).id,
        object: endpoint(id).object,
        at_ns,
    };
    // a.so complete (0..2), b.so one failed (3) one attached (4),
    // c.so (5) deferred.
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attached(0, 100), attached(2, 120), attached(4, 130)],
            failed: vec![EndpointFailure {
                id: endpoint(3).id,
                object: endpoint(3).object,
                reason: "kernel refused".into(),
                link_retained: false,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.project_catalog(&catalog, &verdicts, 140);
    coordinator.registry.publish();
    assert_eq!(
        coverage_of(&coordinator, &a),
        UseCoverage::Unknown(UnknownReason::NotAttached),
        "one of a.so's endpoints is not attached yet"
    );
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![attached(1, 110)],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    coordinator.project_catalog(&catalog, &verdicts, 150);
    coordinator.registry.publish();
    assert_eq!(
        coverage_of(&coordinator, &a),
        UseCoverage::WatchedNoUse {
            since_ns: 120,
            until_ns: None
        },
        "since is the last of the module's attaches"
    );
    assert_eq!(
        coverage_of(&coordinator, &b),
        UseCoverage::Unknown(UnknownReason::AttachFailed)
    );
    assert_eq!(
        coverage_of(&coordinator, &c),
        UseCoverage::Unknown(UnknownReason::NotAttached)
    );

    // An exec of the PID target makes coverage unproven, sticky.
    coordinator.note_capture_custody(&ScopeCustody::PidUnproven {
        at_ns: 160,
        reason: "an exec of the PID target was observed".into(),
    });
    coordinator.note_capture_custody(&ScopeCustody::PidHeld);
    coordinator.project_catalog(&catalog, &verdicts, 170);
    coordinator.registry.publish();
    assert!(
        matches!(
            coverage_of(&coordinator, &a),
            UseCoverage::Unknown(UnknownReason::Loss(ref reason)) if reason.contains("exec")
        ),
        "{:?}",
        coverage_of(&coordinator, &a)
    );
}

#[test]
fn gapped_rescan_keeps_edge_uncertain_without_absence_authority() {
    use crate::discovery::inventory_attach_set::tests as fx;
    // I3: a provider replaced mid-capture rescans Scanned but with
    // a truncating gap, so it carries no complete-scan receipt.
    // The projection must keep the collected edge (uncertain,
    // never ended), must not call the module unloaded, and must
    // name the gap on the caller. Treating Scanned alone as
    // complete turns every assertion below RED.
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let modules = [fx::module(&pins, &a, &fx::offsets(3))];
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let plan = fx::lower_named(&modules, &pins, policy);
    let absorbed = coordinator.attach_set.absorb(&plan, &pins);
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    // The generation collection reads for this (live) process.
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let edge_of = |coordinator: &InventoryCoordinator<_>| {
        let edge = coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the projected edge is retained");
        let module = coordinator
            .registry
            .module(edge.module)
            .expect("the projected module is retained");
        (edge.mapping, edge.mapping_reason.clone(), module.lifecycle)
    };
    let catalog = capture_catalog(&pins, &[&a], pid, generation.clone());
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let (mapping, _, _) = edge_of(&coordinator);
    assert_eq!(
        mapping,
        MappingState::Mapped,
        "the first pass maps the edge"
    );
    // Member proof is separate from absence authority: a deep scan
    // without a receipt (a `--module` hinted scan mints none)
    // still proves the member.
    assert!(
        coordinator.semantic_tail.complete_scanned.contains(&caller),
        "a receipt-less complete deep scan proves the member"
    );
    // A commit clears the per-pass proof set.
    coordinator.semantic_tail.complete_scanned.clear();
    let replaced_gap = crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: "/opt/a.so (deleted)".into(),
        reason: crate::discovery::scan::REPLACED_PROVIDER_REASON.into(),
        generic: false,
        repeats: 1,
    };
    // A member cut short by its own truncating gap proves nothing,
    // even where the rest of its scan re-observed a provider.
    let mut cut_short = capture_catalog(&pins, &[&a], pid, generation.clone());
    cut_short.skipped.push(replaced_gap.clone());
    coordinator.project_catalog(&cut_short, &verdicts, 65);
    coordinator.registry.publish();
    assert!(
        !coordinator.semantic_tail.complete_scanned.contains(&caller),
        "a member cut short by a replaced-file gap is not proven"
    );
    // The replacement rescans Scanned with a truncating gap: no
    // receipt, and the running copy is no longer shown.
    let mut rescan = capture_catalog(&pins, &[], pid, generation);
    rescan.skipped.push(replaced_gap);
    assert!(rescan.processes[0].complete_scan.is_none());
    coordinator.project_catalog(&rescan, &verdicts, 70);
    coordinator.registry.publish();
    let (mapping, reason, lifecycle) = edge_of(&coordinator);
    assert_eq!(
        mapping,
        MappingState::Uncertain,
        "a gapped rescan never ends the collected edge"
    );
    assert!(
        reason
            .as_ref()
            .is_some_and(|reason| reason.contains("incomplete scan")),
        "the edge names the incomplete rescan: {reason:?}"
    );
    assert_eq!(
        lifecycle,
        crate::discovery::caller_registry::ModuleLifecycle::Unknown,
        "a gapped rescan never reports the module unloaded"
    );
    assert!(
        coordinator.semantic_tail.tail_uncertain.contains(&caller),
        "the caller carries the named gap"
    );
    assert!(
        !coordinator.semantic_tail.complete_scanned.contains(&caller),
        "a gapped rescan proves no absence authority"
    );
}

#[test]
fn refused_rematch_files_a_per_pid_gap_for_the_demoted_member() {
    use crate::discovery::inventory_attach_set::tests as fx;
    // Fix3 (sm1 smoke B miss, pid 254): a maps-matched member whose
    // next pass refuses the rematch (member loss, e.g. the overlay
    // witness unavailable for its range) is demoted to uncertain —
    // and that demotion must file a per-pid maps gap naming the
    // loss, never go silent. Members the sweep already gapped keep
    // exactly their sweep gap (no double). Treating the demotion
    // as self-explanatory turns every gap assertion below RED.
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let modules = [fx::module(&pins, &a, &fx::offsets(3))];
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let plan = fx::lower_named(&modules, &pins, policy);
    let absorbed = coordinator.attach_set.absorb(&plan, &pins);
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    // A second live process, admitted but never mapped: refused the
    // same way in pass 2, it must get the same per-pid gap.
    let mut sleeper = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("sleep spawns");
    let pid_never_mapped = sleeper.id();
    let caller_never_mapped = coordinator
        .adapter
        .admit(pid_never_mapped, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    // Pass 1: maps-matched (the smoke run's passes 0-1 for pid 254).
    let mut first = capture_catalog(&pins, &[&a], pid, generation.clone());
    first.processes[0].status = crate::inspect_system::MemberStatus::MapsMatched;
    first.objects[0].observations[0].evidence =
        crate::inspect_system::ObservationEvidence::MapsMatch;
    coordinator.project_catalog(&first, &verdicts, 60);
    coordinator.registry.publish();
    let edge = coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("pass 1 maps the edge");
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert_eq!(
        edge.mapping_evidence,
        crate::discovery::caller_registry::MappingEvidence::MapsMatch,
        "the pass-1 edge is maps-matched like pid 254's"
    );
    // Pass 2: the rematch is refused (witness unavailable) with no
    // sweep-filed per-pid gap — the smoke run's pass 2. A second
    // admitted-but-never-mapped pid is refused the same way: the
    // class is "loss without a per-pid record", not the demotion.
    let loss = "overlay_kernel_unavailable: the range 7f000000-7f001000 needs the kernel proof (overlayfs or an unproven filesystem) and no kernel proof covered it";
    let mut second = capture_catalog(&pins, &[&a], pid, generation.clone());
    second.processes[0].status = crate::inspect_system::MemberStatus::NotSelected {
        loss: Some(loss.into()),
    };
    second.processes.push(crate::inspect_system::ProcessRecord {
        pid: pid_never_mapped,
        status: crate::inspect_system::MemberStatus::NotSelected {
            loss: Some(loss.into()),
        },
        work_disposition: crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        objects: Vec::new(),
        generation: None,
        complete_scan: None,
        application: crate::inspect_identity::InspectApplicationResult::Unknown(
            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
        ),
        hints_examined: false,
    });
    assert!(
        second.skipped.is_empty(),
        "the sweep filed no per-pid gap (the 254 shape)"
    );
    coordinator.project_catalog(&second, &verdicts, 65);
    coordinator.registry.publish();
    let edge = coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the refused edge is kept");
    assert_eq!(
        edge.mapping,
        MappingState::Uncertain,
        "a refused rematch demotes the edge"
    );
    for (pid, caller) in [(pid, caller), (pid_never_mapped, caller_never_mapped)] {
        let gaps: Vec<_> = coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.pid == Some(pid) && gap.subject == "maps attribution")
            .collect();
        assert_eq!(
            gaps.len(),
            1,
            "exactly one per-pid gap for pid {pid}: {:?}",
            coordinator.registry.gaps()
        );
        assert!(
            gaps[0].reason.contains("overlay_kernel_unavailable"),
            "the gap names the refusing loss: {:?}",
            gaps[0].reason
        );
        assert_eq!(
            gaps[0].caller,
            Some(caller),
            "the gap binds the refused caller"
        );
    }
    // Pass 3 proves the file of the first one: only the other row stays.
    let mut third = capture_catalog(&pins, &[&a], pid, generation);
    third.seen.covered.insert(pid);
    for pid in [pid, pid_never_mapped] {
        let files = crate::discovery::scan_pass::MappedFiles::Files(1);
        third.seen.files.insert(pid, files);
    }
    let start = crate::process::process_start_time(pid).ok();
    let outcome = ((pid, start), crate::discovery::scan_pass::MemberOutcome::Examined, 0);
    coordinator.note_looked_members(&third, &[outcome], None);
    coordinator.retire_looked_rows(&third, None);
    coordinator.registry.publish();
    let registry = &coordinator.registry;
    let losses = (registry.gaps().iter().zip(registry.gap_classes()))
        .filter(|(gap, class)| {
            gap.subject == "maps attribution"
                && **class == crate::discovery::caller_registry::GapClass::Loss
        })
        .map(|(gap, _)| gap.pid);
    assert_eq!(losses.collect::<Vec<_>>(), [Some(pid_never_mapped)]);
    let _ = sleeper.kill();
    let _ = sleeper.wait();
}

#[test]
fn refused_rematch_never_doubles_a_sweep_filed_gap() {
    use crate::discovery::inventory_attach_set::tests as fx;
    // Guard: when the sweep already filed the per-pid gap, the
    // demotion path must not file a second one. Dropping the
    // already-gapped check turns the count below RED.
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let modules = [fx::module(&pins, &a, &fx::offsets(3))];
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let plan = fx::lower_named(&modules, &pins, policy);
    let absorbed = coordinator.attach_set.absorb(&plan, &pins);
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let mut first = capture_catalog(&pins, &[&a], pid, generation.clone());
    first.processes[0].status = crate::inspect_system::MemberStatus::MapsMatched;
    first.objects[0].observations[0].evidence =
        crate::inspect_system::ObservationEvidence::MapsMatch;
    coordinator.project_catalog(&first, &verdicts, 60);
    coordinator.registry.publish();
    let loss = "overlay_kernel_unavailable: the range 7f000000-7f001000 needs the kernel proof (overlayfs or an unproven filesystem) and no kernel proof covered it";
    let mut second = capture_catalog(&pins, &[&a], pid, generation);
    second.processes[0].status = crate::inspect_system::MemberStatus::NotSelected {
        loss: Some(loss.into()),
    };
    second.skipped.push(crate::inspect_system::PidGap {
        pid: Some(pid),
        subject: "maps attribution".into(),
        reason: "maps 1 shared object no deep scan examined this pass; it may be an undiscovered provider"
            .into(),
        generic: false,
        repeats: 1,
    });
    coordinator.project_catalog(&second, &verdicts, 65);
    coordinator.registry.publish();
    let edge = coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the refused edge is kept");
    assert_eq!(edge.mapping, MappingState::Uncertain);
    let gaps: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.pid == Some(pid) && gap.subject == "maps attribution")
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "the sweep gap stands alone, no double: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn capped_loss_supersedes_an_earlier_complete_row() {
    use crate::discovery::inventory_attach_set::tests as fx;
    // Fix4 (Devin #2; run75/run17): a capped-loss record withdraws
    // the final-completeness verdict, so an earlier "attribution
    // complete" row renders as a coverage_superseded note instead of
    // a gap. History is kept; the verdict is withdrawn. Without the
    // supersede the stale row keeps claiming final completeness
    // beside the loss: every assertion below goes RED.
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let modules = [fx::module(&pins, &a, &fx::offsets(3))];
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let plan = fx::lower_named(&modules, &pins, policy);
    let absorbed = coordinator.attach_set.absorb(&plan, &pins);
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let mut first = capture_catalog(&pins, &[&a], pid, generation.clone());
    first.notes.push(crate::inspect_system::PidGap {
        pid: None,
        subject: "discovery capped".into(),
        reason: "attribution complete: 502 processes in scope; 4 deep-scanned".into(),
        generic: false,
        repeats: 1,
    });
    coordinator.project_catalog(&first, &verdicts, 60);
    coordinator.registry.publish();
    let mut second = capture_catalog(&pins, &[&a], pid, generation);
    second.skipped.push(crate::inspect_system::PidGap {
        pid: None,
        subject: "discovery capped".into(),
        reason:
            "502 processes in scope; 1 processes were not attributed (1 overlay_kernel_unavailable)"
                .into(),
        generic: false,
        repeats: 1,
    });
    coordinator.project_catalog(&second, &verdicts, 65);
    coordinator.registry.publish();
    let rows: Vec<_> = coordinator
        .registry
        .gaps()
        .iter()
        .zip(coordinator.registry.gap_classes())
        .collect();
    assert!(
        !rows.iter().any(|(gap, class)| {
            **class == crate::discovery::caller_registry::GapClass::Loss
                && gap.subject == "discovery capped"
                && gap.reason.starts_with("attribution complete")
        }),
        "no unqualified complete survives beside a loss: {:?}",
        coordinator.registry.gaps()
    );
    assert!(
        rows.iter().any(|(gap, class)| {
            **class
                == crate::discovery::caller_registry::GapClass::Note(
                    crate::discovery::caller_registry::NoteKind::CoverageSuperseded,
                )
                && gap.reason.starts_with("attribution complete")
        }),
        "the earlier complete renders as a superseded note: {:?}",
        coordinator.registry.gaps()
    );
    assert!(
        rows.iter().any(|(gap, class)| {
            **class == crate::discovery::caller_registry::GapClass::Loss
                && gap.subject == "discovery capped"
                && !gap.reason.starts_with("attribution complete")
        }),
        "the capped loss stands as a gap: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn clean_passes_keep_their_complete_rows() {
    use crate::discovery::inventory_attach_set::tests as fx;
    // Guard: with no capped loss anywhere, complete rows are the
    // verdict and stay as notes. A supersede that fires unconditionally
    // turns the count below RED.
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let modules = [fx::module(&pins, &a, &fx::offsets(3))];
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let plan = fx::lower_named(&modules, &pins, policy);
    let absorbed = coordinator.attach_set.absorb(&plan, &pins);
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    for (pass, deep) in [(60, 4), (65, 3)] {
        let mut catalog = capture_catalog(&pins, &[&a], pid, generation.clone());
        catalog.notes.push(crate::inspect_system::PidGap {
            pid: None,
            subject: "discovery capped".into(),
            reason: format!("attribution complete: {deep} deep-scanned"),
            generic: false,
            repeats: 1,
        });
        coordinator.project_catalog(&catalog, &verdicts, pass);
        coordinator.registry.publish();
    }
    let complete_notes = coordinator
        .registry
        .gaps()
        .iter()
        .zip(coordinator.registry.gap_classes())
        .filter(|(gap, class)| {
            **class
                == crate::discovery::caller_registry::GapClass::Note(
                    crate::discovery::caller_registry::NoteKind::AttributionComplete,
                )
                && gap.reason.starts_with("attribution complete")
        })
        .count();
    assert_eq!(
        complete_notes,
        2,
        "both clean passes keep their complete rows: {:?}",
        coordinator.registry.gaps()
    );
}

#[test]
fn complete_rescan_still_ends_a_gone_edge() {
    use crate::discovery::inventory_attach_set::tests as fx;
    // Healthy twin: a genuinely complete rescan that no longer
    // shows the module still ends the edge with absence
    // authority. The gapped-rescan fix must not over-correct
    // into never ending edges.
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let modules = [fx::module(&pins, &a, &fx::offsets(3))];
    let mut coordinator = coordinator();
    let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
    let plan = fx::lower_named(&modules, &pins, policy);
    let absorbed = coordinator.attach_set.absorb(&plan, &pins);
    let verdicts = absorbed.verdicts;
    let pid = std::process::id();
    let caller = coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    // The generation collection reads for this (live) process.
    let generation = Some(crate::inspect_system::MemberGeneration {
        start_time: crate::process::process_start_time(pid).ok(),
        exe: crate::discovery::caller_registry::read_exe_identity(pid),
    });
    let catalog = capture_catalog(&pins, &[&a], pid, generation.clone());
    coordinator.project_catalog(&catalog, &verdicts, 60);
    coordinator.registry.publish();
    let receipt = crate::inspect_system::CompleteMemberScan::scripted(
        generation
            .clone()
            .expect("the live process has a generation"),
        65,
        66,
    );
    let mut rescan = capture_catalog(&pins, &[], pid, generation);
    rescan.processes[0].complete_scan = Some(receipt);
    coordinator.project_catalog(&rescan, &verdicts, 70);
    coordinator.registry.publish();
    let edge = coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the projected edge is retained");
    assert_eq!(
        edge.mapping,
        MappingState::Ended,
        "a complete rescan ends a gone edge"
    );
    let module = coordinator
        .registry
        .module(edge.module)
        .expect("the projected module is retained");
    assert_eq!(
        module.lifecycle,
        crate::discovery::caller_registry::ModuleLifecycle::Unloaded,
        "a complete rescan reports the module unloaded"
    );
}
