/// A lane over real pins for one unmapped file: a tempdir copy
/// no process maps, manifested and pinned exactly like the
/// engine pins providers. Returns the tempdir (kept alive),
/// the lane, and the required object id.
fn lane_over_unmapped_file(
    file_name: &str,
) -> (tempfile::TempDir, AttestedSemanticLane, PinnedObjectId) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(file_name);
    crate::discovery::identity::write_fixture_library(&path);
    let (lane, object) = lane_over_file(&path, "demand-unmapped-test");
    (dir, lane, object)
}

/// A lane over real pins for one existing file, manifested and
/// pinned exactly like the engine pins providers. `label` names
/// the slot's object path. Returns the lane and the required
/// object id.
fn lane_over_file(path: &std::path::Path, label: &str) -> (AttestedSemanticLane, PinnedObjectId) {
    lane_over_file_with(path, label, |_| {})
}

/// [`lane_over_file`], where `change` says more about the file.
fn lane_over_file_with(
    path: &std::path::Path,
    label: &str,
    change: impl FnOnce(&mut crate::discovery::identity::PinnedObjects),
) -> (AttestedSemanticLane, PinnedObjectId) {
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use p11scope_manifest::manifest::*;
    use scopekit_heldfile::open_object;
    let file = open_object(path).unwrap();
    let inspected = inspect_file(&file).unwrap();
    let mapping = mapping_file_key(&file).unwrap();
    // A manifest place gets a hook only where a function starts.
    let offsets = [inspected.function_starts[0], inspected.function_starts[1]];
    let functions = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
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
    let spelling = path.to_str().unwrap().to_string();
    let manifest = Manifest {
        schema: SCHEMA.into(),
        module_path: spelling.clone(),
        objects: vec![ObjectRecord {
            id: 0,
            path: spelling.clone(),
            identity: inspected.identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: spelling,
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
    let mut pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
    assert!(pinning.stale.is_empty());
    assert_eq!(pinning.pins.pinned().count(), 1);
    let object = pinning.pins.pinned().next().unwrap().id;
    change(&mut pinning.pins);
    let slot = crate::plan::Slot {
        index: SLOT,
        descriptor_index: 0,
        object,
        object_path: label.into(),
        file_offset: 0x1000,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: Vec::new(),
    };
    let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
    let subset = AttestedSubset::scripted(
        plan,
        pinning.pins,
        BTreeMap::from([(object, BTreeSet::from([SLOT]))]),
    );
    let lane = AttestedSemanticLane::start(subset, &Scope::System, BackendSelection::Auto)
        .expect("a real subset forms a shell lane");
    (lane, object)
}

/// First executable shared-object mapping in this process's
/// own maps: the mapped provider. Every dynamic test binary maps
/// one (libc, libgcc, the loader); a static binary cannot run
/// that test and fails loudly here instead of vacuously.
fn self_mapped_shared_object() -> std::path::PathBuf {
    use scopekit_procfs::maps::{MappedPath, mapped_path, parse_maps};
    let bytes = std::fs::read("/proc/self/maps").expect("own maps read");
    let entries = parse_maps(&bytes).expect("own maps parse");
    entries
        .iter()
        .filter(|entry| crate::discovery::sweep_attribution::is_caller_range(entry))
        .filter_map(|entry| match entry.raw_path.as_deref().map(mapped_path) {
            Some(MappedPath::Usable(path)) => Some(path),
            _ => None,
        })
        .next()
        .expect("the test binary maps a shared object (dynamic libc)")
}

/// A copy of that shared object in the test's temporary directory, mapped
/// executable while this value lives. The system's own copy can sit on a
/// guest's shared host file system, where a mapping and an open of one file
/// report different identities and no proof is possible.
struct MappedCopy {
    dir: tempfile::TempDir,
    addr: *mut libc::c_void,
    len: usize,
}

impl MappedCopy {
    fn new() -> Self {
        use std::os::fd::AsRawFd as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(self_mapped_shared_object(), dir.path().join("provider.so")).unwrap();
        let file = std::fs::File::open(dir.path().join("provider.so")).unwrap();
        let len = file.metadata().unwrap().len() as usize;
        // SAFETY: a new private file mapping at an address the kernel picks;
        // nothing reads or runs it, and drop unmaps exactly this range.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED);
        Self { dir, addr, len }
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("provider.so")
    }
}

impl Drop for MappedCopy {
    fn drop(&mut self) {
        // SAFETY: the range `new` mapped, unmapped once.
        unsafe { libc::munmap(self.addr, self.len) };
    }
}

/// Needs root: a live caller with the provider mapped is
/// admitted at module level: one attempted caller, a `Mapped`
/// edge to a module that proves the required object (so the
/// binder's own module-find succeeds), no outcome, no gap. The
/// provider is a copy of a shared object the test process maps
/// (found in its own maps, no hard-coded libc path). Needs
/// `map_files` caps (even self reads are `EPERM` without
/// `CAP_CHECKPOINT_RESTORE`), like every real-proof test, so it
/// runs in the privileged campaign, not the default gate.
/// Mutation: remove the demand confirm and the edge never forms.
#[test]
#[ignore = "needs map_files caps; run via scripts/run-privileged-lib-tests.sh"]
fn demand_t1a_mapped_provider_admits_with_edge() {
    let mut coordinator = coordinator_for_demand();
    let mapped = MappedCopy::new();
    let provider = mapped.path();
    let (lane, object) = lane_over_file(&provider, "demand-mapped-test");
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(pid, 11, 1, SLOT, now)]);
    let admission =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    assert!(
        admission.outcomes.is_empty(),
        "{:?} for {}",
        admission.outcomes,
        provider.display()
    );
    assert_eq!(admission.attempted.len(), 1);
    let caller = admission.attempted[0].caller();
    assert_eq!(coordinator.adapter().live_id(pid), Some(caller));
    let edges: Vec<_> = coordinator.registry().edges_of(caller).collect();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].mapping, MappingState::Mapped);
    let module = coordinator
        .registry()
        .module(edges[0].module)
        .expect("the edge names a module");
    assert!(
        lane.subset().proves_provider_module(object, &module.key),
        "the demand-made module passes the binder's own proof"
    );
    coordinator.registry_mut().publish();
    assert!(coordinator.registry().gaps().is_empty());
}

/// Mint `pid` and edge it to a module forged from the lane
/// pin's own summary, exactly as the demand confirm would file:
/// models a pass-proven mapping for unprivileged wiring tests.
/// The real maps proof needs caps; everything downstream
/// of `edge_proves_object` runs identically on this edge.
fn preedge_caller_for_demand(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &AttestedSemanticLane,
    pid: u32,
    object: PinnedObjectId,
    now_ns: u64,
) -> CallerId {
    let live = coordinator.adapter().live_id(pid);
    let events = coordinator.adapter_mut().reconcile_one(
        pid,
        live,
        &mut |_| ImageAuthority::ScanPinned,
        now_ns,
        &mut || Some(now_ns),
        SuccessorAdmission::Unrestricted,
    );
    coordinator.apply_reconcile_events(&events, now_ns);
    let caller = coordinator
        .adapter()
        .live_id(pid)
        .expect("the harness pid mints");
    let summary = lane
        .subset()
        .pins()
        .summary(object)
        .expect("the lane pins the required object");
    let key = ModuleKey::known(summary.identity(), (!summary.sha256.is_empty()).then(|| summary.sha256.to_string()));
    coordinator.registry_mut().apply_admitted(
        Admitted::for_test(caller, pid),
        ModuleInfo {
            path: summary.path.to_string(),
            key,
            double_loaded: false,
            build_id: summary.build_id.map(str::to_string),
            identity_source: Some(summary.identity_source.to_string()),
            admission: AdmissionState::Admitted,
            admission_class: None,
            admission_endpoints: None,
            admission_reasons: Vec::new(),
        },
        now_ns,
    );
    assert!(
        coordinator
            .registry()
            .edges_of(caller)
            .any(|edge| edge.mapping == MappingState::Mapped),
        "the harness edge lands mapped"
    );
    caller
}

/// T6: a demand admission leaves every pass-owned field
/// identical: pass clock, priors, freshness inputs and
/// accumulators. The one exception is the newcomer record of the
/// process demand shows as a caller, which leaves. The caller
/// record, edge and filed gaps are demand's own and do change.
/// One other newcomer is pre-populated so clearing reads as a
/// change too. Runs on a
/// pre-proven edge (unprivileged); the maps confirm reads no
/// pass state by construction. Mutation: advance the pass clock
/// (or clear a prior) in the demand step and this fails.
#[test]
fn demand_t6_pass_state_untouched_by_admission() {
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, object) = lane_over_file(&provider, "demand-t6-test");
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    preedge_caller_for_demand(&mut coordinator, &lane, pid, object, now);
    coordinator.note_unread_start(4242, now);
    coordinator.note_unread_start(pid, now);
    let mut before = coordinator.pass_state_snapshot_for_test();
    assert!(before.unseen.waits(pid) && before.unseen.waits(4242));
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(pid, 11, 1, SLOT, now)]);
    let admission =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    assert_eq!(admission.attempted.len(), 1);
    let mut after = coordinator.pass_state_snapshot_for_test();
    assert!(!after.unseen.waits(pid) && after.unseen.waits(4242));
    before.unseen = Default::default();
    after.unseen = Default::default();
    assert_eq!(after, before);
}

/// A program that starts and ends between two passes, admitted by its
/// calls in between, was shown: neither terminal disclosure may then
/// count it as never scanned.
#[test]
fn demand_t6b_an_admitted_start_is_no_longer_an_unscanned_newcomer() {
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, _) = lane_over_file(&provider, "demand-t6b-test");
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let mut detected = || Some(now + 1);
    // What the hook intake does for a process no pass has admitted.
    for start in [pid, 4242] {
        coordinator.note_unread_start(start, now);
    }
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(pid, 11, 1, SLOT, now)]);
    coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected, &mut allowance(4));
    assert!(
        coordinator.adapter.live_id(pid).is_some(),
        "demand admitted the caller"
    );
    let state = coordinator.pass_state_snapshot_for_test();
    assert!(!state.unseen.waits(pid) && state.unseen.waits(4242));
}

/// A complete scan of `pid`, begun at `stamp`, that shows no provider.
fn t5_catalog(pid: u32, start_time: Option<u64>, stamp: u64) -> crate::inspect_system::Catalog {
    use crate::inspect_system::{
        AdmissionSummary, Catalog, CompleteMemberScan, MemberGeneration, MemberStatus,
        MemberWorkDisposition, ProcessRecord,
    };
    let generation = MemberGeneration {
        start_time,
        exe: None,
    };
    Catalog {
        collection_start_ns: Some(stamp),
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
        attribution_losses: BTreeMap::new(),
        cap: 256,
        scan_ms: 0,
        wall_ms: None,
        processes: vec![ProcessRecord {
            application: crate::inspect_identity::InspectApplicationResult::Unknown(
                crate::inspect_identity::InspectIdentityUnknown::NotExamined,
            ),
            complete_scan: Some(CompleteMemberScan::scripted(
                generation.clone(),
                stamp,
                stamp + 1,
            )),
            hints_examined: false,
            pid,
            status: MemberStatus::Scanned,
            work_disposition: MemberWorkDisposition::NoBudgetStop,
            own_work: 0,
            objects: Vec::new(),
            generation: Some(generation),
        }],
        objects: Vec::new(),
        relationships: Vec::new(),
        admission: AdmissionSummary {
            uncorroborated_candidates: 0,
            module_ambiguous: 0,
            admitted: 0,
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
        sweep_digests: BTreeMap::new(),
        seen: Default::default(),
        unchanged: std::collections::BTreeSet::new(),
        stopped: false,
    }
}

/// T5: the catalog funnel carries the collection stamp to the
/// shield end to end: a complete scan from an older collection
/// lacking the module leaves the demand-made edge mapped; the
/// same scan from a newer collection ends it. Mutation: pass
/// `None` (or `now_ns`) instead of the stamp and the older
/// catalog ends the edge.
#[test]
fn demand_t5_catalog_stamp_shields_older_absence() {
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, object) = lane_over_file(&provider, "demand-t5-test");
    let pid = std::process::id();
    let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
    let caller = preedge_caller_for_demand(&mut coordinator, &lane, pid, object, first_call);
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, first_call,
    )]);
    let admission =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    assert_eq!(admission.attempted.len(), 1);
    let start_time = coordinator
        .adapter()
        .record(caller)
        .expect("the caller minted")
        .start_time;
    let module = coordinator
        .registry()
        .edges_of(caller)
        .next()
        .expect("the pre-edge lands")
        .module;
    let catalog = |stamp: u64| t5_catalog(pid, start_time, stamp);
    coordinator.project_catalog(&catalog(first_call - 1), &BTreeMap::new(), first_call + 10);
    coordinator.registry_mut().publish();
    let edge = coordinator
        .registry()
        .edge(caller, module)
        .expect("the edge survives");
    assert_eq!(edge.mapping, MappingState::Mapped);
    assert_eq!(edge.mapping_interruptions, 0);
    coordinator.project_catalog(&catalog(first_call + 1), &BTreeMap::new(), first_call + 20);
    coordinator.registry_mut().publish();
    let edge = coordinator
        .registry()
        .edge(caller, module)
        .expect("the edge row survives");
    assert_eq!(edge.mapping, MappingState::Ended);
}

/// The native twin: a complete owner scan that started before the caller's
/// first call may have looked before the library was loaded, so its silence
/// leaves the mapping alone. The same scan started later ends it.
#[test]
fn a_native_scan_older_than_the_first_call_ends_no_mapping() {
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, object) = lane_over_file(&provider, "demand-native-older");
    let pid = std::process::id();
    let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
    let caller = preedge_caller_for_demand(&mut coordinator, &lane, pid, object, first_call);
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, first_call,
    )]);
    let admission =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    assert_eq!(admission.attempted.len(), 1);
    let module = coordinator
        .registry()
        .edges_of(caller)
        .next()
        .expect("the pre-edge lands")
        .module;
    // An owner without committed modules: the scan did not see the library.
    let owner = crate::process::ProcessViewId::for_test(9);
    coordinator.native_owners.bind(caller, owner);
    for (scan_started_ns, mapping, interruptions) in [
        (first_call - 1, MappingState::Mapped, 0),
        (first_call + 1, MappingState::Ended, 1),
    ] {
        let commit = InventoryCommit {
            owner,
            complete: true,
            scan_started_ns,
            serviced_epoch: 0,
            refresh_pending: false,
            changed: false,
        };
        coordinator.project_native_commit(
            caller,
            owner,
            &commit,
            &BTreeMap::new(),
            first_call + 10,
        );
        coordinator.registry_mut().publish();
        let edge = coordinator
            .registry()
            .edge(caller, module)
            .expect("the edge row stays");
        assert_eq!(
            (edge.mapping, edge.mapping_interruptions),
            (mapping, interruptions)
        );
    }
}

/// The first call counts for its own library only. A was called before the
/// scan started, B only after it: the scan ends A's mapping and says nothing
/// about B, which may have been loaded after the scan looked.
#[test]
fn a_call_into_one_library_does_not_date_the_first_call_into_another() {
    let mut coordinator = coordinator_for_demand();
    let older = self_mapped_shared_object();
    let (_dir, lane_b, object_b) = lane_over_unmapped_file("younger.so");
    let (lane_a, object_a) = lane_over_file(&older, "demand-older-library");
    let pid = std::process::id();
    let start = crate::attach::monotonic_ns().expect("a test clock reads");
    let mut caller = None;
    for (lane, object, called_at) in [
        (&lane_a, object_a, start + 100),
        (&lane_b, object_b, start + 200),
    ] {
        caller = Some(preedge_caller_for_demand(
            &mut coordinator,
            lane,
            pid,
            object,
            start,
        ));
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, called_at,
        )]);
        let admission = coordinator.admit_demand_sources(
            lane,
            &raw,
            NOW,
            &mut detected_now(),
            &mut allowance(4),
        );
        assert_eq!(admission.attempted.len(), 1);
        coordinator.settle_demand_after_binding(lane.domain());
    }
    let caller = caller.expect("both calls name one caller");
    let owner = crate::process::ProcessViewId::for_test(9);
    coordinator.native_owners.bind(caller, owner);
    let commit = InventoryCommit {
        owner,
        complete: true,
        scan_started_ns: start + 150,
        serviced_epoch: 0,
        refresh_pending: false,
        changed: false,
    };
    coordinator.project_native_commit(caller, owner, &commit, &BTreeMap::new(), start + 300);
    coordinator.registry_mut().publish();
    for (lane, object, mapping, interruptions) in [
        (&lane_a, object_a, MappingState::Ended, 1),
        (&lane_b, object_b, MappingState::Mapped, 0),
    ] {
        let registry = coordinator.registry();
        let edge = registry
            .edges_of(caller)
            .find(|edge| {
                registry
                    .module(edge.module)
                    .is_some_and(|module| lane.subset().proves_provider_module(object, &module.key))
            })
            .expect("the edge row stays");
        assert_eq!(
            (edge.mapping, edge.mapping_interruptions),
            (mapping, interruptions)
        );
    }
}

/// Two files stand in two rows: the first row ended, so a call now through
/// the second dates only that one — however the maps show it. One file is
/// one row no matter how many names it has; only another file is another row.
#[test]
fn a_call_dates_the_row_that_is_mapped_and_not_one_that_ended() {
    let mut coordinator = coordinator_for_demand();
    let dir = tempfile::tempdir().unwrap();
    let path_b = dir.path().join("younger.so");
    crate::discovery::identity::write_fixture_library(&path_b);
    let (lane_b, object_b) = lane_over_file_with(&path_b, "demand-younger", |pins| {
        let object = pins.pinned().next().unwrap().id;
        pins.show_in_maps_for_test(object, 77, 7, 7);
    });
    let (lane_a, object_a) = lane_over_file(&self_mapped_shared_object(), "demand-older");
    let pid = std::process::id();
    let start = crate::attach::monotonic_ns().expect("a test clock reads");
    let caller = preedge_caller_for_demand(&mut coordinator, &lane_a, pid, object_a, start);
    let registry = coordinator.registry();
    let ended = registry.edges_of(caller).next().unwrap().module;
    let summary = lane_b.subset().pins().summary(object_b).unwrap();
    let key = ModuleKey::known(summary.identity(), Some(summary.sha256.to_string()));
    let info = ModuleInfo {
        path: summary.path.to_string(),
        key: key.clone(),
        double_loaded: false,
        build_id: None,
        identity_source: None,
        admission: AdmissionState::Admitted,
        admission_class: None,
        admission_endpoints: None,
        admission_reasons: Vec::new(),
    };
    let registry = coordinator.registry_mut();
    registry.apply_admitted(Admitted::for_test(caller, pid), info, start + 1);
    registry.note_module_absent(caller, ended, true, start + 2);
    registry.publish();
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid,
        11,
        1,
        SLOT,
        start + 100,
    )]);
    let admission = coordinator.admit_demand_sources(
        &lane_b,
        &raw,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert_eq!(admission.attempted.len(), 1);
    let registry = coordinator.registry();
    let mapped = registry.module_id_for(&key).unwrap();
    let row = |module| {
        let edge = registry.edge(caller, module).unwrap();
        (edge.mapping, edge.first_call_ns())
    };
    assert_eq!(row(ended), (MappingState::Ended, None));
    assert_eq!(row(mapped), (MappingState::Mapped, Some(start + 100)));
}

/// A process left unread because its maps had not changed loads a provider
/// and calls it while the pass still collects: the call's edge is newer than
/// the comparison and stays. An older edge is not shielded.
#[test]
fn demand_t5_a_call_during_the_pass_keeps_its_edge_on_an_unread_process() {
    use crate::inspect_system::MemberStatus;
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, object) = lane_over_file(&provider, "demand-t5-unread-test");
    let pid = std::process::id();
    let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
    let caller = preedge_caller_for_demand(&mut coordinator, &lane, pid, object, first_call);
    let start_time = coordinator
        .adapter()
        .record(caller)
        .expect("the caller minted")
        .start_time;
    let module = coordinator
        .registry()
        .edges_of(caller)
        .next()
        .expect("the pre-edge lands")
        .module;
    let unread = |stamp: u64| {
        let mut catalog = t5_catalog(pid, start_time, stamp);
        catalog.processes[0].status = MemberStatus::NotSelected { loss: None };
        catalog.processes[0].complete_scan = None;
        catalog.unchanged.insert(pid);
        catalog
    };
    for (stamp, expected) in [
        (first_call - 1, MappingState::Mapped),
        (first_call + 1, MappingState::Uncertain),
    ] {
        coordinator.project_catalog(&unread(stamp), &BTreeMap::new(), first_call + 10);
        coordinator.registry_mut().publish();
        let edge = coordinator
            .registry()
            .edge(caller, module)
            .expect("the edge survives");
        assert_eq!(edge.mapping, expected, "collection began at {stamp}");
    }
}

/// T1b (unprivileged wiring): a caller the pass already proved
/// flows admit → restricted picks → verdicts without touching
/// maps: attempted, the binder picks it with a module (it sees
/// the edge), and `Bound` maps to `BoundFirstQuantum`. The maps
/// confirm itself needs caps; prepare/consume run in the
/// cells. Mutation: remove the restricted rotation and no pick
/// covers the caller.
#[test]
fn demand_t1b_preproven_caller_flows_to_bound_verdict() {
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (lane, object) = lane_over_file(&provider, "demand-t1b-test");
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let caller = preedge_caller_for_demand(&mut coordinator, &lane, pid, object, now);
    let raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(pid, 11, 1, SLOT, now)]);
    let admission =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    assert!(admission.outcomes.is_empty());
    assert_eq!(admission.attempted.len(), 1);
    assert_eq!(admission.attempted[0].caller(), caller);
    let picks = coordinator.demand_refresh_attempts(&lane, &BTreeSet::from([caller]));
    assert_eq!(picks.len(), 1);
    assert_eq!(picks[0].caller, caller);
    assert!(
        picks[0].module.is_some(),
        "the binder finds the demand edge's module"
    );
    bind_demand_image(&mut coordinator, &lane, caller.0, 11);
    let outcomes = coordinator.note_demand_binder_verdicts(
        lane.domain(),
        admission.attempted,
        &[(caller, DemandBindVerdict::Bound)],
    );
    assert_eq!(
        outcomes,
        vec![DemandOutcome::BoundFirstQuantum {
            caller,
            pid,
            slot: SLOT,
            calls: 1,
        }]
    );
}

/// T10: a quantum the preflight refuses never reaches the demand
/// step: the call errors, and the coordinator reads identical
/// before and after (no intake, no mint, no pass-state move).
/// A cut-less scripted quantum refuses; unlinked standin
/// producers match nothing. Mutation: run the demand step
/// before (or without) the preflight and the queue/records
/// change.
#[test]
fn demand_t10_refused_quantum_never_intakes() {
    let mut coordinator = coordinator_for_demand();
    let provider = self_mapped_shared_object();
    let (mut lane, _object) = lane_over_file(&provider, "demand-t10-test");
    let pid = std::process::id();
    let now = crate::attach::monotonic_ns().expect("a test clock reads");
    let mut raw =
        RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(pid, 11, 1, SLOT, now)]);
    let producers = crate::attach::SessionDrainProducers::test_pair_unlinked(
        crate::attach::capture::NativeDomainId::try_mint().expect("test domains mint"),
        crate::events::EventsDomain::test_standin(0xd310),
    );
    let before = coordinator.pass_state_snapshot_for_test();
    let refused = crate::inventory_semantics::bind_collected_semantic_callers(
        &mut coordinator,
        &mut lane,
        &mut raw,
        &producers,
    );
    assert!(refused.is_err());
    assert!(coordinator.admission.queue.is_empty());
    assert_eq!(coordinator.adapter().live_id(pid), None);
    assert_eq!(coordinator.pass_state_snapshot_for_test(), before);
}

/// T9: a held exec hook older than the call does not move the
/// source (the stale hook is skipped); an exec newer than the
/// call reports `ImageMoved`. Both directions through the
/// stash. Mutation: compare `>=` (or drop the hook check) and
/// the stale-hook leg moves.
#[test]
fn demand_t9_exec_hook_order_decides_moved() {
    // The hook offset applies to the leg's own call instant (lane
    // building takes ~100 ms, so an outer clock cannot place it).
    let try_with_hook_offset = |offset_ns: i64| {
        let mut coordinator = coordinator_for_demand();
        let provider = self_mapped_shared_object();
        let (lane, object) = lane_over_file(&provider, "demand-t9-test");
        let pid = std::process::id();
        let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
        preedge_caller_for_demand(&mut coordinator, &lane, pid, object, first_call);
        read_lifecycle(
            &mut coordinator,
            NativeDomainId::mint(),
            vec![lifecycle_record(
                EXEC,
                pid,
                first_call.saturating_add_signed(offset_ns),
                (8, 99),
            )],
            first_call,
        );
        let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
            pid, 11, 1, SLOT, first_call,
        )]);
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4))
    };
    // Stale hook: admitted, no outcome.
    let stale = try_with_hook_offset(-1_000);
    assert!(stale.outcomes.is_empty());
    assert_eq!(stale.attempted.len(), 1);
    // Fresh hook: the pid exec'd after the call; the source moved.
    let fresh = try_with_hook_offset(1_000_000);
    assert!(fresh.attempted.is_empty());
    assert_eq!(fresh.outcomes.len(), 1);
    assert!(matches!(
        fresh.outcomes[0],
        DemandOutcome::ImageMoved { calls: 1, .. }
    ));
}

/// Mapping a provider some capture watches ends every process's load of it,
/// so admission takes the identity proven when the provider was pinned. A
/// provider pinned without one goes to the scan pass, unmapped.
#[test]
fn demand_admission_never_maps_the_provider() {
    use crate::discovery::identity::self_maps_for_test;
    let provider = self_mapped_shared_object();
    let before = self_maps_for_test();
    let (lane, object) = lane_over_file(&provider, "demand-no-map-test");
    assert_eq!(self_maps_for_test(), before + 1, "pinning proves it once");
    let proven = lane
        .subset()
        .pins()
        .pinned_mapped_identity(object)
        .is_some();
    let mut coordinator = coordinator_for_demand();
    let pid = std::process::id();
    let first_call = crate::attach::monotonic_ns().expect("a test clock reads");
    let raw = RawJointQuantum::scripted_for_test(vec![decoded_record_for_test(
        pid, 11, 1, SLOT, first_call,
    )]);
    let mapped = self_maps_for_test();
    let admission =
        coordinator.admit_demand_sources(&lane, &raw, NOW, &mut detected_now(), &mut allowance(4));
    assert_eq!(admission.attempted.len() + admission.outcomes.len(), 1);
    assert_eq!(
        self_maps_for_test(),
        mapped,
        "admission mapped the provider"
    );
    if !proven {
        assert!(matches!(
            admission.outcomes[..],
            [DemandOutcome::FallbackToPass { .. }]
        ));
    }
}

/// T7: nine sources of one quantum attempt 4 + 4 + 1 in three steps
/// of its Binding, in first-seen order. The quantum waits for the last
/// one, and its calls are counted once and none expired. Dead pids keep it
/// unprivileged (every attempt ends `Exited`; the order is what
/// matters). Mutation: pop from the back (or sort) and the
/// second step's pids come out wrong.
#[test]
fn demand_t7_nine_sources_attempt_in_first_seen_order() {
    let mut coordinator = coordinator_for_demand();
    let lane = lane_for_demand();
    // Top-of-range pids: the kernel never mints them
    // (`PID_MAX_LIMIT` is ~2^22), so every attempt ends `Exited`.
    let records: Vec<_> = (0..9)
        .map(|i| decoded_record_for_test(u32::MAX - 8 + i, 100 + i as u64, 1, SLOT, 100))
        .collect();
    let full = RawJointQuantum::scripted_for_test(records);
    let exited_pids = |outcomes: &[DemandOutcome]| -> Vec<u32> {
        outcomes
            .iter()
            .filter_map(|outcome| match outcome {
                DemandOutcome::Exited { pid, .. } => Some(*pid),
                _ => None,
            })
            .collect()
    };
    let deferred = |outcomes: &[DemandOutcome]| -> usize {
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, DemandOutcome::Deferred { .. }))
            .count()
    };
    let first =
        coordinator.admit_demand_sources(&lane, &full, NOW, &mut detected_now(), &mut allowance(4));
    let base = u32::MAX - 8;
    assert_eq!(
        exited_pids(&first.outcomes),
        vec![base, base + 1, base + 2, base + 3]
    );
    assert_eq!(deferred(&first.outcomes), 5);
    assert!(coordinator.demand_callers_wait());
    let second = coordinator.admit_demand_sources(
        &lane,
        &full,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert_eq!(
        exited_pids(&second.outcomes),
        vec![base + 4, base + 5, base + 6, base + 7]
    );
    assert_eq!(deferred(&second.outcomes), 1);
    assert!(coordinator.demand_callers_wait());
    let last = &coordinator.admission.queue[0];
    assert_eq!((last.calls, last.shed), (1, 0));
    let third = coordinator.admit_demand_sources(
        &lane,
        &full,
        NOW,
        &mut detected_now(),
        &mut allowance(4),
    );
    assert_eq!(exited_pids(&third.outcomes), vec![base + 8]);
    assert_eq!(deferred(&third.outcomes), 0);
    assert!(!coordinator.demand_callers_wait());
    assert!(coordinator.admission.queue.is_empty());
}
