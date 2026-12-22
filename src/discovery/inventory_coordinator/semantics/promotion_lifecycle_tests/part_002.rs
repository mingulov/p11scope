
/// F2 capacity twin: 4,096 sequential admit/bind/fold cycles in one
/// domain at low live occupancy, then one more healthy join. The
/// fold must recycle the semantic budget: the 4,097th distinct
/// admission must not refuse `Capacity`, and late receipts for a
/// folded caller fail closed.
#[test]
fn folded_callers_release_semantic_capacity_for_readmission() {
    use crate::discovery::instances::MAX_INSTANCES;
    let mut coordinator = coordinator();
    let domain = domain();
    let mut last_folded = None;
    for cycle in 0..MAX_INSTANCES {
        let caller = admit_self(&mut coordinator);
        install_admitted(
            &mut coordinator,
            caller,
            domain,
            1000 + cycle as u64,
            5000 + cycle as u64,
            pin(),
            pin(),
        );
        assert_eq!(
            retire_and_fold(&mut coordinator, caller, 200 + cycle as u64),
            1,
            "cycle {cycle}: the rendered exited row folds"
        );
        last_folded = Some(caller);
    }
    assert!(
        coordinator.adapter().len() <= 1,
        "low live occupancy throughout: {} retained",
        coordinator.adapter().len()
    );
    // One more healthy join past the old budget: the 4,097th
    // distinct admission in the same domain.
    let joiner = admit_self(&mut coordinator);
    coordinator
        .semantic_bindings
        .insert(SemanticCallerBinding::scripted(
            joiner,
            module_key(9999),
            domain,
            image(),
            pin(),
        ))
        .expect("the recycled budget admits one more healthy join");
    assert_eq!(
        coordinator.semantic_bindings.len(),
        1,
        "only the healthy join holds a binding"
    );
    assert!(
        coordinator.semantic_bindings.admission_images.is_empty(),
        "folded histories leave the table: {} retained",
        coordinator.semantic_bindings.admission_images.len()
    );
    // Late old-image receipts fail closed: the folded callers are
    // gone, so a re-bind of one refuses without custody.
    let folded = last_folded.expect("cycles folded");
    assert!(coordinator.adapter().record(folded).is_none());
    let mut identity = crate::discovery::native_binding::ScanOnlyIdentity;
    assert_eq!(
        coordinator.bind_semantic_caller(folded, module_key(1), domain, image(), &mut identity),
        Err(SemanticBindingRefusal::NoLiveCaller),
        "a late receipt for a folded caller refuses"
    );
}

/// F2 custody twin: folded callers release their pidfd custody.
/// Sixty-four admitted callers share one real pidfd (one binding
/// clone plus one history clone each); after the folds only the
/// test's own clone remains, so the descriptor closes with it
/// instead of staying pinned 128 times.
#[test]
fn folded_callers_release_pidfd_custody() {
    let mut coordinator = coordinator();
    let domain = domain();
    let shared = pin();
    for cycle in 0..64u64 {
        let caller = admit_self(&mut coordinator);
        install_admitted(
            &mut coordinator,
            caller,
            domain,
            2000 + cycle,
            6000 + cycle,
            shared.clone(),
            shared.clone(),
        );
        assert_eq!(
            retire_and_fold(&mut coordinator, caller, 200 + cycle),
            1,
            "cycle {cycle}: the rendered exited row folds"
        );
    }
    assert_eq!(
        Arc::strong_count(&shared),
        1,
        "64 folded callers hold no pidfd clones"
    );
    assert_eq!(coordinator.semantic_bindings.len(), 0);
    assert!(coordinator.semantic_bindings.admission_images.is_empty());
}

/// F2 quiescence twin: a retained sealed gap pins its caller until
/// the normal finalizer drains it, then the next pass folds and
/// releases. The gap is never dropped silently.
#[test]
fn fold_defers_while_semantic_gap_pends_then_releases() {
    let mut coordinator = coordinator();
    let domain = domain();
    let caller = admit_self(&mut coordinator);
    let image = image();
    coordinator
        .semantic_bindings
        .insert(SemanticCallerBinding::scripted(
            caller,
            module_key(7777),
            domain,
            image,
            pin(),
        ))
        .expect("the binding fits");
    coordinator.semantic_bindings.admission_images.insert(
        caller,
        SemanticAdmissionHistory {
            domain,
            image,
            incarnation: 1,
            generation: crate::inspect_system::MemberGeneration {
                start_time: None,
                exe: None,
            },
            pin: pin(),
            initial_scope_cut: true,
            pending_gap: Some(crate::semantic_capture::PhysicalSemanticGap::adjudicated(
                domain,
                image,
                pin(),
            )),
        },
    );
    coordinator
        .adapter_mut()
        .exec_transition_scoped(caller, 200);
    coordinator.note_rendered_callers(&[caller]);
    assert_eq!(
        coordinator.retire_rendered_callers(300, None).retired,
        0,
        "a pending semantic gap pins the row"
    );
    assert!(coordinator.adapter().record(caller).is_some());
    assert!(
        coordinator
            .semantic_bindings
            .admission_images
            .contains_key(&caller)
    );
    // The normal finalizer drains the sealed gap; the next pass
    // folds and releases.
    let (gaps, _) = coordinator.assemble_tail_gaps();
    assert_eq!(gaps.len(), 1, "the sealed gap drains exactly once");
    coordinator.note_rendered_callers(&[caller]);
    assert_eq!(
        coordinator.retire_rendered_callers(400, None).retired,
        1,
        "the drained row folds next pass"
    );
    assert!(coordinator.adapter().record(caller).is_none());
    assert!(coordinator.semantic_bindings.get(caller).is_none());
    assert!(
        !coordinator
            .semantic_bindings
            .admission_images
            .contains_key(&caller)
    );
}

fn liveness_pair(caller: CallerId, module: ModuleId) -> PromotionPair {
    PromotionPair::new(caller.0, module.0)
}

#[test]
fn pair_liveness_refuses_unknown_caller() {
    let coordinator = coordinator();
    let err = coordinator
        .validate_selected_pair_liveness(liveness_pair(CallerId(999), ModuleId(999)), &pin())
        .expect_err("unknown caller refuses");
    assert_eq!(err, PromotionRefusal::UnknownCaller);
}

#[test]
fn pair_liveness_accepts_mapped_pair_with_continuous_pin() {
    let mut coordinator = coordinator();
    let caller = admit_self(&mut coordinator);
    let key = module_key(777);
    let module = coordinator
        .registry_mut()
        .scripted_module_edge(key.clone(), caller);
    let live = coordinator
        .validate_selected_pair_liveness(liveness_pair(caller, module), &pin())
        .expect("mapped pair with its own pin validates");
    assert_eq!(
        live, key,
        "the live provider key returns for the subset proof"
    );
    let record = coordinator.adapter().record(caller).expect("record");
    assert!(
        record.start_time.is_some(),
        "real admission observes start-time: the continuity check ran, not skipped"
    );
}

/// A spawned sleeper, reaped on drop: the retired-caller twin
/// needs a genuine exit, which reconcile detects and retires.
struct LiveChild(std::process::Child);

impl LiveChild {
    fn spawn() -> Self {
        Self(
            std::process::Command::new("sleep")
                .arg("120")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .expect("sleep spawns"),
        )
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }

    fn kill_and_wait(&mut self) {
        self.0.kill().expect("sleeper dies");
        self.0.wait().expect("sleeper reaped");
    }
}

impl Drop for LiveChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn pair_liveness_refuses_retired_caller() {
    let mut child = LiveChild::spawn();
    let mut coordinator = coordinator();
    let observed = BTreeSet::from([child.pid()]);
    let events =
        coordinator
            .adapter_mut()
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 100);
    coordinator.apply_reconcile_events(&events, 100);
    let caller = coordinator
        .adapter()
        .live_id(child.pid())
        .expect("the live child admits");
    child.kill_and_wait();
    let events = coordinator.adapter_mut().reconcile(
        &BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        200,
    );
    coordinator.apply_reconcile_events(&events, 200);
    let record = coordinator.adapter().record(caller).expect("record kept");
    assert!(record.retired, "reconcile retires the exited child");
    let err = coordinator
        .validate_selected_pair_liveness(liveness_pair(caller, ModuleId(999)), &pin())
        .expect_err("retired caller refuses");
    assert_eq!(err, PromotionRefusal::CallerRetired);
}

#[test]
fn pair_liveness_refuses_changed_caller() {
    let mut coordinator = coordinator();
    let caller = admit_self(&mut coordinator);
    let parent = std::os::unix::process::parent_id();
    assert_ne!(parent, std::process::id(), "test has a distinct parent");
    let parent_pin = Arc::new(PidPin::open(parent).expect("parent pins"));
    let err = coordinator
        .validate_selected_pair_liveness(liveness_pair(caller, ModuleId(999)), &parent_pin)
        .expect_err("another pid's pin refuses");
    assert_eq!(err, PromotionRefusal::CallerChanged);
}

#[test]
fn pair_liveness_refuses_unloaded_provider() {
    let mut coordinator = coordinator();
    let caller = admit_self(&mut coordinator);
    let err = coordinator
        .validate_selected_pair_liveness(liveness_pair(caller, ModuleId(999)), &pin())
        .expect_err("unknown module refuses");
    assert_eq!(err, PromotionRefusal::ProviderUnloaded);
}

#[test]
fn pair_liveness_refuses_changed_provider() {
    let mut coordinator = coordinator();
    let caller = admit_self(&mut coordinator);
    // A live module edged to another caller: the provider exists
    // but is no longer this caller's pair.
    let module = coordinator
        .registry_mut()
        .scripted_module_edge(module_key(778), CallerId(999));
    let err = coordinator
        .validate_selected_pair_liveness(liveness_pair(caller, module), &pin())
        .expect_err("unpaired live module refuses");
    assert_eq!(err, PromotionRefusal::ProviderChanged);
}

/// DR37 resolver-permission twins: the selected subset mints the
/// rival-aware full plan, then covers exactly the clicked provider.
/// Two real provider fixtures (two manifests, two pinned files)
/// prove the restriction partitions the full closure instead of
/// rebuilding a narrower plan.
struct SelectedProviderFixture {
    dir: tempfile::TempDir,
    manifest: p11scope_manifest::manifest::Manifest,
    pins: crate::discovery::identity::PinnedObjects,
}

impl SelectedProviderFixture {
    fn new() -> Self {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key};
        use scopekit_heldfile::open_object;
        use p11scope_manifest::manifest::*;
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

    fn write_manifest(&self, name: &str) -> std::path::PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, serde_json::to_vec(&self.manifest).unwrap()).unwrap();
        path
    }

    fn module_key(&self) -> ModuleKey {
        let pin = self.pins.pinned().next().expect("fixture pins one object");
        ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        )
    }
}

#[test]
fn manifest_pinning_records_probe_rendered_split_key() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    use p11scope_manifest::maps::{Device, ObjectKey};
    let fixture = SelectedProviderFixture::new();
    let fd_key = fixture
        .pins
        .pinned()
        .next()
        .expect("fixture pins one object")
        .key;
    // A pre-6.8 overlay split: the kernel renders this exact fd at a
    // different device than the mount table resolves.
    let split = ObjectKey {
        device: Device {
            major: fd_key.device.major,
            minor: fd_key.device.minor.wrapping_add(1),
        },
        inode: fd_key.inode,
    };
    assert_ne!(split, fd_key, "the test needs a genuine split");
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, Some(split));
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred_in_views_with_probe(
        &fixture.manifest,
        &[],
        &mut budget,
        &probe,
        0,
        0,
    )
    .expect("split pinning succeeds");
    assert_eq!(probe.overlay_checks.get(), 1);
    assert_eq!(probe.probes.get(), 1);
    let pin = pinning.pins.pinned().next().expect("one object");
    let id = pin.id;
    assert_eq!(pin.key, fd_key, "the mount-table key stays primary");
    // The probe rendering rides on the entry: the join matches the
    // split key, while the raw keys still hold only the fd key (no
    // second manifest raw was added for the rendering).
    assert!(
        pinning
            .pins
            .object_matches_key(id, split.device.major, split.device.minor, split.inode),
        "the join matches the entry-carried probe rendering"
    );
    assert!(
        !pinning.pins.raw_keys_for(id).contains(&split),
        "the rendering is not a second raw key"
    );
    // The split must not add a second manifest raw: `id_for_path`
    // resolves exactly one raw per path, and a second raw refuses
    // the whole semantic subset ("manifest targets unavailable").
    let path = pin.path.to_owned();
    let sha256 = pin.sha256.to_owned();
    assert_eq!(
        pinning.pins.id_for_path(&path),
        Some(id),
        "the record path still resolves through one manifest raw"
    );
    // End to end: a module keyed by the split maps key proves against
    // the manifest pin, exactly as on a consistent filesystem.
    let subset = AttestedSubset {
        plan: plan::AttachPlan::from_slots(vec![]),
        pins: pinning.pins,
        required: BTreeMap::from([(id, BTreeSet::new())]),
    };
    let module = ModuleKey::physical(
        split.device.major,
        split.device.minor,
        split.inode,
        Some(sha256.clone()),
        &path,
    );
    assert!(
        subset.proves_provider_module(id, &module),
        "the split maps key proves the provider"
    );
    let fd_module = ModuleKey::physical(
        fd_key.device.major,
        fd_key.device.minor,
        fd_key.inode,
        Some(sha256.clone()),
        &path,
    );
    assert!(
        subset.proves_provider_module(id, &fd_module),
        "the fd key still proves the provider"
    );
    // The documented mirror resolves the split key to the same
    // object: admission, labeling, and selection must agree.
    assert_eq!(
        provider_object_for_key(&subset.pins, &module),
        Some(id),
        "the mirror finds the split-keyed provider"
    );
    assert_eq!(
        provider_object_for_key(&subset.pins, &fd_module),
        Some(id),
        "the mirror keeps finding the fd-keyed provider"
    );
    // A module on the split device but with a DIFFERENT inode must NOT
    // prove: the rendering only names this exact fd's inode, and a
    // recycled inode naming another file is the recorded identity trap.
    let reused_inode = split.inode.wrapping_add(1);
    assert_ne!(
        reused_inode, fd_key.inode,
        "the test needs a genuinely different inode"
    );
    let reused = ModuleKey::physical(
        split.device.major,
        split.device.minor,
        reused_inode,
        Some(sha256.clone()),
        &path,
    );
    assert!(
        !subset.proves_provider_module(id, &reused),
        "a split-device module with a different inode must not prove the provider"
    );
    assert_eq!(
        provider_object_for_key(&subset.pins, &reused),
        None,
        "the mirror refuses the reused inode too"
    );
    // A module on the split key with a DIFFERENT digest must NOT prove:
    // the sha256 conjunct is what keeps a same-key impostor out. The
    // digest stays non-empty so only the equality conjunct refuses.
    let wrong_digest = format!("{sha256}x");
    assert_ne!(
        wrong_digest, sha256,
        "the test needs a genuinely different digest"
    );
    let impostor = ModuleKey::physical(
        split.device.major,
        split.device.minor,
        split.inode,
        Some(wrong_digest),
        &path,
    );
    assert!(
        !subset.proves_provider_module(id, &impostor),
        "a split-keyed module with a different digest must not prove the provider"
    );
    assert_eq!(
        provider_object_for_key(&subset.pins, &impostor),
        None,
        "the mirror refuses the wrong digest too"
    );
}

#[test]
fn manifest_pinning_without_a_split_keeps_the_fd_key_only() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    use p11scope_manifest::maps::{Device, ObjectKey};
    let fixture = SelectedProviderFixture::new();
    let fd_key = fixture
        .pins
        .pinned()
        .next()
        .expect("fixture pins one object")
        .key;
    // An inconclusive probe on overlayfs: the kernel renders nothing
    // usable, so the pin must stay fd-only instead of fabricating a
    // maps rendering.
    let absent = ObjectKey {
        device: Device {
            major: fd_key.device.major,
            minor: fd_key.device.minor.wrapping_add(1),
        },
        inode: fd_key.inode,
    };
    assert_ne!(absent, fd_key, "the test needs a genuine non-key");
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, None);
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred_in_views_with_probe(
        &fixture.manifest,
        &[],
        &mut budget,
        &probe,
        0,
        0,
    )
    .expect("pinning succeeds without a split");
    assert_eq!(probe.overlay_checks.get(), 1);
    assert_eq!(probe.probes.get(), 1);
    let pin = pinning.pins.pinned().next().expect("one object");
    let id = pin.id;
    assert_eq!(pin.key, fd_key, "the mount-table key stays primary");
    // No fabricated maps rendering rides the entry: the join must not
    // match the absent key, and the absent key must file no raw either.
    // Uses only the surviving join accessors, not the summary mirror.
    assert!(
        !pinning.pins.object_matches_key(
            id,
            absent.device.major,
            absent.device.minor,
            absent.inode
        ),
        "no fabricated maps rendering joins the entry"
    );
    assert!(
        !pinning.pins.raw_keys_for(id).contains(&absent),
        "the absent key files no raw either"
    );
    let path = pin.path.to_owned();
    let sha256 = pin.sha256.to_owned();
    assert_eq!(
        pinning.pins.id_for_path(&path),
        Some(id),
        "the record path still resolves through one manifest raw"
    );
    let subset = AttestedSubset {
        plan: plan::AttachPlan::from_slots(vec![]),
        pins: pinning.pins,
        required: BTreeMap::from([(id, BTreeSet::new())]),
    };
    let fd_module = ModuleKey::physical(
        fd_key.device.major,
        fd_key.device.minor,
        fd_key.inode,
        Some(sha256.clone()),
        &path,
    );
    assert!(
        subset.proves_provider_module(id, &fd_module),
        "the fd key still proves the provider"
    );
    let absent_module = ModuleKey::physical(
        absent.device.major,
        absent.device.minor,
        absent.inode,
        Some(sha256),
        &path,
    );
    assert!(
        !subset.proves_provider_module(id, &absent_module),
        "no maps key proves without a probed rendering"
    );
    assert_eq!(
        provider_object_for_key(&subset.pins, &absent_module),
        None,
        "the mirror finds no unprobed maps key"
    );
}

#[test]
fn manifest_pinning_inconclusive_probe_records_the_unproven_maps_note() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let fixture = SelectedProviderFixture::new();
    let fd_key = fixture
        .pins
        .pinned()
        .next()
        .expect("fixture pins one object")
        .key;
    // An inconclusive probe on overlayfs (budget spent, mmap failure):
    // the pin stays fd-primary and carries the named unproven note, so
    // a caller the rendering would have bound never stays unbound
    // silently.
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, None);
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred_in_views_with_probe(
        &fixture.manifest,
        &[],
        &mut budget,
        &probe,
        0,
        0,
    )
    .expect("pinning succeeds with an inconclusive probe");
    assert_eq!(probe.overlay_checks.get(), 1);
    assert_eq!(probe.probes.get(), 1);
    let pin = pinning.pins.pinned().next().expect("one object");
    assert_eq!(pin.key, fd_key, "the mount-table key stays primary");
    assert_eq!(
        pin.note,
        Some(crate::discovery::identity::PROBED_MAPS_UNPROVEN_NOTE),
        "the inconclusive probe discloses the unproven rendering"
    );
}

#[test]
fn manifest_pinning_agreeing_probe_records_no_maps_note() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    let fixture = SelectedProviderFixture::new();
    let fd_key = fixture
        .pins
        .pinned()
        .next()
        .expect("fixture pins one object")
        .key;
    // The kernel renders this exact fd at its own key: the probe ran
    // and agreed, so the pin discloses nothing.
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, Some(fd_key));
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred_in_views_with_probe(
        &fixture.manifest,
        &[],
        &mut budget,
        &probe,
        0,
        0,
    )
    .expect("pinning succeeds with an agreeing probe");
    assert_eq!(probe.overlay_checks.get(), 1);
    assert_eq!(probe.probes.get(), 1);
    let pin = pinning.pins.pinned().next().expect("one object");
    assert_eq!(pin.key, fd_key, "the mount-table key stays primary");
    assert_eq!(
        pin.note, None,
        "an agreeing probe leaves the pin without a note"
    );
}

#[test]
fn manifest_pinning_split_key_labels_through_the_joint_prefilter() {
    use crate::discovery::identity::test_fixture::FakeSelfMappingProbe;
    use p11scope_manifest::maps::{Device, ObjectKey};
    let fixture = SelectedProviderFixture::new();
    let fd_key = fixture
        .pins
        .pinned()
        .next()
        .expect("fixture pins one object")
        .key;
    // The same pre-6.8 overlay split as the proof test: the kernel
    // renders this exact fd at a different device than the mount
    // table resolves.
    let split = ObjectKey {
        device: Device {
            major: fd_key.device.major,
            minor: fd_key.device.minor.wrapping_add(1),
        },
        inode: fd_key.inode,
    };
    assert_ne!(split, fd_key, "the test needs a genuine split");
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, Some(split));
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred_in_views_with_probe(
        &fixture.manifest,
        &[],
        &mut budget,
        &probe,
        0,
        0,
    )
    .expect("split pinning succeeds");
    let pin = pinning.pins.pinned().next().expect("one object");
    let id = pin.id;
    let path = pin.path.to_owned();
    let sha256 = pin.sha256.to_owned();
    // The joint-label pre-filter is the third mirror of the provider
    // proof: it names the split-keyed module exactly like the fd-keyed
    // one, through the same join predicate.
    let split_module = ModuleKey::physical(
        split.device.major,
        split.device.minor,
        split.inode,
        Some(sha256.clone()),
        &path,
    );
    assert!(
        module_key_names_object(&pinning.pins, id, &split_module),
        "the pre-filter names the split-keyed module"
    );
    let fd_module = ModuleKey::physical(
        fd_key.device.major,
        fd_key.device.minor,
        fd_key.inode,
        Some(sha256),
        &path,
    );
    assert!(
        module_key_names_object(&pinning.pins, id, &fd_module),
        "the pre-filter keeps naming the fd-keyed module"
    );
    // ... but neither a recycled inode on the split device nor a key
    // without comparable file identity.
    let reused = ModuleKey::physical(
        split.device.major,
        split.device.minor,
        split.inode.wrapping_add(1),
        Some(pin.sha256.to_owned()),
        &path,
    );
    assert!(
        !module_key_names_object(&pinning.pins, id, &reused),
        "the pre-filter refuses a different inode on the split device"
    );
    let unidentified = ModuleKey::Unidentified { path };
    assert!(
        !module_key_names_object(&pinning.pins, id, &unidentified),
        "the pre-filter refuses a key without file identity"
    );
}

#[test]
fn selected_subset_partitions_the_rival_aware_plan() {
    let first = SelectedProviderFixture::new();
    let second = SelectedProviderFixture::new();
    let key_a = first.module_key();
    let key_b = second.module_key();
    assert_ne!(key_a, key_b, "two fixtures pin distinct provider files");
    let mut coordinator = coordinator();
    coordinator.set_semantic_manifests(vec![
        first.write_manifest("a.json"),
        second.write_manifest("b.json"),
    ]);
    let caller = admit_self(&mut coordinator);
    let module_a = coordinator
        .registry_mut()
        .scripted_module_edge(key_a.clone(), caller);
    let module_b = coordinator
        .registry_mut()
        .scripted_module_edge(key_b.clone(), caller);
    // The full mint covers both providers...
    let full = coordinator
        .prepare_semantic_subset()
        .subset
        .expect("both manifests attest");
    assert_eq!(
        full.required().len(),
        2,
        "the full closure covers both providers"
    );
    // ...and each restriction partitions it exactly.
    let only_a = coordinator
        .prepare_selected_subset(module_a)
        .expect("clicked provider A mints");
    let only_b = coordinator
        .prepare_selected_subset(module_b)
        .expect("clicked provider B mints");
    assert_eq!(only_a.required().len(), 1);
    assert_eq!(only_b.required().len(), 1);
    let object_a = *only_a.required().keys().next().unwrap();
    let object_b = *only_b.required().keys().next().unwrap();
    assert_ne!(object_a, object_b);
    assert!(only_a.proves_provider_module(object_a, &key_a));
    assert!(only_b.proves_provider_module(object_b, &key_b));
    assert!(
        !only_a.proves_provider_module(object_a, &key_b),
        "the foreign key proves nothing here"
    );
    // Slot closure partitions the rival-aware plan: same endpoints,
    // no overlap, nothing invented.
    let endpoints = |subset: &AttestedSubset| {
        subset
            .plan()
            .slots
            .iter()
            .map(|slot| (slot.object, slot.file_offset))
            .collect::<BTreeSet<_>>()
    };
    let all = endpoints(&full);
    let part_a = endpoints(&only_a);
    let part_b = endpoints(&only_b);
    assert_eq!(part_a.intersection(&part_b).count(), 0);
    assert_eq!(part_a.union(&part_b).copied().collect::<BTreeSet<_>>(), all);
    // Double mints share the retained envelope, like lane startup.
    let again_a = coordinator
        .prepare_selected_subset(module_a)
        .expect("second mint");
    assert!(only_a.same_retained_envelope(&again_a));
}
