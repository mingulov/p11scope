/// The coordinator of a fixture with room for the hooks of several libraries.
fn count_coordinator(
    fixture: &CountManifestFixture,
    pid: u32,
    manifests: &[&PathBuf],
) -> InventoryCoordinator<OsProcessSource> {
    let mut coordinator = InventoryCoordinator::new_with_budget(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        vec![fixture.provider.clone()],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
        crate::capacity::InventoryBudget::new(256, 2048).unwrap(),
    )
    .unwrap();
    coordinator.set_manifests(manifests.iter().copied().cloned().collect());
    coordinator
}

fn count_pass(coordinator: &mut InventoryCoordinator<OsProcessSource>, pid: u32) {
    coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut UnavailableImageGuard,
            &mut ScanOnlyIdentity,
            u64::MAX,
            crate::discovery::caller_registry::now_ns(),
        )
        .unwrap();
    coordinator.commit_batch(false).unwrap();
}

/// A second manifest, for the same library under another path.
fn manifest_for_path(fixture: &CountManifestFixture, path: &Path) -> PathBuf {
    use p11scope_manifest::manifest::Manifest;
    let mut document: Manifest =
        serde_json::from_slice(&std::fs::read(&fixture.manifest).unwrap()).unwrap();
    let old = std::mem::replace(&mut document.module_path, path.to_str().unwrap().into());
    for object in &mut document.objects {
        if object.path == old {
            object.path = document.module_path.clone();
        }
    }
    for object in &mut document.provenance_objects {
        if object.path == old {
            object.path = document.module_path.clone();
        }
    }
    let manifest = path.with_extension("json");
    std::fs::write(&manifest, serde_json::to_vec(&document).unwrap()).unwrap();
    manifest
}

/// What the manifest proves is there for the hooks before any process was
/// looked at, and the first scan finds the same places, not new ones.
#[test]
fn count_manifest_targets_wait_for_hooks_before_the_first_scan() {
    let fixture = CountManifestFixture::new();
    let pid = fixture.child.0.id();
    let mut coordinator = count_coordinator(&fixture, pid, &[&fixture.manifest]);
    coordinator.absorb_manifest_targets();
    assert_eq!(coordinator.take_target_delta().endpoints.len(), 32);
    count_pass(&mut coordinator, pid);
    assert_eq!(coordinator.take_target_delta().endpoints.len(), 0);
    assert_eq!(coordinator.attach_set().len(), 32);
    assert!(coordinator.registry().modules().all(|module| {
        module.admission == AdmissionState::Admitted
            && module.admission_class.as_deref() == Some("operator")
    }));
}

/// Two containers show one file through two overlay paths, each with its own
/// device and inode numbers. One set of hooks, or each call counts twice.
#[test]
fn two_manifests_of_one_file_on_an_overlay_give_one_set_of_hooks() {
    use crate::discovery::identity;
    for (answer, hooks) in [
        (identity::ScriptedAnswer::OneFile, 32),
        (identity::ScriptedAnswer::Apart, 64),
    ] {
        let fixture = CountManifestFixture::new();
        let other = fixture._dir.path().join("other-view.so");
        std::fs::copy(&fixture.provider, &other).unwrap();
        let second = manifest_for_path(&fixture, &other);
        let pid = fixture.child.0.id();
        let mut coordinator = count_coordinator(&fixture, pid, &[&fixture.manifest, &second]);
        identity::let_kernel_say_for_test(answer);
        coordinator.change_manifest_pins_for_test(identity::let_files_be_on_an_overlay_for_test);
        coordinator.absorb_manifest_targets();
        let waiting = coordinator.take_target_delta();
        assert_eq!(waiting.endpoints.len(), hooks, "{answer:?}");
        assert_eq!(waiting.objects.len(), hooks / 32, "{answer:?}");
    }
}

/// The file is changed in place after it was opened for its manifest: the
/// places in it may have moved, so no hook goes in before the scan.
#[test]
fn a_manifest_of_a_changed_file_sets_no_hook_before_the_scan() {
    for changed in [false, true] {
        let fixture = CountManifestFixture::new();
        let library = fixture._dir.path().join("free.so");
        std::fs::copy(&fixture.provider, &library).unwrap();
        let manifest = manifest_for_path(&fixture, &library);
        let mut coordinator = count_coordinator(&fixture, std::process::id(), &[&manifest]);
        coordinator.change_manifest_pins_for_test(|_| {});
        if changed {
            let mut bytes = std::fs::read(&library).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            std::fs::write(&library, bytes).unwrap();
        }
        coordinator.absorb_manifest_targets();
        let hooks = coordinator.attach_set().len();
        assert_eq!(hooks, if changed { 0 } else { 32 });
        // What is wrong with the file is said once, by the scan.
        assert_eq!(coordinator.registry().staged_scope_gaps_for_test(), []);
    }
}

/// The library of a good manifest is loaded only after the first scan. That
/// is no refusal, and the hooks set before the scan are the ones that count.
#[test]
fn a_manifest_whose_library_is_loaded_later_is_not_refused() {
    let fixture = CountManifestFixture::new();
    let without = std::process::id();
    let with = fixture.child.0.id();
    let mut coordinator = count_coordinator(&fixture, without, &[&fixture.manifest]);
    coordinator.absorb_manifest_targets();
    assert_eq!(coordinator.take_target_delta().endpoints.len(), 32);
    count_pass(&mut coordinator, without);
    assert_eq!(told(&coordinator, "refused"), 0);
    assert_eq!(told(&coordinator, "was found at a scan"), 1);
    assert_eq!(coordinator.registry().modules().count(), 0);
    count_pass(&mut coordinator, with);
    assert_eq!(told(&coordinator, "refused"), 0);
    assert_eq!(told(&coordinator, "was found at a scan"), 1);
    assert_eq!(coordinator.take_target_delta().endpoints.len(), 0);
    assert!(
        coordinator
            .registry()
            .modules()
            .any(|module| module.admission == AdmissionState::Admitted)
    );
}

/// How often a gap of the last scan has this text.
fn told(coordinator: &InventoryCoordinator<OsProcessSource>, text: &str) -> usize {
    let gaps = coordinator.registry().gaps().iter();
    gaps.filter(|gap| gap.reason.contains(text)).count()
}

/// A program still runs the file that was at the path before, and the manifest
/// was made from the one that is there now: it is good, only nobody uses it.
#[test]
fn a_manifest_of_the_new_file_is_not_refused_for_a_program_with_the_old_one() {
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use p11scope_manifest::manifest::Manifest;
    let fixture = CountManifestFixture::new();
    let mut bytes = std::fs::read(&fixture.provider).unwrap();
    bytes.push(0);
    let new = fixture._dir.path().join("new.so");
    std::fs::write(&new, bytes).unwrap();
    std::fs::rename(&new, &fixture.provider).unwrap();
    let file = std::fs::File::open(&fixture.provider).unwrap();
    let (inspected, key) = (
        inspect_file(&file).unwrap(),
        mapping_file_key(&file).unwrap(),
    );
    let mut document: Manifest =
        serde_json::from_slice(&std::fs::read(&fixture.manifest).unwrap()).unwrap();
    let path = document.module_path.clone();
    let objects = document.objects.iter_mut();
    for object in objects.filter(|object| object.path == path) {
        object.identity = inspected.identity.clone();
    }
    let files = document.provenance_objects.iter_mut();
    for object in files.filter(|object| object.path == path) {
        object.identity = inspected.identity.clone();
        object.device_major = key.device_major;
        object.device_minor = key.device_minor;
        object.inode = key.inode;
    }
    std::fs::write(&fixture.manifest, serde_json::to_vec(&document).unwrap()).unwrap();
    let pid = fixture.child.0.id();
    let mut coordinator = count_coordinator(&fixture, pid, &[&fixture.manifest]);
    count_pass(&mut coordinator, pid);
    let gaps = coordinator.registry().gaps();
    assert_eq!(told(&coordinator, "manifest refused"), 0, "{gaps:?}");
    assert_eq!(told(&coordinator, "was found at a scan"), 1, "{gaps:?}");
}

/// Another container has another file at the path of the named library.
#[test]
#[ignore = "privileged: a program with another file at the same path in its own mount namespace"]
fn privileged_a_manifest_is_not_refused_for_another_file_at_its_path_elsewhere() {
    let fixture = CountManifestFixture::new();
    let dir = fixture._dir.path();
    let mut bytes = std::fs::read(&fixture.provider).unwrap();
    bytes.push(0);
    std::fs::write(dir.join("other.so"), bytes).unwrap();
    let ready = dir.join("elsewhere.ready");
    let child = ChildReaper(
        std::process::Command::new("unshare")
            .args(["-m", "sh", "-c"])
            .arg("mount --bind \"$1\" \"$2\" && exec \"$3\" --ready \"$4\" \"$2\"")
            .arg("sh")
            .args([&dir.join("other.so"), &fixture.provider])
            .args([&dir.join("holder"), &ready])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_ready(&ready);
    let pid = child.0.id();
    let mut coordinator = count_coordinator(&fixture, pid, &[&fixture.manifest]);
    coordinator.absorb_manifest_targets();
    count_pass(&mut coordinator, pid);
    let gaps = coordinator.registry().gaps();
    assert_eq!(coordinator.registry().modules().count(), 1, "{gaps:?}");
    assert_eq!(told(&coordinator, "manifest refused"), 0, "{gaps:?}");
    assert_eq!(told(&coordinator, "was found at a scan"), 1, "{gaps:?}");
}

/// One file named with `--prearm-module` and with `--manifest`, under one path
/// or under two paths of an overlay: no place in it gets a second hook.
#[test]
fn a_file_named_both_ways_gets_one_set_of_hooks() {
    use crate::discovery::identity;
    for overlay in [false, true] {
        let fixture = CountManifestFixture::new();
        let mut manifest = fixture.manifest.clone();
        if overlay {
            let other = fixture._dir.path().join("other-view.so");
            std::fs::copy(&fixture.provider, &other).unwrap();
            manifest = manifest_for_path(&fixture, &other);
        }
        let pid = fixture.child.0.id();
        let mut coordinator = count_coordinator(&fixture, pid, &[&manifest]);
        coordinator.set_prearm_pinning(pin_prearm_proved_for_test(std::slice::from_ref(
            &fixture.provider,
        )));
        if overlay {
            identity::let_kernel_say_for_test(identity::ScriptedAnswer::OneFile);
            let pins = &mut coordinator.prearm_watch.prearm.as_mut().unwrap().pins;
            identity::let_files_be_on_an_overlay_for_test(pins);
            coordinator
                .change_manifest_pins_for_test(identity::let_files_be_on_an_overlay_for_test);
        }
        coordinator.absorb_prearm_plan(1_000);
        let first = coordinator.take_target_delta();
        coordinator.absorb_manifest_targets();
        let second = coordinator.take_target_delta();
        assert!(!first.endpoints.is_empty() && !second.endpoints.is_empty());
        assert_eq!(second.objects.len(), 0, "overlay {overlay}");
        let all = first.endpoints.iter().chain(&second.endpoints);
        let places: Vec<_> = all.map(|one| (one.object, one.file_offset)).collect();
        let different: BTreeSet<_> = places.iter().collect();
        assert_eq!(different.len(), places.len(), "overlay {overlay}");
        assert!(places.iter().all(|place| place.0 == places[0].0));
    }
}

/// The numbers behind "were not counted" and "counted only in part".
#[test]
fn the_hooks_of_a_library_are_counted_when_the_capture_has_ended() {
    use crate::attach::capture::{AttachedEndpoint, EndpointFailure, ExtendReceipt};
    use crate::discovery::inventory_attach_set::tests as fx;
    for (set, failed) in [(0, 0), (3, 0), (0, 4), (1, 1), (4, 0)] {
        let dir = tempfile::tempdir().unwrap();
        let a = fx::provider(&dir, "a.so", "provider-a");
        let pins = fx::pass_pins(&[(&a, "sha-a")]);
        let mut coordinator = coordinator();
        let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
        let module = fx::module(&pins, &a, &fx::offsets(4));
        let plan = fx::lower_named(std::slice::from_ref(&module), &pins, policy);
        let absorbed = coordinator.attach_set.absorb(&plan, &pins);
        let pid = std::process::id();
        coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 50)
            .unwrap();
        let generation = Some(crate::inspect_system::MemberGeneration {
            start_time: crate::process::process_start_time(pid).ok(),
            exe: crate::discovery::caller_registry::read_exe_identity(pid),
        });
        let catalog = capture_catalog(&pins, &[&a], pid, generation);
        coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
        coordinator.project_catalog(&catalog, &absorbed.verdicts, 60);
        coordinator.commit_batch(false).unwrap();
        let endpoints = &absorbed.delta.endpoints;
        let attached = endpoints[..set].iter().map(|endpoint| AttachedEndpoint {
            id: endpoint.id,
            object: endpoint.object,
            at_ns: 100,
        });
        let refused = endpoints[set..set + failed]
            .iter()
            .map(|endpoint| EndpointFailure {
                id: endpoint.id,
                object: endpoint.object,
                reason: "refused".into(),
                link_retained: false,
            });
        let receipt = ExtendReceipt {
            attached: attached.collect(),
            failed: refused.collect(),
            ..ExtendReceipt::default()
        };
        coordinator.note_extend_receipt(&receipt, ReceiptKind::Pass);
        let id = coordinator.registry().modules().next().unwrap().id;
        assert_eq!(coordinator.module_hooks_at_stop(id), None, "still running");
        coordinator.end_capture_coverage(1_000);
        let counts = HookCounts {
            set,
            waiting: 4 - set - failed,
            failed,
        };
        assert_eq!(coordinator.module_hooks_at_stop(id), Some(counts));
        assert_eq!(coordinator.unclaimed_hooks_waiting_at_stop(), 0);
    }
}

/// A program that this pass did not scan keeps its library, also when another
/// container shows a written copy with the same numbers. After a change in place
/// the old content is in no program any more.
#[test]
fn a_copy_that_was_read_says_nothing_about_its_original() {
    use crate::discovery::identity::kernel_key::KernelFile;
    use crate::discovery::identity::test_fixture::files_named_by_their_own_numbers;
    use crate::discovery::inventory_attach_set::tests as fx;
    use crate::discovery::scan_pass::{MappedFiles, MemberOutcome};
    use crate::inspect_system::{MemberGeneration, MemberStatus};
    let pid = std::process::id();
    let dir = tempfile::tempdir().unwrap();
    let a = fx::provider(&dir, "a.so", "provider-a");
    let _names = files_named_by_their_own_numbers();
    let pins = fx::pass_pins(&[(&a, "sha-a")]);
    let own = pins.kernel_file(pins.pinned().next().unwrap().id);
    assert!(own.is_some(), "the kernel named the library");
    let copy = p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 };
    let copy = Some(KernelFile::new(copy, 0xef53));
    for (what, sha256, kernel, stays) in [
        ("the library", "sha-a", own, false),
        ("a copy", "sha-b", copy, true),
        ("a change in place", "sha-b", own, false),
        ("nobody can tell", "sha-b", None, false),
    ] {
        let mut coordinator = coordinator();
        let policy = crate::plan::AdmissionPolicy::Inventory(coordinator.attach_set.budget());
        let modules = [fx::module(&pins, &a, &fx::offsets(3))];
        let absorbed =
            (coordinator.attach_set).absorb(&fx::lower_named(&modules, &pins, policy), &pins);
        let caller = (coordinator.adapter)
            .admit(pid, ImageAuthority::ScanPinned, 100)
            .unwrap();
        let record = coordinator.adapter.record(caller).unwrap();
        let generation = Some(MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        });
        let mut catalog = capture_catalog(&pins, &[&a], pid, generation);
        catalog.seen.files = BTreeMap::from([(pid, MappedFiles::Files(1))]);
        coordinator.project_catalog(&catalog, &absorbed.verdicts, 60);
        coordinator.registry.publish();
        let looked = ((pid, None), MemberOutcome::Decoded, 0);
        coordinator.note_looked_members(&catalog, &[looked], None);
        let mapping = |coordinator: &InventoryCoordinator<_>| {
            let edges = coordinator.registry.edges_of(caller);
            edges.map(|edge| edge.mapping).collect::<Vec<_>>()
        };
        assert_eq!(mapping(&coordinator), [MappingState::Mapped], "{what}");

        coordinator.set_cgroup_scope_for_test();
        catalog.objects[0].sha256 = Some(sha256.into());
        catalog.objects[0].kernel = kernel;
        catalog.objects[0].observations.clear();
        catalog.processes[0].objects.clear();
        catalog.processes[0].status = MemberStatus::MapsMatched;
        coordinator.project_catalog(&catalog, &absorbed.verdicts, 70);
        coordinator.registry.publish();
        let stayed = mapping(&coordinator) == [MappingState::Mapped];
        assert_eq!(stayed, stays, "{what}: {:?}", mapping(&coordinator));
    }
}
