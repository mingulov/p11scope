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
    let told = |coordinator: &InventoryCoordinator<OsProcessSource>, text: &str| {
        let gaps = coordinator.registry().gaps().iter();
        gaps.filter(|gap| gap.reason.contains(text)).count()
    };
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
