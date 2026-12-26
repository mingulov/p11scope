#[test]
fn prearm_mapped_requires_matching_digest() {
    // Digest negative: the same physical key (device, inode) with a
    // different digest does not count as mapped. Kills mutants of the
    // `is_none_or` / `!pin_sha.is_empty()` guard.
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "digest-neg");
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    let summary = coordinator
        .prearm_watch
        .prearm
        .as_ref()
        .expect("pre-arm retained")
        .pins
        .pinned()
        .next()
        .expect("one pinned object");
    let (key, sha256) = (summary.key, summary.sha256.to_string());
    assert!(!sha256.is_empty(), "the pin carries a proven digest");
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    // Same key, wrong digest: unmapped.
    coordinator.registry_mut().scripted_module_edge(
        ModuleKey::physical(
            key.device.major,
            key.device.minor,
            key.inode,
            Some("deadbeef".repeat(8)),
            "/scripted/prearm.so",
        ),
        CallerId(7),
    );
    assert!(
        !coordinator.prearm_rows()[0].mapped,
        "a digest mismatch is not the pinned object"
    );
    // Same key, matching digest: mapped.
    coordinator.registry_mut().scripted_module_edge(
        ModuleKey::physical(
            key.device.major,
            key.device.minor,
            key.inode,
            Some(sha256),
            "/scripted/prearm.so",
        ),
        CallerId(7),
    );
    assert!(
        coordinator.prearm_rows()[0].mapped,
        "the matching digest names the pinned object"
    );
}

#[test]
fn inventory_selected_budget_growth_refusal_keeps_ids_and_positive_history() {
    use crate::discovery::inventory_attach_set::tests as fx;
    let mut scene = CaptureScene::new(2);
    let budget = crate::capacity::inventory_endpoint_budget(Some(3)).unwrap();
    scene.coordinator = InventoryCoordinator::new_with_budget(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        scene.source.clone(),
        RegistryLimits::default_limits(),
        budget,
    )
    .unwrap();
    let other = fx::provider(&scene._dir, "b.so", "provider-b");
    scene.pins = fx::pass_pins(&[(&scene.path, "sha-a"), (&other, "sha-b")]);
    let policy = crate::plan::AdmissionPolicy::Inventory(budget);
    let initial = [
        fx::module(&scene.pins, &scene.path, &fx::offsets(2)),
        fx::module(&scene.pins, &other, &fx::offsets(1)),
    ];
    let absorbed = scene
        .coordinator
        .attach_set
        .absorb(&fx::lower_named(&initial, &scene.pins, policy), &scene.pins);
    scene.delta = absorbed.delta;
    scene.verdicts = absorbed.verdicts;
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let path = scene.path.clone();
    scene.project_paths(7, &[&path, &other], 60);
    scene.coordinator.commit_batch(false).unwrap();
    let mut native = NativeScene::over(scene, 0);
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 100, 0);
    row.entry_count = 5;
    native.witness(vec![row]);
    let retained: Vec<_> = native
        .scene
        .coordinator
        .attach_set
        .endpoints()
        .copied()
        .collect();
    let positive = native
        .scene
        .coordinator
        .registry
        .edges()
        .find(|edge| edge.caller == caller && edge.entry_count == 5)
        .map(|edge| {
            (
                edge.module,
                edge.entry_count,
                edge.entry_first_seen_ns,
                edge.entry_last_seen_ns,
            )
        })
        .expect("initial positive");

    // Lowering fits A's new3 whole first, then refuses B. The lifetime
    // set already holds A2+B1, so it must refuse A's one new ID too.
    let growth = [
        fx::module(&native.scene.pins, &path, &fx::offsets(3)),
        fx::module(&native.scene.pins, &other, &fx::offsets(1)),
    ];
    let absorbed = native.scene.coordinator.attach_set.absorb(
        &fx::lower_named(&growth, &native.scene.pins, policy),
        &native.scene.pins,
    );
    assert!(absorbed.delta.is_empty());
    assert_eq!(absorbed.gaps.len(), 1);
    assert_eq!(absorbed.gaps[0].budget, Some((ENDPOINT_RESOURCE, 3, 4)));
    native.scene.verdicts.extend(absorbed.verdicts);
    native.scene.project_paths(7, &[&path, &other], 10_000);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native
            .scene
            .coordinator
            .attach_set
            .endpoints()
            .copied()
            .collect::<Vec<_>>(),
        retained
    );
    let preserved = native
        .scene
        .coordinator
        .registry
        .edge(caller, positive.0)
        .unwrap();
    assert_eq!(preserved.entry_count, positive.1);
    assert_eq!(preserved.entry_first_seen_ns, positive.2);
    assert_eq!(preserved.entry_last_seen_ns, positive.3);
}

/// E-test-style fixture build: compile one C source with gcc into the
/// test tmp dir.
fn gcc(
    dir: &std::path::Path,
    out: &str,
    source: &std::path::Path,
    args: &[&str],
    libs: &[&str],
) -> PathBuf {
    let bin = dir.join(out);
    let mut cmd = std::process::Command::new("gcc");
    cmd.args(args).arg("-o").arg(&bin).arg(source).args(libs);
    assert!(
        cmd.status().unwrap().success(),
        "gcc failed for {out}: {cmd:?}"
    );
    bin
}

/// Poll for a driver ready file, like the observe helpers.
fn wait_ready(ready: &std::path::Path) {
    for _ in 0..300 {
        if std::fs::metadata(ready).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("fixture driver never became ready: {}", ready.display());
}

/// Kills the owned fixture child on drop, so a failed assert cannot
/// leak a sleeper.
struct ChildReaper(std::process::Child);

impl Drop for ChildReaper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct CountManifestFixture {
    _dir: tempfile::TempDir,
    provider: PathBuf,
    manifest: PathBuf,
    child: ChildReaper,
}

impl CountManifestFixture {
    fn new() -> Self {
        use p11scope_manifest::manifest::{Manifest, Resolution};
        let dir = tempfile::tempdir().unwrap();
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let provider = gcc(
            dir.path(),
            "private-tail.so",
            &source.join("crates/discover/tests/fixture/version_matrix.c"),
            &["-shared", "-fPIC", "-DCAPACITY_UNIQUE=32"],
            &[],
        );
        let manifest = dir.path().join("tail.json");
        let helper = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "discovery::engine::tests::lifecycle_manifest_helper_entrypoint",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env_clear_keep_coverage()
            .env("P11SCOPE_TEST_DISCOVERY_PROVIDER", &provider)
            .env("P11SCOPE_TEST_DISCOVERY_MANIFEST", &manifest)
            .output()
            .unwrap();
        assert!(helper.status.success(), "{helper:?}");
        let acquired: Manifest =
            serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
        assert!(crate::manifest_input::validate_structure(&acquired).is_empty());
        assert_eq!(acquired.surfaces[0].functions.len(), 68);
        let targets: BTreeSet<_> = acquired
            .surfaces
            .iter()
            .flat_map(|surface| &surface.functions)
            .filter_map(|function| match function.resolution {
                Resolution::Resolved {
                    object,
                    file_offset,
                } => Some((object, file_offset)),
                _ => None,
            })
            .collect();
        assert_eq!(
            targets.len(),
            32,
            "the actual helper observes32 unique bodies"
        );
        let driver = gcc(
            dir.path(),
            "holder",
            &source.join("tests/fixtures/catalog-driver.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror"],
            &["-ldl"],
        );
        let ready = dir.path().join("ready");
        let child = ChildReaper(
            std::process::Command::new(driver)
                .arg("--ready")
                .arg(&ready)
                .arg(&provider)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        wait_ready(&ready);
        Self {
            _dir: dir,
            provider,
            manifest,
            child,
        }
    }

    fn coordinator(&self, scope: Scope) -> InventoryCoordinator<OsProcessSource> {
        InventoryCoordinator::new_with_budget(
            scope,
            HookRegistry::builtin(),
            vec![self.provider.clone()],
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
            crate::capacity::InventoryBudget::new(32, 256).unwrap(),
        )
        .unwrap()
    }

    fn scan_paths(&self, pid: u32, paths: Vec<PathBuf>) -> InventoryCoordinator<OsProcessSource> {
        let mut coordinator = self.coordinator(Scope::Pid(pid));
        // The same input setter the public inventory facade uses.
        coordinator.set_manifests(paths);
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
        coordinator
    }

    fn scan(&self, manifest: bool) -> InventoryCoordinator<OsProcessSource> {
        self.scan_paths(
            self.child.0.id(),
            if manifest {
                vec![self.manifest.clone()]
            } else {
                vec![]
            },
        )
    }
}

#[test]
fn count_manifest_enters_the_collector_before_shared_admission() {
    let fixture = CountManifestFixture::new();
    let mut coordinator = fixture.scan(true);
    let modules: Vec<_> = coordinator
        .registry()
        .modules()
        .map(|module| {
            (
                &module.paths,
                module.admission,
                module.admission_endpoints,
                &module.admission_reasons,
            )
        })
        .collect();
    assert_eq!(coordinator.attach_set().len(), 32, "{modules:?}");
    let delta = coordinator.take_target_delta();
    assert_eq!(delta.endpoints.len(), 32);
    assert_eq!(delta.objects.len(), 1);
    assert!(
        delta
            .endpoints
            .iter()
            .all(|entry| entry.abi == scopekit_elf::ElfAbi::Lp64)
    );
    assert!(coordinator.engine.selection.selection_claims.is_empty());
    assert!(
        coordinator.engine.inputs.manifests.is_empty(),
        "count admission grants no semantic inputs to the engine"
    );
    assert!(coordinator.registry().modules().all(|module| {
        module.admission == AdmissionState::Admitted
            && module.admission_class.as_deref() == Some("operator")
    }));
}

/// What the manifest proves is there for the hooks before any process was
/// looked at, and the first scan finds the same places, not new ones.
#[test]
fn count_manifest_targets_wait_for_hooks_before_the_first_scan() {
    let fixture = CountManifestFixture::new();
    let pid = fixture.child.0.id();
    let mut coordinator = fixture.coordinator(Scope::Pid(pid));
    coordinator.set_manifests(vec![fixture.manifest.clone()]);
    coordinator.absorb_manifest_targets();
    assert_eq!(coordinator.take_target_delta().endpoints.len(), 32);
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
    assert_eq!(coordinator.take_target_delta().endpoints.len(), 0);
    assert_eq!(coordinator.attach_set().len(), 32);
    assert!(coordinator.registry().modules().all(|module| {
        module.admission == AdmissionState::Admitted
            && module.admission_class.as_deref() == Some("operator")
    }));
}

/// A manifest of a file that is not the one it describes sets no hook early.
#[test]
fn a_manifest_of_a_changed_file_sets_no_hook_before_the_scan() {
    let fixture = CountManifestFixture::new();
    let mut bytes = std::fs::read(&fixture.provider).unwrap();
    bytes.push(0);
    let changed = fixture._dir.path().join("changed.so");
    std::fs::write(&changed, bytes).unwrap();
    std::fs::rename(&changed, &fixture.provider).unwrap();
    let mut coordinator = fixture.coordinator(Scope::Pid(fixture.child.0.id()));
    coordinator.set_manifests(vec![fixture.manifest.clone()]);
    coordinator.absorb_manifest_targets();
    assert_eq!(coordinator.attach_set().len(), 0);
}

#[test]
fn private_count_table_without_manifest_admits_first_come_without_reserve() {
    let fixture = CountManifestFixture::new();
    let coordinator = fixture.scan(false);
    // GT-5: pid-scope with --module hints is Named, first-come with no reserve.
    assert_eq!(coordinator.attach_set().len(), 32);
    assert!(coordinator.registry().modules().all(|module| {
        module.admission == AdmissionState::Admitted
            && module
                .admission_reasons
                .iter()
                .all(|reason| !reason.contains("reserved"))
    }));
}

#[test]
fn count_manifest_identity_drift_refuses_input_and_keeps_raw_observations() {
    use p11scope_manifest::manifest::Manifest;
    let fixture = CountManifestFixture::new();
    let mut document: Manifest =
        serde_json::from_slice(&std::fs::read(&fixture.manifest).unwrap()).unwrap();
    document.objects[0].identity.sha256 = Some("0".repeat(64));
    if document.objects[0].identity.kind == p11scope_manifest::IdentityKind::Sha256 {
        document.objects[0].identity.value = Some("0".repeat(64));
    }
    let provider = document
        .provenance_objects
        .iter_mut()
        .find(|object| object.path == document.module_path)
        .unwrap();
    provider.identity = document.objects[0].identity.clone();
    assert!(
        crate::manifest_input::validate_structure(&document).is_empty(),
        "{:?}",
        crate::manifest_input::validate_structure(&document)
    );
    std::fs::write(&fixture.manifest, serde_json::to_vec(&document).unwrap()).unwrap();
    let coordinator = fixture.scan(true);
    // GT-5: pid-scope with --module hints is Named, so raw scan targets admit first-come.
    assert_eq!(coordinator.attach_set().len(), 32);
    assert!(
        coordinator
            .registry()
            .modules()
            .any(|module| module.paths.contains(fixture.provider.to_str().unwrap()))
    );
    assert!(
        coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.reason.contains("count manifest refused"))
    );
    let pid = fixture.child.0.id();
    let mut roomy = InventoryCoordinator::new_with_budget(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        vec![fixture.provider.clone()],
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
        crate::capacity::InventoryBudget::new(256, 2048).unwrap(),
    )
    .unwrap();
    roomy.set_manifests(vec![fixture.manifest.clone()]);
    roomy
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut UnavailableImageGuard,
            &mut ScanOnlyIdentity,
            u64::MAX,
            crate::discovery::caller_registry::now_ns(),
        )
        .unwrap();
    roomy.commit_batch(false).unwrap();
    assert_eq!(
        roomy.attach_set().len(),
        32,
        "a bad manifest cannot erase independently admissible raw targets"
    );
}

#[test]
fn count_manifest_same_bytes_replacement_is_not_the_mapped_provider() {
    let fixture = CountManifestFixture::new();
    let replacement = fixture._dir.path().join("replacement.so");
    std::fs::copy(&fixture.provider, &replacement).unwrap();
    std::fs::rename(&replacement, &fixture.provider).unwrap();
    let coordinator = fixture.scan(true);
    assert_eq!(coordinator.attach_set().len(), 0);
    assert!(
        coordinator.registry().gaps().iter().any(|gap| {
            gap.reason.contains("count manifest refused")
                && gap.reason.contains("not exactly mapped")
        }),
        "{:?}",
        coordinator.registry().gaps()
    );
}

#[test]
fn count_manifest_aliases_share_one_physical_target_union() {
    use p11scope_manifest::manifest::Manifest;
    let fixture = CountManifestFixture::new();
    let alias = fixture._dir.path().join("alias.so");
    std::fs::hard_link(&fixture.provider, &alias).unwrap();
    let mut document: Manifest =
        serde_json::from_slice(&std::fs::read(&fixture.manifest).unwrap()).unwrap();
    let provenance = document
        .provenance_objects
        .iter()
        .position(|object| object.path == document.module_path)
        .unwrap();
    document.module_path = alias.to_str().unwrap().into();
    document.objects[0].path = document.module_path.clone();
    document.provenance_objects[provenance].path = document.module_path.clone();
    let alias_manifest = fixture._dir.path().join("alias.json");
    std::fs::write(&alias_manifest, serde_json::to_vec(&document).unwrap()).unwrap();
    let mut coordinator = fixture.scan_paths(
        fixture.child.0.id(),
        vec![fixture.manifest.clone(), alias_manifest],
    );
    assert_eq!(coordinator.attach_set().len(), 32);
    assert_eq!(coordinator.attach_set().module_records(), 1);
    assert!(
        !coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.reason.contains("count manifest refused")),
        "both actual aliases must validate"
    );
    let delta = coordinator.take_target_delta();
    assert_eq!((delta.endpoints.len(), delta.objects.len()), (32, 1));
}

#[test]
fn count_manifest_proc_root_locator_uses_the_collected_generation() {
    use p11scope_manifest::manifest::Manifest;
    let fixture = CountManifestFixture::new();
    let mut document: Manifest =
        serde_json::from_slice(&std::fs::read(&fixture.manifest).unwrap()).unwrap();
    let provenance = document
        .provenance_objects
        .iter()
        .position(|object| object.path == document.module_path)
        .unwrap();
    document.module_path = format!(
        "/proc/{}/root{}",
        fixture.child.0.id(),
        fixture.provider.display()
    );
    document.objects[0].path = document.module_path.clone();
    document.provenance_objects[provenance].path = document.module_path.clone();
    std::fs::write(&fixture.manifest, serde_json::to_vec(&document).unwrap()).unwrap();
    let coordinator = fixture.scan(true);
    assert_eq!(
        coordinator.attach_set().len(),
        32,
        "{:?}",
        coordinator.registry().gaps()
    );
    let outside = fixture.scan_paths(std::process::id(), vec![fixture.manifest.clone()]);
    assert_eq!(outside.attach_set().len(), 0);
    assert!(outside.registry().gaps().iter().any(|gap| {
        gap.reason
            .contains("locator is outside the collected scope")
    }));
}

#[test]
fn count_manifest_cannot_admit_a_provider_outside_the_collected_pid() {
    let fixture = CountManifestFixture::new();
    let coordinator = fixture.scan_paths(std::process::id(), vec![fixture.manifest.clone()]);
    assert_eq!(coordinator.attach_set().len(), 0);
    assert!(coordinator.registry().gaps().iter().any(|gap| {
        gap.reason
            .contains("not exactly mapped in the collected scope")
    }));
}

#[test]
fn count_manifest_document_reads_obey_the_collector_allowance() {
    let fixture = CountManifestFixture::new();
    let mut bytes = vec![b' '; 1 << 20];
    bytes.extend(std::fs::read(&fixture.manifest).unwrap());
    std::fs::write(&fixture.manifest, bytes).unwrap();
    let catalog = crate::inspect_system::collect_pid_with_count_manifests(
        fixture.child.0.id(),
        std::slice::from_ref(&fixture.provider),
        &HookRegistry::builtin(),
        crate::plan::AdmissionPolicy::Inventory(
            crate::capacity::InventoryBudget::new(32, 256).unwrap(),
        ),
        crate::discovery::scan::CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 8 << 20,
            total_bytes: 256 << 10,
        }),
        std::slice::from_ref(&fixture.manifest),
        0,
        0,
    )
    .unwrap();
    // GT-5: pid-scope with --module hints is Named, so raw scan targets admit first-come.
    assert_eq!(
        catalog.lowering.as_ref().unwrap().plan.slots.len(),
        32,
        "an oversized manifest is refused but the scan's 32 targets still admit first-come"
    );
    assert!(
        catalog
            .skipped
            .iter()
            .any(|gap| gap.reason.contains("count manifest refused"))
    );
}

#[test]
fn unaimed_capture_keeps_the_shared_reserve() {
    // GT-5 twin: unaimed system scope stays Shared, so a 32 budget reserves all 32.
    assert_eq!(crate::plan::shared_scope_reserve(32), 32);
}

#[test]
fn count_manifest_full_and_tail_share_the_scan_inspection_cache() {
    use std::io::Write as _;
    let fixture = CountManifestFixture::new();
    let full = gcc(
        fixture._dir.path(),
        "full-copy.so",
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DCAPACITY_UNIQUE=68"],
        &[],
    );
    // Keep this owned full-copy fixture larger than the helper's fresh
    // count-read allowance. Every byte is included in the real identity.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&full)
        .unwrap()
        .write_all(&vec![0u8; 256 << 10])
        .unwrap();
    let full_manifest = fixture._dir.path().join("full.json");
    let helper = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "discovery::engine::tests::lifecycle_manifest_helper_entrypoint",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env_clear_keep_coverage()
        .env("P11SCOPE_TEST_DISCOVERY_PROVIDER", &full)
        .env("P11SCOPE_TEST_DISCOVERY_MANIFEST", &full_manifest)
        .output()
        .unwrap();
    assert!(helper.status.success(), "{helper:?}");
    let proof = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["discovery::identity::tests::count_manifest_actual_full_copy_and_tail_fit_the_cached_read_allowance", "--exact", "--ignored", "--nocapture"])
        .env_clear_keep_coverage()
        .env("P11SCOPE_COUNT_MANIFEST_FULL", &full_manifest)
        .env("P11SCOPE_COUNT_MANIFEST_TAIL", &fixture.manifest)
        .output().unwrap();
    assert!(proof.status.success(), "{proof:?}");
    let output = String::from_utf8(proof.stdout).unwrap();
    assert!(output.contains("1 passed; 0 failed;"), "{output}");
    assert!(
        output.contains("COUNT_MANIFEST_INPUTS"),
        "the real cache proof must execute: {output}"
    );
}

#[test]
fn count_manifest_partial_rows_preserve_the_complete_count_only_union() {
    use p11scope_manifest::manifest::{Manifest, WalkOutcome};
    let fixture = CountManifestFixture::new();
    let mut document: Manifest =
        serde_json::from_slice(&std::fs::read(&fixture.manifest).unwrap()).unwrap();
    document.surfaces[0].functions.truncate(17);
    document.surfaces[0].walk = WalkOutcome::Unreadable {
        detail: "remaining words unavailable".into(),
    };
    document.alias_groups.clear();
    assert!(crate::manifest_input::validate_structure(&document).is_empty());
    std::fs::write(&fixture.manifest, serde_json::to_vec(&document).unwrap()).unwrap();
    let mut coordinator = fixture.coordinator(Scope::Pid(fixture.child.0.id()));
    coordinator.set_manifests(vec![fixture.manifest.clone()]);
    let now = crate::discovery::caller_registry::now_ns();
    let catalog = coordinator.collector(
        InventoryScope::Pid(fixture.child.0.id()),
        None,
        scopekit_cgroup::walk::CollectionProgress::new(),
    )()
    .unwrap();
    let plan = &catalog.lowering.as_ref().unwrap().plan;
    assert_eq!(
        plan.slots.len(),
        32,
        "valid source parts merge before admission"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY)
    );
    coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut ScanOnlyIdentity,
        u64::MAX,
        now,
    );
    coordinator.commit_batch(false).unwrap();
    assert_eq!(coordinator.attach_set().len(), 32);
    assert!(coordinator.engine.selection.selection_claims.is_empty());
}

#[test]
fn count_manifest_cgroup_final_member_cut_controls_the_same_plan() {
    let fixture = CountManifestFixture::new();
    let group = tempfile::tempdir().unwrap();
    let pid = fixture.child.0.id();
    std::fs::write(group.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let scope = crate::scope::cgroup(group.path()).unwrap();
    let mut coordinator = fixture.coordinator(scope);
    coordinator.set_manifests(vec![fixture.manifest.clone()]);
    for allowed in [BTreeSet::from([pid]), BTreeSet::new()] {
        let mut collection = coordinator
            .cgroup_collector(
                CgroupWalkState::default(),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        collection.sample_end(&BTreeSet::from([pid]));
        assert!(collection.permit(pid).is_some());
        let catalog = collection.catalog(&allowed);
        let plan = &catalog.lowering.as_ref().unwrap().plan;
        assert_eq!(plan.slots.len(), if allowed.is_empty() { 0 } else { 32 });
    }
}

#[test]
fn native_pass_over_self_commits_and_publishes_through_one_batch() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut FixtureImages,
            &mut OwnerImages(fixture_image),
            u64::MAX,
            crate::discovery::caller_registry::now_ns(),
        )
        .unwrap();
    assert_eq!(report.pass, 0);
    assert_eq!(report.scanned, 1);
    assert_eq!(report.native_callers, 1);
    assert!(report.pending_refresh.is_empty());
    let caller = coordinator.adapter().live_id(pid).unwrap();
    let record = coordinator.adapter().record(caller).unwrap();
    assert!(matches!(
        record.authority,
        ImageAuthority::NativeExact { .. }
    ));
    assert!(coordinator.owner_of(caller).is_some());
    // Staged: the registry snapshot is empty until the batch commits.
    assert_eq!(coordinator.registry().modules().count(), 0);
    let receipt = coordinator.commit_batch(true).unwrap();
    assert_eq!(receipt.engine_facts, receipt.engine_published);
    assert_eq!(receipt.registry_facts, receipt.registry_published);
    assert!(receipt.registry_facts > 1);
    // The engine tail ran through the same boundary.
    assert!(coordinator.engine.publish.tail_publishes > 0);
    // The owner closed its serviced epoch with nothing pending.
    let owner = coordinator.owner_of(caller).unwrap();
    let epochs = coordinator.engine.inventory_owner_epochs(owner).unwrap();
    assert_eq!(epochs.serviced, 1);
    assert_eq!(epochs.requested, 1);
    assert_eq!(epochs.dirty, 0);
}

#[test]
fn native_authority_snapshot_keeps_private_image_null() {
    use std::process::{Command, Stdio};
    struct Reaper(std::process::Child);
    impl Drop for Reaper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // Two native callers with two different opaque images.
    let child = Reaper(
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let other = child.0.id();
    let this = std::process::id();
    assert_ne!(this, other);
    let image_this = fixture_image(this).unwrap();
    let image_other = fixture_image(other).unwrap();
    assert_ne!(image_this, image_other);
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let now = crate::discovery::caller_registry::now_ns();
    let mut guard = FixtureImages;
    for (pid, image) in [(this, image_this), (other, image_other)] {
        let caller = coordinator
            .test_open_native_owner(pid, image, &mut guard, now)
            .unwrap();
        assert!(
            matches!(
                coordinator.adapter().record(caller).unwrap().authority,
                ImageAuthority::NativeExact { .. }
            ),
            "the opened owner installs native authority"
        );
    }
    coordinator.commit_batch(true).unwrap();
    let document = crate::inventory::render_json(
        &coordinator,
        "native",
        now,
        crate::discovery::caller_registry::now_ns(),
        1,
    );
    let callers = document["callers"].as_array().unwrap();
    assert_eq!(callers.len(), 2);
    let mut pids = Vec::new();
    for caller in callers {
        assert_eq!(caller["image"]["authority"], "native_exact");
        assert!(
            caller["image"]["task_cookie"].is_null(),
            "private ticket never renders: {caller}"
        );
        assert!(
            caller["image"]["exec_id"].is_null(),
            "private exec never renders: {caller}"
        );
        pids.push(caller["pid"].as_u64().unwrap());
    }
    pids.sort_unstable();
    let mut expected = [u64::from(this), u64::from(other)];
    expected.sort_unstable();
    assert_eq!(pids, expected, "caller identity fields stay");
}

#[test]
fn staged_lifecycle_batches_fold_their_high_water_maximum() {
    let mut coordinator = coordinator();
    assert_eq!(coordinator.lifecycle_high_water_bytes(), None);
    let domain = NativeDomainId::mint();
    let now = crate::discovery::caller_registry::now_ns();
    // The maximum is staged before smaller and absent reports, so only
    // a maximum (not the last report) reads 300.
    for high_water in [Some(100), Some(300), None, Some(50)] {
        let mut batch = DiscoveryBatch::scripted(domain, Vec::new(), now);
        batch.drain_high_water_bytes = high_water;
        coordinator.stage_native(NativeBatch::Lifecycle(batch), &mut ScanOnlyIdentity, now);
    }
    assert_eq!(coordinator.lifecycle_high_water_bytes(), Some(300));
}

/// A staged Lifecycle batch opens a fresh teardown-deferral window
/// even when the coordinator engine's budget is spent: the staging
/// entry owns its window exactly like the discovery passes. Staging
/// performs no scans itself, so the twin pins the refresh plus the
/// staging effect, not a scan.
#[test]
fn staged_lifecycle_batch_gets_fresh_teardown_budget_after_spent() {
    use std::time::Duration;
    let mut coordinator = coordinator();
    coordinator.engine.teardown_deferral =
        super::super::TeardownDeferralBudget::with_remaining(Duration::ZERO);
    let domain = NativeDomainId::mint();
    let now = crate::discovery::caller_registry::now_ns();
    let mut batch = DiscoveryBatch::scripted(domain, Vec::new(), now);
    batch.drain_high_water_bytes = Some(300);
    coordinator.stage_native(NativeBatch::Lifecycle(batch), &mut ScanOnlyIdentity, now);
    assert_eq!(
        coordinator.lifecycle_high_water_bytes(),
        Some(300),
        "the Lifecycle batch staged"
    );
    assert_eq!(
        coordinator.engine.teardown_deferral.remaining(),
        super::super::TeardownDeferralBudget::new().remaining(),
        "staging opens a fresh window, not the spent one"
    );
}

/// An owner scan in a catalog pass gets a fresh teardown-deferral
/// budget even when the coordinator engine's budget is spent: the
/// catalog entry owns its window exactly like the discovery passes.
/// The fixture process stays alive, so no real teardown wait runs
/// and the snapshot is exact.
#[test]
fn catalog_pass_owner_scan_gets_fresh_teardown_budget_after_spent() {
    use std::time::Duration;
    let mut coordinator = coordinator();
    coordinator.engine.teardown_deferral =
        super::super::TeardownDeferralBudget::with_remaining(Duration::ZERO);
    let pid = std::process::id();
    let report = coordinator
        .scan_pass(
            &InventoryScope::Pid(pid),
            None,
            &mut UnavailableImageGuard,
            &mut ScanOnlyIdentity,
            u64::MAX,
            crate::discovery::caller_registry::now_ns(),
        )
        .unwrap();
    assert_eq!(report.scan_callers, 1, "the pass ran the owner scan");
    assert_eq!(
        coordinator.engine.teardown_deferral.remaining(),
        super::super::TeardownDeferralBudget::new().remaining(),
        "the owner scan sees a fresh budget, not the spent one"
    );
}
