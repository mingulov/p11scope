
#[test]
fn helper_failure_cross_fields_are_exact() {
    let result = |name, version| {
        Some(SelectionResult {
            name,
            version,
            flags: 0,
        })
    };
    let check = |failure, query_result, authority, selection_table, diagnostic: Option<&str>| {
        let mut manifest = manifest_for(Path::new("/bin/true"));
        manifest.schema = "p11scope-manifest/6".into();
        manifest.selection_evidence = queried_selection_matrix();
        if let Some(table_id) = selection_table {
            manifest.selection_evidence.tables = vec![SelectionTable {
                id: table_id,
                version: Version { major: 3, minor: 0 },
                walk: WalkOutcome::Full,
                functions: pkcs11_module::FUNCTION_LIST_FIELDS
                    .iter()
                    .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS.iter())
                    .map(|field| FunctionRecord {
                        name: field.name.into(),
                        resolution: Resolution::NullPointer,
                    })
                    .collect(),
                semantic_authorized: false,
            }];
            let reference = &mut manifest.selection_evidence.queries[4];
            reference.rv = 0;
            reference.result = result(
                SelectionNameClass::ExactStandard,
                SelectionVersionClass::V3_0,
            );
            reference.selection_table = Some(table_id);
            reference.authority = SelectionAuthority::SelectionCountOnly;
        }
        let query = &mut manifest.selection_evidence.queries[0];
        query.rv = 0;
        query.result = query_result;
        query.authority = authority;
        query.selection_table = selection_table;
        query.helper_failure = Some(failure);
        let problems = p11scope::manifest_input::validate_structure(&manifest);
        assert_eq!(problems.is_empty(), diagnostic.is_none(), "{problems:?}");
        if let Some(diagnostic) = diagnostic {
            assert!(
                problems.iter().any(|problem| problem.contains(diagnostic)),
                "{problems:?}"
            );
        }
    };
    let none = SelectionAuthority::None;
    let null = result(SelectionNameClass::Null, SelectionVersionClass::Null);

    for failure in [
        SelectionFailure::NullOutput,
        SelectionFailure::UnreadableInterface,
    ] {
        check(failure, None, none, None, None);
        check(
            failure,
            null,
            none,
            None,
            Some("invalid helper failure for a result"),
        );
    }
    check(SelectionFailure::ProviderChanged, None, none, None, None);
    for failure in [
        SelectionFailure::UnreadableName,
        SelectionFailure::UnreadableVersion,
        SelectionFailure::UnreadableTable,
        SelectionFailure::OutsideProvider,
        SelectionFailure::UnresolvedFunction,
    ] {
        check(
            failure,
            None,
            none,
            None,
            Some("successful selection query 0 has no result"),
        );
    }
    for failure in [
        SelectionFailure::NullOutput,
        SelectionFailure::UnreadableInterface,
    ] {
        check(
            failure,
            None,
            none,
            Some(0),
            Some("successful selection query 0 has null result cross-fields"),
        );
    }
    for name in [
        SelectionNameClass::Null,
        SelectionNameClass::ExactStandard,
        SelectionNameClass::Other,
        SelectionNameClass::Unreadable,
    ] {
        check(
            SelectionFailure::UnreadableName,
            result(name, SelectionVersionClass::Null),
            none,
            None,
            (!matches!(
                name,
                SelectionNameClass::Null | SelectionNameClass::Unreadable
            ))
            .then_some("unreadable-name failure disagrees with result"),
        );
    }
    for version in [
        SelectionVersionClass::Null,
        SelectionVersionClass::Unreadable,
        SelectionVersionClass::V2_40,
        SelectionVersionClass::V3_0,
        SelectionVersionClass::V3_1,
        SelectionVersionClass::V3_2,
        SelectionVersionClass::Other,
    ] {
        check(
            SelectionFailure::UnreadableVersion,
            result(SelectionNameClass::Null, version),
            none,
            None,
            (version != SelectionVersionClass::Unreadable)
                .then_some("unreadable-version failure disagrees with result"),
        );
        check(
            SelectionFailure::UnreadableTable,
            result(SelectionNameClass::Null, version),
            none,
            None,
            (!matches!(
                version,
                SelectionVersionClass::Null
                    | SelectionVersionClass::V2_40
                    | SelectionVersionClass::Other
                    | SelectionVersionClass::V3_0
                    | SelectionVersionClass::V3_1
                    | SelectionVersionClass::V3_2
            ))
            .then_some("unreadable-table failure disagrees with result"),
        );
    }
    for failure in [
        SelectionFailure::OutsideProvider,
        SelectionFailure::UnresolvedFunction,
        SelectionFailure::ProviderChanged,
    ] {
        check(failure, null, none, None, None);
    }
    for failure in [
        SelectionFailure::OutsideProvider,
        SelectionFailure::ProviderChanged,
    ] {
        check(
            failure,
            null,
            none,
            Some(0),
            Some("helper failure has a selection table"),
        );
    }
    for failure in [
        SelectionFailure::UnreadableTable,
        SelectionFailure::UnresolvedFunction,
    ] {
        check(
            failure,
            null,
            none,
            Some(0),
            Some("invalid selection-table authority"),
        );
    }
    for (failure, valid_result) in [
        (SelectionFailure::NullOutput, None),
        (SelectionFailure::UnreadableInterface, None),
        (SelectionFailure::UnreadableName, null),
        (
            SelectionFailure::UnreadableVersion,
            result(SelectionNameClass::Null, SelectionVersionClass::Unreadable),
        ),
        (SelectionFailure::UnreadableTable, null),
        (SelectionFailure::OutsideProvider, null),
        (SelectionFailure::UnresolvedFunction, null),
        (SelectionFailure::ProviderChanged, null),
    ] {
        check(
            failure,
            valid_result,
            SelectionAuthority::Inventory,
            None,
            Some(if valid_result.is_none() {
                "null result cross-fields"
            } else {
                "with helper failure has authority"
            }),
        );
    }
}

#[test]
fn manifest_v4_is_rejected_precisely() {
    let mut manifest = manifest_for(Path::new("/bin/true"));
    manifest.schema = "p11scope-manifest/4".into();
    let problems = p11scope::manifest_input::validate_structure(&manifest);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("p11scope-manifest/6"));
}

/// The `(device, inode)` a mapping of this file would show — the key every pin is
/// stored under.
fn manifest_key(path: &Path) -> scopekit_procfs::maps::ObjectKey {
    let file = scopekit_heldfile::open_object(path).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    scopekit_procfs::maps::ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: key.device_major,
            minor: key.device_minor,
        },
        inode: key.inode,
    }
}

fn first_executable_offset(path: &Path) -> u64 {
    let file = scopekit_heldfile::open_object(path).unwrap();
    p11scope_manifest::identity::inspect_file(&file)
        .unwrap()
        .executable_ranges[0]
        .0
}

/// A place that may get a hook: the pinning refuses any other.
fn first_function_start(path: &Path) -> u64 {
    let file = scopekit_heldfile::open_object(path).unwrap();
    p11scope_manifest::identity::inspect_file(&file)
        .unwrap()
        .function_starts[0]
}

fn first_non_executable_offset(path: &Path) -> u64 {
    let file = scopekit_heldfile::open_object(path).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    (0..file.metadata().unwrap().len())
        .find(|offset| !inspected.contains_executable_offset(*offset))
        .expect("fixture has a non-executable file byte")
}

#[test]
fn manifest_input_is_regular_utf8_and_bounded() {
    let d = tmpdir("manifest_pinning_input");
    let directory = d.join("directory");
    std::fs::create_dir_all(&directory).unwrap();
    assert!(
        read_manifest(&directory)
            .unwrap_err()
            .contains("regular file")
    );

    let oversized = d.join("oversized.json");
    let file = std::fs::File::create(&oversized).unwrap();
    file.set_len(MAX_MANIFEST_BYTES + 1).unwrap();
    assert!(read_manifest(&oversized).unwrap_err().contains("limit"));

    let invalid = d.join("invalid.json");
    std::fs::write(&invalid, [0xff]).unwrap();
    assert!(read_manifest(&invalid).unwrap_err().contains("UTF-8"));
}

#[test]
fn matching_identity_is_accepted() {
    let d = tmpdir("manifest_pinning_ok");
    let so = cc_so(&d, "same", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    assert!(p11scope::discovery::identity::pin_manifest_objects(&m).is_ok());
}

/// A capture pins objects from the scan *and* from every `--manifest`, but
/// `Session::start` takes one set: both must survive the merge, each still
/// reachable by its capture-local pinned ID.
#[test]
fn scan_and_manifest_pins_merge_into_one_set() {
    let d = tmpdir("manifest_pinning_absorb");
    let so = cc_so(&d, "absorbed", "int f(void){return 1;}\n");
    let manifest_pins =
        p11scope::discovery::identity::pin_manifest_objects(&manifest_for(&so)).unwrap();

    let child = ScannedChild::new("manifest_pinning_absorb_scan", None);
    let exe = &child.exe;
    let modules = child.scan();
    let (mut pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped.is_empty(),
        "scan pins refused before merge: {skipped:?}"
    );
    let scanned_id = pinned
        .pinned()
        .find(|pin| pin.path == exe.display().to_string())
        .expect("the scanned object must be pinned before the merge")
        .id;
    let scanned_attach = pinned.attach_path_for(scanned_id).unwrap();
    let merge_skips = pinned.absorb(manifest_pins);
    assert!(
        merge_skips.is_empty(),
        "merge refused pins: {merge_skips:?}"
    );

    assert!(
        pinned.pinned().any(|s| s.path == exe.display().to_string()),
        "the scanned object survives the merge"
    );
    assert_eq!(pinned.attach_path_for(scanned_id).unwrap(), scanned_attach);
    assert_eq!(pinned.pinned().count(), 2);
    let key = manifest_key(&so);
    let id = pinned.pinned().find(|pin| pin.key == key).unwrap().id;
    assert_ne!(id, scanned_id, "the manifest receives a distinct local ID");
    let attach = pinned
        .attach_path_for(id)
        .expect("the manifest's object still resolves after the merge");
    assert!(attach.starts_with("/proc/self/fd/"), "{attach:?}");
    assert!(pinned.check_unchanged().unwrap());
}

/// Mutation caught: namespace/provider coalescing must never make one process
/// generation own another generation's private table target or retained fd.
#[test]
fn retiring_one_shared_namespace_view_keeps_only_the_stable_views_claims() {
    use p11scope::discovery::identity::{pin_scanned_view_objects, reconcile_scanned_modules};
    use p11scope::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
    use p11scope::process::ProcessView;

    let d = tmpdir("manifest_pinning_view_retirement");
    let provider = cc_so(&d, "provider", "int provider(void){return 1;}\n");
    let target_a = cc_so(&d, "target_a", "int target_a(void){return 2;}\n");
    let target_b = cc_so(&d, "target_b", "int target_b(void){return 3;}\n");
    let namespace = current_mount_namespace();
    let module = |view, name, target: &Path| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view,
        mount_namespace: namespace,
        key: manifest_key(&provider),
        path: provider.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name,
                object: manifest_key(target),
                object_path: target.display().to_string(),
                file_offset: first_executable_offset(target),
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x1000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![],
    };
    let a = module(ProcessViewId::for_test(10), "C_Sign", &target_a);
    let b = module(ProcessViewId::for_test(11), "C_Verify", &target_b);
    let mut pinned = p11scope::discovery::identity::PinnedObjects::empty();
    for scanned in [&a, &b] {
        let view = ProcessView::open(scanned.view, std::process::id()).unwrap();
        let (local, skipped) = pin_scanned_view_objects(
            &view,
            std::slice::from_ref(scanned),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(pinned.absorb(local).is_empty());
    }
    let modules = vec![a, b];
    let (mut reconciled, _, skipped) = reconcile_scanned_modules(&modules, &mut pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    let stale_target = pinned.view_claims(ProcessViewId::for_test(10)).unwrap().targets[0].0;
    let stable_target = pinned.view_claims(ProcessViewId::for_test(11)).unwrap().targets[0].0;
    assert_ne!(stale_target, stable_target);

    let removed = pinned
        .retire_view_only_if_proven_gone(ProcessViewId::for_test(10), RetirementProof::Exited)
        .expect("the stale view owns precise claims");
    reconciled.retain(|module| module.scanned.view != ProcessViewId::for_test(10));
    let plan = p11scope::plan::build_from_reconciled_modules(&reconciled);

    assert_eq!(
        removed.targets,
        vec![(stale_target, first_executable_offset(&target_a))]
    );
    assert!(pinned.view_claims(ProcessViewId::for_test(10)).is_none());
    assert!(pinned.attach_path_for(stale_target).is_err());
    assert!(pinned.attach_path_for(stable_target).is_ok());
    assert_eq!(plan.slots.len(), 1, "the stable view remains eligible");
    // Task 1.3: the stable view's table is unlinked, so its ordinal label is
    // gated to `unknown` — eligibility (the point of this test) is unchanged.
    assert_eq!(plan.slots[0].names, ["unknown"]);
    assert_eq!(plan.slots[0].object, stable_target);
}

/// Mutation caught: recording ownership only after provider reconciliation leaks
/// target pins opened for a view whose provider was rejected.
#[test]
fn retiring_a_rejected_provider_view_removes_its_unplanned_pins_and_raw_aliases() {
    use p11scope::discovery::identity::{pin_scanned_view_objects, reconcile_scanned_modules};
    use p11scope::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
    use p11scope::process::ProcessView;

    let d = tmpdir("manifest_pinning_rejected_provider_retirement");
    let provider = cc_so(&d, "rejected_provider", "int provider(void){return 1;}\n");
    let unique = cc_so(&d, "unique_target", "int unique(void){return 2;}\n");
    let shared = cc_so(&d, "shared_target", "int shared(void){return 3;}\n");
    let view_id = ProcessViewId::for_test(23);
    let mut rejected_provider = manifest_key(&provider);
    rejected_provider.inode = rejected_provider.inode.wrapping_add(1);
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view_id,
        mount_namespace: current_mount_namespace(),
        key: rejected_provider,
        path: provider.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![
                ScannedEntry {
                    name: "C_Sign",
                    object: manifest_key(&unique),
                    object_path: unique.display().to_string(),
                    file_offset: first_executable_offset(&unique),
                },
                ScannedEntry {
                    name: "C_Verify",
                    object: manifest_key(&shared),
                    object_path: shared.display().to_string(),
                    file_offset: first_executable_offset(&shared),
                },
            ],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x1000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![],
    };
    let view = ProcessView::open(view_id, std::process::id()).unwrap();
    let (local, skipped) = pin_scanned_view_objects(
        &view,
        std::slice::from_ref(&module),
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("identity_mismatch")),
        "the provider must be rejected while its targets pin: {skipped:?}"
    );
    let mut pinned = p11scope::discovery::identity::PinnedObjects::empty();
    pinned.absorb(local);
    pinned.absorb(
        p11scope::discovery::identity::pin_manifest_objects(&manifest_for(&shared)).unwrap(),
    );
    let unique_id = pinned
        .id_for_scanned(
            &module,
            manifest_key(&unique),
            &unique.display().to_string(),
        )
        .expect("the rejected provider's unique target was opened");
    let shared_scan_id = pinned
        .id_for_scanned(
            &module,
            manifest_key(&shared),
            &shared.display().to_string(),
        )
        .expect("the rejected provider's shared target was opened");
    let shared_manifest_id = pinned
        .id_for_manifest(manifest_key(&shared), &shared.display().to_string())
        .expect("the manifest independently owns the shared target");
    assert_eq!(shared_scan_id, shared_manifest_id);
    let (reconciled, _, _) = reconcile_scanned_modules(std::slice::from_ref(&module), &mut pinned);
    assert!(reconciled.is_empty(), "the provider itself was rejected");

    pinned
        .retire_view_only_if_proven_gone(view_id, RetirementProof::Exited)
        .expect("every scan-opened pin is owned before reconciliation");

    assert!(pinned.attach_path_for(unique_id).is_err());
    assert!(
        pinned
            .id_for_scanned(
                &module,
                manifest_key(&shared),
                &shared.display().to_string()
            )
            .is_none(),
        "the retired view's raw alias must be removed even when its fd is shared"
    );
    assert!(pinned.attach_path_for(shared_manifest_id).is_ok());
    assert_eq!(
        pinned.id_for_manifest(manifest_key(&shared), &shared.display().to_string()),
        Some(shared_manifest_id),
        "the retained manifest keeps its exact pin and alias"
    );
}

#[test]
fn changed_object_is_refused_naming_the_file() {
    let d = tmpdir("manifest_pinning_bad");
    let so = cc_so(&d, "changed", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    // Rebuild with different content → different build-id, same path.
    let _ = cc_so(
        &d,
        "changed",
        "int f(void){return 2;} int g(void){return 3;}\n",
    );
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("changed.so"), "{err:?}");
    assert!(
        err[0].contains("build") || err[0].contains("identity"),
        "{err:?}"
    );
}

#[test]
fn stale_manifest_objects_are_typed_individually_for_scan_fallback() {
    use p11scope::discovery::identity::{ManifestStaleReason, pin_manifest_objects_deferred};

    let d = tmpdir("manifest_pinning_typed_stale");
    let so = cc_so(&d, "changed", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    let _ = cc_so(
        &d,
        "changed",
        "int f(void){return 2;} int g(void){return 3;}\n",
    );

    let pinned = pin_manifest_objects_deferred(&m).expect("staleness is deferred, not fatal");
    assert_eq!(pinned.pins.pinned().count(), 0);
    assert_eq!(pinned.stale.len(), 1);
    assert_eq!(pinned.stale[0].object, 0);
    assert_eq!(
        pinned.stale[0].reason,
        ManifestStaleReason::IdentityMismatch
    );
}

#[test]
fn proc_root_manifest_without_its_retained_process_view_fails_closed() {
    let d = tmpdir("manifest_pinning_proc_root_unbound");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let locator = PathBuf::from(format!("/proc/{}/root{}", std::process::id(), so.display()));
    let manifest = manifest_for(&locator);

    let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest)
        .expect_err("a proc-root locator without its retained process view is not authoritative");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("no exact retained process view")),
        "{errors:?}"
    );
}

fn retarget_manifest(manifest: &mut Manifest, path: String) {
    manifest.module_path.clone_from(&path);
    manifest.objects[0].path.clone_from(&path);
    manifest.provenance_objects[0].path = path;
}

#[test]
fn proc_root_manifest_uses_its_exact_retained_process_view() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_retained");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let pid = std::process::id();
    let locator = PathBuf::from(format!("/proc/{pid}/root{}", so.display()));
    let manifest = manifest_for(&locator);
    let view = ProcessView::open(ProcessViewId::for_test(17), pid).unwrap();

    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[view]).unwrap();
    assert!(pinning.stale.is_empty());
    assert_eq!(pinning.pins.pinned().count(), 1);
}

#[test]
fn proc_root_manifest_rejects_ambiguous_spellings() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_ambiguous");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let pid = std::process::id();
    let canonical = PathBuf::from(format!("/proc/{pid}/root{}", so.display()));
    let base = manifest_for(&canonical);
    let view = ProcessView::open(ProcessViewId::for_test(18), pid).unwrap();
    let directory = so.parent().unwrap();
    let file = so.file_name().unwrap().to_str().unwrap();
    let spellings = [
        format!("/proc/self/root{}", so.display()),
        format!("/proc/thread-self/root{}", so.display()),
        format!("/proc/0{pid}/root{}", so.display()),
        format!("//proc/{pid}/root{}", so.display()),
        format!("/proc/{pid}//root{}", so.display()),
        format!("/proc/{pid}/root/{}", so.display()),
        format!("/proc/{pid}/task/{pid}/root{}", so.display()),
        format!("/proc/{pid}/root/proc/self/root{}", so.display()),
        format!("/proc/{pid}/root{}/./{file}", directory.display()),
        format!("/proc/{pid}/root{}/{file}/../{file}", directory.display()),
    ];

    for path in spellings {
        let mut manifest = base.clone();
        retarget_manifest(&mut manifest, path.clone());
        // Never-stop: an ambiguous spelling becomes a gap, not an abort.
        let pinning =
            pin_manifest_objects_deferred_in_views(&manifest, std::slice::from_ref(&view))
                .expect("ambiguous spelling gaps the object");
        assert_eq!(pinning.pins.pinned().count(), 0, "{path}");
        assert_eq!(pinning.skipped.len(), 1, "{path}");
        assert!(
            pinning.skipped[0]
                .reason
                .contains("canonical /proc/<pid>/root"),
            "{path}: {:?}",
            pinning.skipped
        );
    }
}

#[test]
fn proc_root_parent_alias_cannot_erase_the_retained_view_boundary() {
    let pid = std::process::id();
    let mut manifest = manifest_for(Path::new("/bin/sh"));
    retarget_manifest(&mut manifest, format!("/proc/{pid}/root/../bin/sh"));

    let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest)
        .expect_err("normalization must not turn a proc-root alias into a host locator");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("canonical /proc/<pid>/root")),
        "{errors:?}"
    );
}

#[test]
fn proc_root_prefix_alias_cannot_hide_an_erased_view_boundary() {
    let pid = std::process::id();
    let base = manifest_for(Path::new("/bin/sh"));
    for path in [
        format!("/./proc/{pid}/root/../bin/sh"),
        format!("/tmp/../proc/{pid}/root/../bin/sh"),
        format!("/../proc/{pid}/root/../bin/sh"),
        format!("/./proc/{pid}/root/../../../bin/sh"),
    ] {
        let mut manifest = base.clone();
        retarget_manifest(&mut manifest, path.clone());
        let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest)
            .expect_err("a prefixed proc-root alias must not become a host locator");
        assert!(
            errors
                .iter()
                .any(|error| error.contains("canonical /proc/<pid>/root")),
            "{path}: {errors:?}"
        );
    }
}

#[test]
fn proc_root_manifest_rejects_a_pid_not_in_the_retained_views() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_wrong_view");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let locator = PathBuf::from(format!("/proc/{}/root{}", child.id(), so.display()));
    let manifest = manifest_for(&locator);
    let observer = ProcessView::open(ProcessViewId::for_test(19), std::process::id()).unwrap();

    // Never-stop: an unauthorized locator gaps the object, siblings continue.
    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[observer])
        .expect("wrong-view locator gaps the object");
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0]
            .reason
            .contains("no exact retained process view"),
        "{:?}",
        pinning.skipped
    );
}

#[test]
fn proc_root_manifest_rejects_a_stale_retained_process_view() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_proc_root_stale_view");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let mut child = Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let locator = PathBuf::from(format!("/proc/{}/root{}", child.id(), so.display()));
    let manifest = manifest_for(&locator);
    let view = ProcessView::open(ProcessViewId::for_test(20), child.id()).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();

    // Never-stop: a stale view gaps the object, siblings continue.
    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[view])
        .expect("stale view gaps the object");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0].reason.contains("exited"),
        "{:?}",
        pinning.skipped
    );
}

#[test]
fn ordinary_host_manifest_behavior_is_unchanged_with_retained_views() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views;

    let d = tmpdir("manifest_pinning_host_with_views");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let manifest = manifest_for(&so);
    let view = ProcessView::open(ProcessViewId::for_test(21), std::process::id()).unwrap();

    let pinning = pin_manifest_objects_deferred_in_views(&manifest, &[view]).unwrap();
    assert!(pinning.stale.is_empty());
    assert_eq!(pinning.pins.pinned().count(), 1);
}

#[test]
fn ordinary_host_manifest_forwards_mountinfo_budget() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views_with_budget;

    let d = tmpdir("manifest_pinning_host_mountinfo_budget");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let manifest = manifest_for(&so);
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 0,
    });
    // Never-stop: budget exhaustion gaps the object, siblings continue.
    let pinning = pin_manifest_objects_deferred_in_views_with_budget(&manifest, &[], &mut budget)
        .expect("exhausted budget gaps the object");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0].reason.contains("attempted-I/O ceiling"),
        "{:?}",
        pinning.skipped
    );
    assert_eq!(budget.attempted_io_bytes(), 0);
}

#[test]
fn retained_view_manifest_forwards_mountinfo_budget() {
    use p11scope::discovery::identity::pin_manifest_objects_deferred_in_views_with_budget;

    let d = tmpdir("manifest_pinning_retained_mountinfo_budget");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let pid = std::process::id();
    let locator = PathBuf::from(format!("/proc/{pid}/root{}", so.display()));
    let manifest = manifest_for(&locator);
    let view = ProcessView::open(ProcessViewId::for_test(22), pid).unwrap();
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: 0,
    });
    // Never-stop: budget exhaustion gaps the object, siblings continue.
    let pinning =
        pin_manifest_objects_deferred_in_views_with_budget(&manifest, &[view], &mut budget)
            .expect("exhausted budget gaps the object");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0].reason.contains("attempted-I/O ceiling"),
        "{:?}",
        pinning.skipped
    );
    assert_eq!(budget.attempted_io_bytes(), 0);
}

#[test]
fn a_missing_locator_is_stale_but_malformed_is_invalid_and_other_open_failures_are_gapped() {
    use p11scope::discovery::identity::{
        ManifestPinError, ManifestStaleReason, pin_manifest_objects_deferred,
    };

    let d = tmpdir("manifest_pinning_typed_open_stale");
    let so = cc_so(&d, "gone", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    std::fs::remove_file(&so).unwrap();
    let pinned = pin_manifest_objects_deferred(&m).expect("ENOENT is decided after scanning");
    assert_eq!(pinned.stale.len(), 1);
    assert_eq!(pinned.stale[0].reason, ManifestStaleReason::OpenStale);

    let mut malformed = m.clone();
    malformed.module_path = "relative.so".into();
    assert!(matches!(
        pin_manifest_objects_deferred(&malformed),
        Err(ManifestPinError::Invalid(_))
    ));

    let directory = d.join("not-a-file");
    std::fs::create_dir_all(&directory).unwrap();
    let mut non_regular = manifest_for(&PathBuf::from("/bin/sh"));
    non_regular.module_path = directory.display().to_string();
    non_regular.objects[0].path = directory.display().to_string();
    non_regular.provenance_objects[0].path = directory.display().to_string();
    // Never-stop: a non-regular object gaps, siblings continue.
    let pinning = pin_manifest_objects_deferred(&non_regular).expect("non-regular object gaps");
    assert_eq!(pinning.pins.pinned().count(), 0);
    assert_eq!(pinning.skipped.len(), 1);
}

#[test]
fn vanished_object_is_refused() {
    let d = tmpdir("manifest_pinning_gone");
    let so = cc_so(&d, "gone", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    std::fs::remove_file(&so).unwrap();
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert_eq!(err.len(), 1);
}

#[test]
fn non_reusable_identity_is_refused_even_if_unchanged() {
    let d = tmpdir("manifest_pinning_unreusable");
    let so = cc_so(&d, "unreusable", "int f(void){return 1;}\n");
    let mut m = manifest_for(&so);
    m.objects[0].identity = ObjectIdentity {
        kind: IdentityKind::Unavailable,
        value: None,
        sha256: None,
        reusable: false,
        note: Some("read failed".into()),
    };
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("not reusable"), "{err:?}");
}
