/// A manifest records the `{device, inode}` its provider had on the host it was
/// made on. Inode reuse after a rebuild is enough for that pair to collide with a
/// *live* pin of an unrelated file — and the by-key lookup in `Session::start` is
/// consulted first, so the collision wins and the manifest's offsets are applied
/// to the wrong file. The mirror of the unpinned-entry hazard above.
#[test]
fn a_stale_recorded_identity_never_resolves_to_another_objects_pin() {
    let (_, mut pins) = pinned_owned_fixture();
    let collision = pins.pinned().next().unwrap().key;

    // A second, unrelated file.
    let dir = tempfile::tempdir().unwrap();
    let provider = dir.path().join("provider.so");
    std::fs::copy("/bin/sh", &provider).unwrap();
    let path = provider.display().to_string();
    let own = pin_as_manifest_object(&path);

    let mut m = manifest_naming(&path, Some("11".repeat(32)));
    // The stale pair, here colliding with the live pin of a different file.
    m.provenance_objects[0].device_major = collision.device.major;
    m.provenance_objects[0].device_minor = collision.device.minor;
    m.provenance_objects[0].inode = collision.inode;

    retarget_to_pins(&mut m, &[], &pins, &own);
    pins.absorb(own);

    let plan = plan::build_from_sources(&[], std::slice::from_ref(&m), &pins);
    let attach = pins.attach_path_for(plan.slots[0].object).unwrap();
    assert_eq!(
        std::fs::metadata(&attach).unwrap().ino(),
        std::fs::metadata(&provider).unwrap().ino(),
        "a manifest slot must attach into its own object, never into whatever \
             live pin happens to share the identity it recorded"
    );
}
/// `p11scope-discover` writes `objects[].path` as the `--module` argument was
/// spelled and `provenance_objects[].path` as `/proc/self/maps` renders it — the
/// resolved target. Any provider named through a symlink (`libykcs11.so` →
/// `.so.2.x`, usrmerge `/lib` → `/usr/lib`) therefore has two different pathnames
/// in one manifest, and a retarget that looked the pin up by the provenance path
/// would find none: the recorded pair would survive into the plan, which either
/// resolves to an unrelated file that shares it or fails to resolve at all.
#[test]
fn a_manifest_naming_its_object_and_its_provenance_differently_is_still_retargeted() {
    let (_, mut pins) = pinned_owned_fixture();
    let collision = pins.pinned().next().unwrap().key;

    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("provider.so.2.4");
    std::fs::copy("/bin/sh", &real).unwrap();
    let link = dir.path().join("provider.so");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (link_path, real_path) = (link.display().to_string(), real.display().to_string());

    let own = pin_as_manifest_object(&link_path);
    pins.absorb(pin_as_manifest_object(&link_path));

    // A pair nothing pins (a manifest reused after a rebuild — the case pinning
    // exists to support), then one colliding with a live pin of another file.
    for recorded in [
        ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: 0xffff,
                minor: 0xffff,
            },
            inode: u64::MAX,
        },
        collision,
    ] {
        let mut m = manifest_naming(&link_path, Some("11".repeat(32)));
        m.provenance_objects[0].path = real_path.clone();
        m.provenance_objects[0].device_major = recorded.device.major;
        m.provenance_objects[0].device_minor = recorded.device.minor;
        m.provenance_objects[0].inode = recorded.inode;

        retarget_to_pins(&mut m, &[], &pins, &own);

        let plan = plan::build_from_sources(&[], std::slice::from_ref(&m), &pins);
        let attach = pins.attach_path_for(plan.slots[0].object).expect(
            "a manifest whose recorded identity is not the live one must still \
                 resolve - that reuse is what pinning by build-id and sha256 is for",
        );
        assert_eq!(
            std::fs::metadata(&attach).unwrap().ino(),
            std::fs::metadata(&real).unwrap().ino(),
            "recorded {recorded:?} must not decide what gets attached"
        );
    }
}
/// The glue that picks among the four §4.12 outcomes: which scanned module a
/// manifest is talking about, and whether the bytes agree.
#[test]
fn scan_view_matches_by_hash_then_path_and_needs_a_pin() {
    let (modules, pinned) = pinned_owned_fixture();
    let summary = pinned.pinned().next().unwrap();
    let (path, sha) = (summary.path.to_string(), summary.sha256.to_string());

    let m = manifest_naming(&path, Some(sha.clone()));
    let own = pin_as_manifest_object(&path);
    let view = scan_view(&m, &modules, &pinned, &own).expect("mapped and pinned");
    assert_eq!(view.modules[0].key, summary.key);
    assert!(view.agrees, "the recorded sha256 is the pinned one");
    let manifest_target = manifest_targets(&m, &own).unwrap();
    assert_eq!(manifest_target.len(), 1);
    let (manifest_target, (_, manifest_offset)) = manifest_target.iter().next().unwrap();
    assert_eq!(*manifest_offset, 0x40);
    assert_eq!(
        own.summary(*manifest_target).unwrap().path,
        path,
        "manifest targets resolve through their exact opened pin"
    );
    assert_eq!(
        scanned_targets(&view.modules, &pinned),
        Some(BTreeSet::new()),
        "our own executable publishes no PKCS#11 table"
    );

    // Same path, different bytes: §4.12's identity mismatch.
    let stale = manifest_naming(&path, Some("22".repeat(32)));
    assert_eq!(
        scan_view(&stale, &modules, &pinned, &own).map(|view| view.agrees),
        Some(false)
    );

    // Mapped but never pinned: nothing to compare against, so nothing corroborates
    // it — the trigger condition for the unpinned-slot bug above.
    let unpinned = manifest_naming(&path, Some(sha));
    assert!(
        scan_view(&unpinned, &modules, &PinnedObjects::empty(), &own).is_none(),
        "a module with no pin has no hash to agree or disagree with"
    );

    // A manifest for something the target does not map at all.
    let elsewhere = manifest_naming("/opt/not-mapped.so", Some("33".repeat(32)));
    assert!(scan_view(&elsewhere, &modules, &pinned, &PinnedObjects::empty()).is_none());
}
#[test]
fn scan_view_does_not_choose_the_first_byte_identical_ordinary_file() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first.so");
    let intended = dir.path().join("intended.so");
    std::fs::copy("/bin/sh", &first).unwrap();
    std::fs::copy("/bin/sh", &intended).unwrap();
    let as_module = |path: &Path| {
        let file = scopekit_heldfile::open_object(path).unwrap();
        let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId::for_test(0),
            mount_namespace: current_mount_namespace(),
            key: ObjectKey {
                device: scopekit_procfs::maps::Device {
                    major: key.device_major,
                    minor: key.device_minor,
                },
                inode: key.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        }
    };
    let modules = vec![as_module(&first), as_module(&intended)];
    let (pinned, skipped) = pin_scanned_objects(
        std::process::id(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    let intended_sha = pinned
        .pinned()
        .find(|pin| pin.key == modules[1].key)
        .unwrap()
        .sha256
        .to_string();
    let intended_path = intended.display().to_string();
    let manifest = manifest_naming(&intended_path, Some(intended_sha));
    let own = pin_as_manifest_object(&intended_path);

    let view = scan_view(&manifest, &modules, &pinned, &own).expect("mapped object");
    assert!(view.agrees);
    assert_eq!(
        view.modules[0].path, modules[1].path,
        "digest equality selected the first distinct ordinary file"
    );
}

#[test]
fn byte_identical_distinct_entry_objects_conflict_and_attach_the_union() {
    use crate::discovery::scan::ScannedTable;
    use p11scope_manifest::manifest::{
        Acquisition, FunctionRecord, ObjectRecord, ProvenanceObject, SurfaceRecord, SurfaceSource,
        Version, WalkOutcome,
    };

    let dir = tempfile::tempdir().unwrap();
    let module_path = dir.path().join("module.so");
    let scanned_target_path = dir.path().join("scanned-target.so");
    let manifest_target_path = dir.path().join("manifest-target.so");
    for path in [&module_path, &scanned_target_path, &manifest_target_path] {
        crate::discovery::identity::write_fixture_library(path);
    }

    let opened = |path: &Path| {
        let file = scopekit_heldfile::open_object(path).unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
        (mapping, inspected)
    };
    let (module_mapping, module_inspected) = opened(&module_path);
    let (scanned_mapping, scanned_inspected) = opened(&scanned_target_path);
    let (manifest_mapping, manifest_inspected) = opened(&manifest_target_path);
    assert_eq!(
        scanned_inspected.identity.sha256, manifest_inspected.identity.sha256,
        "the witness requires equal bytes"
    );
    assert_ne!(
        scanned_mapping.inode, manifest_mapping.inode,
        "the witness requires distinct opened objects"
    );
    let offset = crate::discovery::identity::function_places(&scanned_inspected)[0];
    let key = |mapping: p11scope_manifest::identity::MappingFileKey| ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        inode: mapping.inode,
    };
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: current_mount_namespace(),
        key: key(module_mapping),
        path: module_path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: Some(ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Initialize",
                object: key(scanned_mapping),
                object_path: scanned_target_path.display().to_string(),
                file_offset: offset,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: Some(0),
            // A table no getter returned would only be a guess.
            live_return: true,
            manifest_supported: false,
            extension_impossible: false,
        }],
        interfaces: vec![],
    };
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let (mut scan_pins, skipped) = pin_scanned_objects(
        std::process::id(),
        std::slice::from_ref(&module),
        &mut budget,
    )
    .unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");

    let object = |id, path: &Path, identity| ObjectRecord {
        id,
        path: path.display().to_string(),
        identity,
    };
    let provenance = |path: &Path,
                      mapping: p11scope_manifest::identity::MappingFileKey,
                      identity| ProvenanceObject {
        path: path.display().to_string(),
        device_major: mapping.device_major,
        device_minor: mapping.device_minor,
        inode: mapping.inode,
        identity,
    };
    let mut manifest = Manifest {
        schema: SCHEMA.into(),
        module_path: module_path.display().to_string(),
        objects: vec![
            object(0, &module_path, module_inspected.identity.clone()),
            object(
                1,
                &manifest_target_path,
                manifest_inspected.identity.clone(),
            ),
        ],
        provenance_objects: vec![
            provenance(&module_path, module_mapping, module_inspected.identity),
            provenance(
                &manifest_target_path,
                manifest_mapping,
                manifest_inspected.identity,
            ),
        ],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions: pkcs11_module::FUNCTION_LIST_FIELDS
                .iter()
                .map(|field| FunctionRecord {
                    name: field.name.into(),
                    resolution: Resolution::Resolved {
                        object: 1,
                        file_offset: offset,
                    },
                })
                .collect(),
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: Default::default(),
        getters: Vec::new(),
    };
    let manifest_pins = pin_manifest_objects(&manifest).unwrap();
    let view = scan_view(
        &manifest,
        std::slice::from_ref(&module),
        &scan_pins,
        &manifest_pins,
    )
    .expect("the module itself exact-matches");
    let scanned_targets = scanned_targets(&view.modules, &scan_pins).unwrap();
    let manifest_targets = manifest_targets(&manifest, &manifest_pins).unwrap();
    let outcome = corroborate(
        false,
        Some(view.agrees),
        scan_pins.exactly_same_targets(&scanned_targets, &manifest_pins, &manifest_targets),
        scanned_targets.is_empty(),
    );
    assert_eq!(
        outcome,
        Corroboration::Conflict,
        "equal digest/offset must not suppress a distinct opened target"
    );

    retarget_to_pins(&mut manifest, &view.modules, &scan_pins, &manifest_pins);
    assert!(scan_pins.absorb(manifest_pins).is_empty());
    let (modules, _, uncertainty) =
        reconcile_scanned_modules(std::slice::from_ref(&module), &mut scan_pins);
    assert!(uncertainty.is_empty(), "{uncertainty:?}");
    let plan = plan::build_from_sources(&modules, &[manifest], &scan_pins);
    assert_eq!(plan.slots.len(), 2, "both exact opened targets must attach");
    assert_eq!(
        plan.slots
            .iter()
            .map(|slot| slot.object)
            .collect::<BTreeSet<_>>()
            .len(),
        2,
        "the union must retain two distinct capture-local identities"
    );
    let mut counters = DiscoveryCounters {
        conflicts: 1,
        ..DiscoveryCounters::default()
    };
    counters
        .corroboration
        .push(([modules[0].object].into_iter().collect(), "conflict"));
    assert_eq!(
        discovery_evidence(
            &plan,
            &scan_pins,
            &counters,
            &crate::prearm_module::PrearmState::empty(),
            &BTreeMap::new()
        )
        .0
        .conflicts,
        1,
        "the conflict is the bounded evidence that forces PARTIAL"
    );
}

/// Retargeting adopts the identity of the object the scan matched — never some
/// other pin that happens to hash the same (an earlier manifest's copy of the
/// same bytes, which the target may not map at all).
#[test]
fn retargeting_only_adopts_the_matched_scanned_object() {
    let (modules, pinned) = pinned_owned_fixture();
    let summary = pinned.pinned().next().unwrap();
    let (path, sha) = (summary.path.to_string(), summary.sha256.to_string());
    let mut m = manifest_naming(&path, Some(sha.clone()));
    m.provenance_objects[0].inode = 1;
    m.provenance_objects[0].device_major = 99;

    let own = pin_as_manifest_object(&path);
    retarget_to_pins(&mut m, &[&modules[0]], &pinned, &own);
    assert_eq!(m.provenance_objects[0].inode, summary.key.inode);
    assert_eq!(
        m.provenance_objects[0].device_major,
        summary.key.device.major
    );

    // The same bytes pinned under an identity the scan did not see must not be
    // adopted: a decoy module the matched scan never named.
    let decoy = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: current_mount_namespace(),
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 0, minor: 0 },
            inode: 7,
        },
        path: "/opt/decoy.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let mut m = manifest_naming(&path, Some(sha));
    m.provenance_objects[0].inode = 1;
    retarget_to_pins(&mut m, &[&decoy], &pinned, &own);
    assert_eq!(
        m.provenance_objects[0].inode, summary.key.inode,
        "no pin of the decoy exists, so the manifest's own exact pin is retained"
    );
}

/// A minimal schema-current manifest naming one object with one resolved function.
fn manifest_naming(path: &str, sha256: Option<String>) -> Manifest {
    use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
    use p11scope_manifest::manifest::*;
    let identity = ObjectIdentity {
        kind: IdentityKind::GnuBuildId,
        value: Some("aa".into()),
        sha256,
        reusable: true,
        note: None,
    };
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: path.to_string(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.to_string(),
            identity: identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path: path.to_string(),
            device_major: 8,
            device_minor: 1,
            inode: 42,
            identity,
        }],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: None,
            walk: WalkOutcome::Full,
            functions: vec![FunctionRecord {
                name: "C_Sign".into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: 0x40,
                },
            }],
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: Default::default(),
        getters: Vec::new(),
    }
}

/// A getter-only manifest claims only where its getters are. A decoded
/// table that holds one there corroborates it; a scan that decoded other
/// targets (a table published by the other getter, or none yet) leaves it
/// uncorroborated, never a conflict. The identity check is unchanged, and
/// `targets_agree` is asked in the getter-only sense.
fn answer(agree: bool) -> ScanAnswer {
    match agree {
        true => ScanAnswer::Confirms,
        false => ScanAnswer::Contradicts,
    }
}

#[test]
fn getter_only_manifest_corroboration_outcomes() {
    assert_eq!(
        corroborate_manifest(true, false, Some(true), answer, false),
        Corroboration::Agreed
    );
    assert_eq!(
        corroborate_manifest(true, false, Some(true), |_| ScanAnswer::Contradicts, false),
        Corroboration::Uncorroborated
    );
    assert_eq!(
        corroborate_manifest(true, false, Some(true), |_| ScanAnswer::Contradicts, true),
        Corroboration::Uncorroborated
    );
    assert_eq!(
        corroborate_manifest(true, false, Some(false), |_| ScanAnswer::Confirms, false),
        Corroboration::IdentityMismatch
    );
    assert_eq!(
        corroborate_manifest(true, false, None, |_| ScanAnswer::Contradicts, false),
        Corroboration::Uncorroborated
    );
    // A manifest that walks a table keeps the exact-set rule.
    assert_eq!(
        corroborate_manifest(false, false, Some(true), answer, false),
        Corroboration::Conflict
    );
}

/// The outcomes of spec §4.12, which decide whether `--manifest` is a safe
/// fallback or a trapdoor. Each one changes what is attached and what the
/// capture claims about it.
#[test]
fn the_corroboration_outcomes() {
    // 1. Not mapped in scope: the manifest stands on its own.
    assert_eq!(
        corroborate(false, None, false, true),
        Corroboration::Uncorroborated
    );
    // 2. Mapped, same {object, offset} set: corroborated.
    assert_eq!(
        corroborate(false, Some(true), true, false),
        Corroboration::Agreed
    );
    // 3. Mapped, the sets differ: a conflict (the caller attaches the union).
    assert_eq!(
        corroborate(false, Some(true), false, false),
        Corroboration::Conflict
    );
    // 3b. Mapped and identity-matched, but the scan decoded no table at all:
    // the documented use of `--manifest`, not two sources contradicting each
    // other. Reported as uncorroborated, never as a disagreement.
    assert_eq!(
        corroborate(false, Some(true), false, true),
        Corroboration::ScanEmpty
    );
    // Two empty sets are not a scan-empty case: nothing was recorded either.
    assert_eq!(
        corroborate(false, Some(true), true, true),
        Corroboration::Agreed
    );
    // 4. Mapped, but the bytes are not the ones the manifest recorded.
    assert_eq!(
        corroborate(false, Some(false), true, false),
        Corroboration::IdentityMismatch
    );
    // A scan that could not read memory found no tables to disagree with, so it
    // never turns a usable manifest into a conflict or a mismatch.
    for identity in [None, Some(true), Some(false)] {
        assert_eq!(
            corroborate(true, identity, false, true),
            Corroboration::Uncorroborated,
            "{identity:?}"
        );
    }
}

/// A pod's processes live in the container cgroups below the pod directory;
/// capture scope already includes every descendant, so discovery must too.
#[test]
fn cgroup_walk_follows_the_retained_directory_not_a_replaced_path() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("target.scope");
    let impostor = root.path().join("impostor.scope");
    std::fs::create_dir_all(real.join("leaf.scope")).unwrap();
    std::fs::create_dir(&impostor).unwrap();
    std::fs::write(real.join("cgroup.procs"), "11\n").unwrap();
    std::fs::write(real.join("leaf.scope/cgroup.procs"), "22\n").unwrap();
    std::fs::write(impostor.join("cgroup.procs"), "99\n").unwrap();
    let scope = crate::scope::cgroup(&real).unwrap();
    let stash = root.path().join("moved.scope");
    std::fs::rename(&real, &stash).unwrap();
    std::fs::rename(&impostor, &real).unwrap();

    let (pids, lost) = scope_pids(&scope);

    assert_eq!(pids, vec![11, 22], "the retained fd's descendants, not 99");
    assert!(!pids.contains(&99));
    assert_eq!(lost, vec![]);
}

#[test]
fn cgroup_walk_reports_losses_under_the_operator_path_not_a_proc_fd_path() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("target.scope");
    let leaf = real.join("leaf.scope");
    std::fs::create_dir_all(&leaf).unwrap();
    std::fs::write(real.join("cgroup.procs"), "11\n").unwrap();
    std::fs::create_dir(leaf.join("cgroup.procs")).unwrap();
    let scope = crate::scope::cgroup(&real).unwrap();

    let (pids, lost) = scope_pids(&scope);

    assert_eq!(pids, vec![11]);
    assert_eq!(
        lost.len(),
        1,
        "the directory cannot be read as text: {lost:?}"
    );
    assert_eq!(lost[0].subject, leaf.display().to_string());
    assert!(!format!("{lost:?}").contains("/proc/self/fd"));
}

/// A member outside this observer's PID namespace is listed as 0
/// in cgroup.procs: loud (a loss naming the namespace cause), never
/// a pid 0 to scan — pid 0 reads as provably dead downstream, so a
/// silent zero would let a nested `--cgroup` capture mistake
/// invisibility for absence (DR-K8S-5 carve-out soundness).
#[test]
fn cgroup_walk_reports_zero_listed_members_as_invisible_losses() {
    let root = tempfile::tempdir().unwrap();
    let leaf = root.path().join("container.scope");
    std::fs::create_dir(&leaf).unwrap();
    std::fs::write(root.path().join("cgroup.procs"), "11\n0\n0\n").unwrap();
    std::fs::write(leaf.join("cgroup.procs"), "22\n").unwrap();
    let scope = crate::scope::cgroup(root.path()).unwrap();
    let (pids, lost) = scope_pids(&scope);
    assert_eq!(pids, vec![11, 22], "zero entries are not pids to scan");
    assert_eq!(
        lost.len(),
        1,
        "one loss for the invisible members: {lost:?}"
    );
    assert!(lost[0].reason.contains("listed as 0"), "{lost:?}");
    assert!(lost[0].reason.contains("PID namespace"), "{lost:?}");
    assert_eq!(
        lost[0].subject,
        format!("{}/", root.path().display()),
        "the loss names the operator path of the cgroup that listed them"
    );
}

#[test]
fn cgroup_scope_collects_pids_from_every_descendant() {
    let root = tempfile::tempdir().unwrap();
    let leaf = root.path().join("kubepods.slice").join("container.scope");
    std::fs::create_dir_all(&leaf).unwrap();
    std::fs::write(root.path().join("cgroup.procs"), "11\n").unwrap();
    std::fs::write(leaf.join("cgroup.procs"), "22\n33\n\n22\n").unwrap();
    let scope = crate::scope::cgroup(root.path()).unwrap();
    let (pids, lost) = scope_pids(&scope);
    assert_eq!(pids, vec![11, 22, 33], "deduplicated, descendants included");
    assert_eq!(lost, vec![], "every directory was readable");
    assert_eq!(scope_pids(&Scope::Pid(7)).0, vec![7]);

    // A cgroup that is gone by the time the walk reaches it — container
    // cgroups churn constantly, and one is removable only when empty — held
    // no process to lose, on either read. Claiming otherwise would publish a
    // false loss and force PARTIAL on ordinary pod turnover.
    let vanished = tempfile::tempdir().unwrap();
    let vanished_scope = crate::scope::cgroup(vanished.path()).unwrap();
    std::fs::remove_dir(vanished.path()).unwrap();
    let (pids, lost) = scope_pids(&vanished_scope);
    assert_eq!(pids, Vec::<u32>::new());
    assert_eq!(lost, vec![], "a cgroup that no longer exists is not a loss");

    // A subtree the observer cannot read is not an empty subtree: the
    // processes in it were never listed, so their providers were never
    // discovered, and nothing else in the document would say so. An *absent*
    // cgroup.procs (the intermediate directory above) is not a loss — it is
    // not a cgroup — which is why the first assertion above sees none.
    //
    // Root reads a mode-000 directory, so the denial is not reproducible
    // there. Both configurations assert — a test that steps aside under the
    // very privilege level the gates run at is a green that proves nothing.
    // Which claim applies is decided by what this process can actually do
    // rather than by its uid: root with CAP_DAC_OVERRIDE dropped is denied
    // like anyone else, and would fail a uid-based branch for the wrong
    // reason.
    use std::os::unix::fs::PermissionsExt as _;
    let mut permissions = std::fs::metadata(&leaf).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&leaf, permissions).unwrap();
    let denied = std::fs::read_dir(&leaf).is_err();
    let (pids, lost) = scope_pids(&scope);
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !denied {
        assert_eq!(
            pids,
            vec![11, 22, 33],
            "the mode change denied this observer nothing, so nothing is missed"
        );
        assert_eq!(lost, vec![], "nothing was denied, so nothing is a loss");
        return;
    }
    assert_eq!(pids, vec![11], "only the readable cgroup's process");
    assert_eq!(
        lost.len(),
        2,
        "the file and the listing both failed: {lost:?}"
    );
    assert!(
        lost.iter().all(|s| s.subject.ends_with("container.scope")),
        "{lost:?}"
    );
    assert!(
        lost.iter().any(|s| s.reason.contains("cgroup.procs"))
            && lost.iter().any(|s| s.reason.contains("never discovered")),
        "{lost:?}"
    );
}

#[test]
fn system_scope_sweeps_proc_for_sorted_unique_tgids() {
    // No cgroup path is consulted: the whole machine is the membership.
    let (pids, lost) = scope_pids(&Scope::System);
    assert_eq!(lost, vec![], "a listable /proc loses nothing: {lost:?}");
    assert!(
        pids.contains(&std::process::id()),
        "the sweep must see its own observer"
    );
    assert!(pids.contains(&1), "pid 1 always exists");
    let mut sorted = pids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(pids, sorted, "sorted and deduplicated");
    assert_eq!(scope_label(&Scope::System), "system");
}

fn merged_object(sources: Vec<&'static str>) -> render::ObjectSummary {
    render::ObjectSummary {
        identity: None,
        dev: (0, 30),
        ino: 12_043_768,
        sha256: Some("5f48fcc1".into()),
        path: "/tmp/freeze-provider.so".into(),
        build_id: Some("23a2c057".into()),
        identity_source: "mountinfo",
        note: None,
        sources,
    }
}

fn merged_module(sources: Vec<&'static str>) -> render::DiscoveredModule {
    render::DiscoveredModule {
 identity: None,
        early_use: Default::default(),
        replaced: false,
        id: plan::ModuleId(0),
        admission_class: None,
        dev: (0, 30),
        ino: 12_043_768,
        sha256: Some("5f48fcc1".into()),
        path: "/tmp/freeze-provider.so".into(),
        build_id: Some("23a2c057".into()),
        layer: None,
        objects: vec![merged_object(sources.clone())],
        sources,
        corroborated: false,
        corroboration: vec!["uncorroborated"],
        tables: Vec::new(),
        interfaces: 0,
        skipped: Vec::new(),
        watch: None,
        attached_at_ns: None,
        unobserved_windows: None,
        coverage_retired_folded: None,
        first_attached_at_ns: None,
        first_attach_points: None,
        first_loaded_by: None,
    }
}

/// A manifest-first module that the scan only reaches later is the one
/// arrival order an append-union renders as `["manifest", "scan"]`, which
/// is outside the schema's three legal arrays
/// (docs/schema/observed-profile-v3.md: "in that canonical order").
#[test]
fn a_later_scan_merges_into_a_manifest_module_in_canonical_source_order() {
    let mut retained = merged_module(vec!["manifest"]);
    merge_discovered_module(&mut retained, merged_module(vec!["scan", "manifest"]));
    assert_eq!(retained.sources, vec!["scan", "manifest"]);
}

/// `objects[]` is "every object this module's planned slots attach into" —
/// one entry per object. A source set that grows between snapshots is the
/// same physical object described better, not a second one.
#[test]
fn one_physical_object_keeps_one_objects_entry_across_a_source_change() {
    let mut retained = merged_module(vec!["manifest"]);
    merge_discovered_module(&mut retained, merged_module(vec!["scan", "manifest"]));
    assert_eq!(
        retained.objects,
        vec![merged_object(vec!["scan", "manifest"])]
    );
}

/// The numbers and the path of an object are others when the container ends that
/// was there first. It is still one entry; a copy with the same numbers is not.
#[test]
fn one_file_keeps_one_objects_entry_when_a_container_ends() {
    use crate::discovery::identity::KernelFileIdentity;
    let identity = Some(KernelFileIdentity::scripted(0, 30, 12_043_768));
    let mut retained = merged_module(vec!["scan"]);
    retained.objects[0].identity = identity;
    let first = retained.objects[0].clone();
    let mut later = merged_module(vec!["scan", "manifest"]);
    later.objects[0].identity = identity;
    later.objects[0].dev = (0, 31);
    later.objects[0].path = "/other/freeze-provider.so".into();
    merge_discovered_module(&mut retained, later.clone());
    assert_eq!(retained.objects.len(), 1);
    assert_eq!(
        (retained.objects[0].dev, &retained.objects[0].path),
        (first.dev, &first.path)
    );
    assert_eq!(retained.objects[0].sources, vec!["scan", "manifest"]);
    later.objects[0].dev = first.dev;
    later.objects[0].sha256 = Some("other bytes".into());
    merge_discovered_module(&mut retained, later);
    assert_eq!(retained.objects.len(), 2);
}

/// Two genuinely different objects still both appear.
#[test]
fn distinct_objects_are_never_coalesced_by_the_source_union() {
    let mut retained = merged_module(vec!["scan"]);
    let mut incoming = merged_module(vec!["manifest"]);
    incoming.objects[0].ino = 999;
    merge_discovered_module(&mut retained, incoming);
    assert_eq!(retained.objects.len(), 2);
    assert_eq!(retained.sources, vec!["scan", "manifest"]);
}

/// The retained record takes the fresher incoming deciding class: early
/// evidence may show a closure array as heuristic before all its lookalike
/// tables decode. Incoming `None` keeps the retained class.
#[test]
fn retained_module_takes_the_fresher_incoming_admission_class() {
    let mut retained = merged_module(vec!["scan"]);
    retained.admission_class = Some("heuristic");
    let mut incoming = merged_module(vec!["scan"]);
    incoming.admission_class = Some("closure_array");
    merge_discovered_module(&mut retained, incoming);
    assert_eq!(retained.admission_class, Some("closure_array"));

    let mut retained = merged_module(vec!["scan"]);
    retained.admission_class = Some("heuristic");
    let mut incoming = merged_module(vec!["scan"]);
    incoming.admission_class = None;
    merge_discovered_module(&mut retained, incoming);
    assert_eq!(retained.admission_class, Some("heuristic"));
}
