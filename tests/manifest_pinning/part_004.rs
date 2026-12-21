
#[test]
fn relative_and_duplicate_manifest_objects_are_refused() {
    let d = tmpdir("manifest_pinning_structure");
    let so = cc_so(&d, "structure", "int f(void){return 1;}\n");
    let mut m = manifest_for(&so);
    m.module_path = "structure.so".into();
    m.objects[0].path = "structure.so".into();
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter().any(|problem| problem.contains("absolute")),
        "{err:?}"
    );

    let mut m = manifest_for(&so);
    m.objects.push(m.objects[0].clone());
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("duplicate object id")),
        "{err:?}"
    );
}

#[test]
fn symlink_is_pinned_and_non_executable_offsets_are_refused() {
    let d = tmpdir("manifest_pinning_target_shape");
    let so = cc_so(&d, "target", "int f(void){return 1;}\n");
    let link = d.join("target-link.so");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&so, &link).unwrap();
    let mut symlink_manifest = manifest_for(&so);
    symlink_manifest.module_path = link.display().to_string();
    symlink_manifest.objects[0].path = link.display().to_string();
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&symlink_manifest).unwrap();
    // Note the shape: `objects[0].path` is the symlink the operator named, while
    // `provenance_objects[0].path` is what a mapping of it shows — the two pathnames
    // in one manifest that `p11scope-discover` produces for any provider named
    // through a symlink. A pin is filed under the *object's* path and keyed by the
    // identity that path resolves to; `main.rs::retarget_to_pins` relies on exactly
    // that pairing to replace a stale recorded identity with the live one.
    let summary = pinned.pinned().next().expect("one object is pinned");
    assert_eq!(pinned.pinned().count(), 1);
    assert_eq!(summary.path, symlink_manifest.objects[0].path);
    assert_ne!(summary.path, symlink_manifest.provenance_objects[0].path);
    assert_eq!(summary.key, manifest_key(&link));
    let attach = pinned
        .attach_path_for(summary.id)
        .expect("a symlinked object is pinned by the identity it resolves to");
    let replacement = cc_so(&d, "replacement", "int f(void){return 2;}\n");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&replacement, &link).unwrap();
    let pinned_metadata = std::fs::metadata(&attach).unwrap();
    let original_metadata = std::fs::metadata(&so).unwrap();
    let replacement_metadata = std::fs::metadata(&replacement).unwrap();
    assert_eq!(
        (pinned_metadata.dev(), pinned_metadata.ino()),
        (original_metadata.dev(), original_metadata.ino())
    );
    assert_ne!(
        (pinned_metadata.dev(), pinned_metadata.ino()),
        (replacement_metadata.dev(), replacement_metadata.ino())
    );

    let mut offset_manifest = manifest_for(&so);
    let non_executable_offset = first_non_executable_offset(&so);
    offset_manifest.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 2, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: if field.name == "C_Initialize" {
                        non_executable_offset
                    } else {
                        first_executable_offset(&so)
                    },
                },
            })
            .collect(),
    };
    let err = p11scope::discovery::identity::pin_manifest_objects(&offset_manifest).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("executable ELF segment")),
        "{err:?}"
    );

    let mut selection_offset_manifest = manifest_for(&so);
    selection_offset_manifest.selection_evidence = queried_selection_matrix();
    selection_offset_manifest.selection_evidence.tables = vec![SelectionTable {
        id: 0,
        version: Version { major: 3, minor: 0 },
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS.iter())
            .map(|field| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: if field.name == "C_Initialize" {
                        non_executable_offset
                    } else {
                        first_executable_offset(&so)
                    },
                },
            })
            .collect(),
        semantic_authorized: false,
    }];
    let query = &mut selection_offset_manifest.selection_evidence.queries[4];
    query.rv = 0;
    query.result = Some(SelectionResult {
        name: SelectionNameClass::ExactStandard,
        version: SelectionVersionClass::V3_0,
        flags: 0,
    });
    query.selection_table = Some(0);
    query.authority = SelectionAuthority::SelectionCountOnly;
    let err = p11scope::discovery::identity::pin_manifest_objects(&selection_offset_manifest)
        .unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("executable ELF segment")),
        "{err:?}"
    );
}

#[test]
fn reordered_or_unknown_standard_function_names_are_refused() {
    let d = tmpdir("manifest_pinning_names");
    let so = cc_so(&d, "names", "int f(void){return 1;}\n");
    let mut m = manifest_for(&so);
    m.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 2, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .enumerate()
            .map(|(index, field)| FunctionRecord {
                name: field.name.into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: first_executable_offset(&so) + index as u64,
                },
            })
            .collect(),
    };
    m.surfaces[0].functions.swap(0, 1);
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("canonical function order")),
        "{err:?}"
    );

    m.surfaces[0].functions.swap(0, 1);
    m.surfaces[0].functions[0].name = "C_Evil".into();
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("canonical function order")),
        "{err:?}"
    );
}

#[test]
fn every_supported_table_boundary_passes_structural_reuse_validation() {
    let d = tmpdir("manifest_pinning_versions");
    let so = cc_so(&d, "versions", "int f(void){return 1;}\n");
    let offset = first_executable_offset(&so);
    let all: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
        .map(|field| field.name)
        .collect();
    let mut m = manifest_for(&so);
    m.interface_list = Acquisition::Ok;
    for (index, (major, minor, count, prefix, alternate)) in [
        (2, 40, 68, false, false),
        (3, 0, 92, false, false),
        (3, 1, 92, false, false),
        (3, 2, 104, false, false),
        (3, 9, 104, true, false),
        (3, 2, 104, true, true),
        (4, 19, 68, true, false),
    ]
    .into_iter()
    .enumerate()
    {
        m.surfaces.push(SurfaceRecord {
            source: SurfaceSource::Interface {
                index,
                raw_name_hex: Some(
                    if alternate {
                        "416c7465726e617465"
                    } else {
                        "504b4353203131"
                    }
                    .into(),
                ),
                name_lossy: Some(if alternate { "Alternate" } else { "PKCS 11" }.into()),
                name_error: None,
                flags: 0,
                classification: if alternate {
                    InterfaceClassification::CorroboratedStandardPrefix
                } else {
                    InterfaceClassification::ExactStandard
                },
            },
            acquisition: Acquisition::Ok,
            version: Some(Version { major, minor }),
            walk: if prefix {
                WalkOutcome::KnownPrefix
            } else {
                WalkOutcome::Full
            },
            functions: all[..count]
                .iter()
                .map(|name| FunctionRecord {
                    name: (*name).into(),
                    resolution: Resolution::Resolved {
                        object: 0,
                        file_offset: offset,
                    },
                })
                .collect(),
        });
    }
    m.surfaces[0] = SurfaceRecord {
        source: SurfaceSource::LegacyFunctionList,
        acquisition: Acquisition::Ok,
        version: Some(Version { major: 2, minor: 0 }),
        walk: WalkOutcome::Full,
        functions: all[..68]
            .iter()
            .map(|name| FunctionRecord {
                name: (*name).into(),
                resolution: Resolution::Resolved {
                    object: 0,
                    file_offset: offset,
                },
            })
            .collect(),
    };
    assert!(p11scope::discovery::identity::pin_manifest_objects(&m).is_ok());

    let mut mislabeled = m;
    let SurfaceSource::Interface { raw_name_hex, .. } = &mut mislabeled.surfaces[1].source else {
        unreachable!()
    };
    *raw_name_hex = Some("416c7465726e617465".into());
    let err = p11scope::discovery::identity::pin_manifest_objects(&mislabeled).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("exact_standard classification")),
        "{err:?}"
    );
}

#[test]
fn acquisition_evidence_cannot_be_omitted_or_invented() {
    let d = tmpdir("manifest_pinning_acquisition_evidence");
    let so = cc_so(&d, "evidence", "int f(void){return 1;}\n");

    let mut missing_legacy = manifest_for(&so);
    missing_legacy.surfaces.clear();
    let err = p11scope::discovery::identity::pin_manifest_objects(&missing_legacy).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("exactly one legacy")),
        "{err:?}"
    );

    let mut missing_interfaces = manifest_for(&so);
    missing_interfaces.interface_list = Acquisition::Ok;
    let err = p11scope::discovery::identity::pin_manifest_objects(&missing_interfaces).unwrap_err();
    assert!(
        err.iter()
            .any(|problem| problem.contains("interface indices")),
        "{err:?}"
    );
}

#[test]
fn manifest_v5_requires_a_whole_file_provenance_closure() {
    let d = tmpdir("manifest_pinning_missing_provenance_closure");
    let so = cc_so(&d, "missing-closure", "int f(void){return 1;}\n");
    let mut manifest = manifest_for(&so);
    manifest.provenance_objects.clear();

    let errors = p11scope::discovery::identity::pin_manifest_objects(&manifest).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("provenance objects")),
        "{errors:?}"
    );
}

#[test]
fn byte_identical_aliases_require_an_unambiguous_provenance_relation() {
    let d = tmpdir("manifest_pinning_ambiguous_provenance");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let identity = p11scope_manifest::identity::inspect_file(
        &p11scope_manifest::identity::open_object(&so).unwrap(),
    )
    .unwrap()
    .identity;
    let mut m = manifest_for(&so);
    m.module_path = "/aliases/a.so".into();
    m.objects = vec![
        ObjectRecord {
            id: 0,
            path: "/aliases/a.so".into(),
            identity: identity.clone(),
        },
        ObjectRecord {
            id: 1,
            path: "/aliases/b.so".into(),
            identity: identity.clone(),
        },
    ];
    m.provenance_objects = vec![
        ProvenanceObject {
            path: "/real/a.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 101,
            identity: identity.clone(),
        },
        ProvenanceObject {
            path: "/real/b.so".into(),
            device_major: 8,
            device_minor: 1,
            inode: 102,
            identity,
        },
    ];

    let problems = p11scope::manifest_input::validate_structure(&m);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("matches multiple provenance objects")),
        "first-digest provenance remained authoritative: {problems:?}"
    );
}

#[test]
fn aggregate_object_bytes_degrade_through_the_batch_gap() {
    let d = tmpdir("manifest_pinning_aggregate_object_bytes");
    let so = cc_so(&d, "small", "int f(void){return 1;}\n");
    let _guard = CC_LOCK.lock().unwrap();
    let mut m = manifest_for(&so);
    for id in 1..=2 {
        let path = d.join(format!("large-{id}.so"));
        let file = std::fs::File::create(&path).unwrap();
        // v0.8.0: the batch allowance is enforced incrementally as
        // identify reads stream, so this aggregate twin streams one
        // allowance worth of bytes before the named gap (no upfront
        // size refusal).
        file.set_len(512 * 1024 * 1024).unwrap();
        m.objects.push(ObjectRecord {
            id,
            path: path.display().to_string(),
            identity: ObjectIdentity {
                kind: IdentityKind::Sha256,
                value: Some("00".repeat(32)),
                sha256: Some("00".repeat(32)),
                reusable: true,
                note: None,
            },
        });
        let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        m.provenance_objects.push(ProvenanceObject {
            path: path.display().to_string(),
            device_major: key.device_major,
            device_minor: key.device_minor,
            inode: key.inode,
            identity: ObjectIdentity {
                kind: IdentityKind::Sha256,
                value: Some("00".repeat(32)),
                sha256: Some("00".repeat(32)),
                reusable: true,
                note: None,
            },
        });
    }
    let err = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap_err();
    assert!(
        err.iter().any(|problem| problem.contains("objects total")),
        "{err:?}"
    );
}

#[test]
fn same_size_overwrite_changes_ctime_and_is_detected() {
    let d = tmpdir("manifest_pinning_same_size_overwrite");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap();
    assert!(pinned.check_unchanged().unwrap());
    std::thread::sleep(std::time::Duration::from_millis(20)); // ctime granularity margin
    // Overwrite the first byte with itself: size and content unchanged, ctime bumped.
    let first = std::fs::read(&so).unwrap()[0];
    let mut f = std::fs::OpenOptions::new().write(true).open(&so).unwrap();
    std::io::Write::write_all(&mut f, &[first]).unwrap();
    drop(f);
    assert!(
        !pinned.check_unchanged().unwrap(),
        "ctime change must be detected"
    );
}

#[test]
fn replacing_the_file_by_rename_keeps_the_pinned_inode_but_reports_a_change() {
    let d = tmpdir("manifest_pinning_rename_over");
    let so = cc_so(&d, "provider", "int f(void){return 1;}\n");
    let m = manifest_for(&so);
    let pinned = p11scope::discovery::identity::pin_manifest_objects(&m).unwrap();
    let old_bytes = std::fs::read(&so).unwrap();
    let key = manifest_key(&so);
    let id = pinned.pinned().find(|pin| pin.key == key).unwrap().id;
    let attach = pinned.attach_path_for(id).unwrap();
    assert!(attach.starts_with("/proc/self/fd/"));
    std::thread::sleep(std::time::Duration::from_millis(20)); // ctime granularity margin
    let other = cc_so(&d, "other", "int g(void){return 2;}\n");
    std::fs::rename(&other, &so).unwrap(); // new inode at the old path
    // The fd still pins the old inode (aya would attach to the old bytes) …
    assert_eq!(
        std::fs::read(&attach).unwrap(),
        old_bytes,
        "the old inode is what we hold"
    );
    // … but unlinking the old inode bumped its ctime, so the change is reported
    // conservatively (a rename-over is indistinguishable from an in-place write
    // without relying on the settable mtime; the capture continues, PARTIAL).
    assert!(
        !pinned.check_unchanged().unwrap(),
        "rename-over is reported as a change"
    );
}

#[test]
fn a_pid_pin_detects_process_exit() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let pin = p11scope::process::PidPin::open(child.id()).expect("pin a live child");
    assert!(pin.still_the_same());
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while pin.still_the_same() {
        assert!(
            std::time::Instant::now() < deadline,
            "exit must become visible"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Scan an owned child's stable mappings. Scanning the test process itself races
/// the observer's temporary ELF/identity mappings (including other test threads),
/// correctly refusing changed mappings before pinning or merging can be tested.
struct ScannedChild {
    child: std::process::Child,
    exe: PathBuf,
}

impl ScannedChild {
    fn new(name: &str, sparse_len: Option<u64>) -> Self {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        use std::process::Stdio;

        let dir = tmpdir(name);
        let source = dir.join("hold.c");
        let executable = dir.join("hold");
        std::fs::write(
            &source,
            "#include <unistd.h>\nint main(void) { char ready = 'R', stop; if (write(1, &ready, 1) != 1) return 2; return read(0, &stop, 1) == 1 ? 0 : 3; }\n",
        )
        .unwrap();
        {
            let _guard = CC_LOCK.lock().unwrap();
            assert!(
                Command::new("gcc")
                    .arg("-o")
                    .arg(&executable)
                    .arg(&source)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        if let Some(len) = sparse_len {
            // Extend before exec: the tail is outside the loaded ELF segments.
            std::fs::OpenOptions::new()
                .write(true)
                .open(&executable)
                .unwrap()
                .set_len(len)
                .unwrap();
        }
        let mut child = Self {
            child: Command::new(&executable)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .die_with_parent()
                .spawn()
                .unwrap(),
            exe: executable,
        };
        let stdout = child.child.stdout.as_mut().unwrap();
        let mut poll = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the child pipe stays open and poll borrows one initialized fd.
        let ready_events = unsafe { libc::poll(&mut poll, 1, 5000) };
        assert_eq!(ready_events, 1, "child readiness deadline or poll failure");
        assert_ne!(poll.revents & libc::POLLIN, 0, "child closed before ready");
        let mut ready = [0];
        stdout.read_exact(&mut ready).unwrap();
        assert_eq!(ready, [b'R']);
        child.exe = std::fs::read_link(format!("/proc/{}/exe", child.pid())).unwrap();
        child
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn scan(&self) -> Vec<p11scope::discovery::scan::ScannedModule> {
        use p11scope::discovery::hooks::HookRegistry;
        use p11scope::discovery::scan::{ScanOutcome, ScanRequest, scan_pid};

        let outcome = scan_pid(
            &ScanRequest {
                pid: self.pid(),
                hints: std::slice::from_ref(&self.exe),
                hooks: &HookRegistry::builtin(),
            },
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        let ScanOutcome::Scanned {
            modules, skipped, ..
        } = outcome
        else {
            panic!("the owned child's memory must be readable: {outcome:?}")
        };
        assert_eq!(
            modules.len(),
            1,
            "the hinted child executable must be selected before testing pinning: {skipped:?}"
        );
        assert_eq!(modules[0].path, self.exe.display().to_string());
        modules
    }
}

impl Drop for ScannedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn scanned_objects_are_pinned_hashed_and_attachable() {
    let child = ScannedChild::new("manifest_pinning_scanned", None);
    let exe = &child.exe;
    let modules = child.scan();
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped.is_empty(),
        "the stable child must be pinnable: {skipped:?}"
    );
    // The fixture has no function table, so the hint names exactly its executable.
    assert!(
        pinned.pinned().any(|s| s.path == exe.display().to_string()),
        "the hinted executable must be pinned"
    );
    for summary in pinned.pinned() {
        assert_eq!(summary.sha256.len(), 64, "sha256 must be a full digest");
        let attach = pinned.attach_path_for(summary.id).unwrap();
        assert!(attach.starts_with("/proc/self/fd/"), "{attach:?}");
        assert!(
            std::fs::metadata(&attach).is_ok(),
            "the pinned fd must still be open"
        );
    }
    assert!(pinned.check_unchanged().unwrap());
}

#[test]
fn a_retargeted_path_is_skipped_as_an_identity_mismatch() {
    use p11scope::discovery::scan::ScannedModule;
    use p11scope_manifest::maps::{Device, ObjectKey};

    // The path the scan named still resolves — to a different inode than the mapping
    // reported. That is what a retargeted path looks like, and it must never be pinned.
    let exe = std::env::current_exe().unwrap();
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId(0),
        mount_namespace: current_mount_namespace(),
        key: ObjectKey {
            device: Device { major: 0, minor: 0 },
            inode: std::fs::metadata(&exe).unwrap().ino() + 1,
        },
        path: exe.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module],
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert_eq!(pinned.pinned().count(), 0, "a mismatch must not be pinned");
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(
        skipped[0].reason.starts_with("identity_mismatch"),
        "{:?}",
        skipped[0]
    );
    assert_eq!(skipped[0].subject, exe.display().to_string());
}

fn unlisted_memfd() -> std::fs::File {
    use std::ffi::CString;
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;

    let name = CString::new("p11scope-identity-unavailable").unwrap();
    // SAFETY: valid NUL-terminated name and supported memfd flags; success returns a
    // uniquely owned descriptor transferred immediately into `File`.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
    let mut memfd = unsafe { std::fs::File::from_raw_fd(fd) };
    memfd.write_all(b"owned identity fixture").unwrap();
    memfd
}

#[test]
fn a_memfd_magic_link_is_refused_before_target_identity() {
    use p11scope::discovery::scan::ScannedModule;
    use p11scope_manifest::maps::{Device, ObjectKey};
    use std::os::fd::AsRawFd as _;

    let memfd = unlisted_memfd();
    let memfd_path = format!("/proc/self/fd/{}", memfd.as_raw_fd());
    let metadata = memfd.metadata().unwrap();
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId(0),
        mount_namespace: current_mount_namespace(),
        key: ObjectKey {
            device: Device {
                major: 0xffff,
                minor: 0xffff,
            },
            inode: metadata.ino(),
        },
        path: memfd_path.clone(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module],
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert_eq!(
        pinned.pinned().count(),
        0,
        "inode-only identity was accepted"
    );
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert_eq!(skipped[0].subject, memfd_path);
    assert!(
        skipped[0]
            .reason
            .starts_with("opening object within retained target root:")
            && skipped[0].reason.contains("os error 40"),
        "{:?}",
        skipped[0]
    );
}

#[test]
fn an_unlisted_retained_memfd_never_uses_inode_only_identity() {
    // The exact fd's internal mount is absent from mountinfo. Its real
    // inode remains available, but it cannot supply a comparable maps key.
    let memfd = unlisted_memfd();
    assert_ne!(memfd.metadata().unwrap().ino(), 0);
    let mapping_error = p11scope_manifest::identity::mapping_file_key(&memfd)
        .expect_err("memfd mount identity must be absent from mountinfo");
    assert!(
        mapping_error.contains("missing from the mount table"),
        "{mapping_error}"
    );
    let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let error = p11scope::discovery::identity::retained_object_key(&view, &memfd, &mut budget)
        .expect_err("an actual retained inode cannot replace a missing mount identity");
    assert!(
        error.starts_with("mapping identity unavailable:"),
        "{error}"
    );
    assert!(error.contains("missing from the mount table"), "{error}");
    assert!(
        budget.attempted_io_bytes() > 0,
        "the real target mount table was read"
    );
}

#[test]
fn an_object_over_the_byte_budget_is_skipped_with_the_named_gap() {
    // The per-operation allowance also bounds every mount-table read
    // (read_mountinfo_with caps a table at min(per_object_bytes,
    // MAX_MOUNTINFO_BYTES)), and pinning reads the child's mountinfo
    // before it can hash the object. A ~16 KB `hold` made the allowance
    // below smaller than a busy host's mount table, so the case failed on
    // the table, not the object (DR-PINNING-MOUNTINFO-HOST-SIZE).
    // Extend `hold` with a sparse tail past the absolute 64 MiB mount-table
    // ceiling: the allowance then never binds the table before the product's
    // own ceiling does, on any host. Bytes past the ELF's segments are never
    // loaded. v0.8.0: the hash reads to the window allowance, then degrades
    // through the I/O ceiling's named gap (never a size refusal, and the
    // partial digest is never trusted).
    const MOUNT_TABLE_CEILING: u64 = 64 * 1024 * 1024;
    assert!(
        split_sources::read("src/discovery/scan.rs")
            .contains("const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;"),
        "MOUNT_TABLE_CEILING must track scan.rs MAX_MOUNTINFO_BYTES"
    );
    let child = ScannedChild::new("byte-budget-child", Some(MOUNT_TABLE_CEILING + 2));
    let modules = child.scan();
    let exe = &child.exe;
    // Sized from live data: one byte under the object the scan actually reported.
    let len = std::fs::metadata(exe).unwrap().len();
    assert!(
        len - 1 > MOUNT_TABLE_CEILING,
        "hold was not extended: {len}"
    );
    let limits = ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: len - 1,
    };
    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::new(limits),
    )
    .unwrap();
    assert_eq!(
        pinned.pinned().count(),
        0,
        "a partial digest is never trusted"
    );
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    let reason = &skipped[0].reason;
    assert!(
        reason.contains("attempted-I/O ceiling"),
        "the exhausted allowance keeps its named gap: {reason}"
    );
    assert!(
        !reason.contains("too_large") && !reason.contains("limit is"),
        "no size wording may remain: {reason}"
    );
}

#[test]
fn hash_budget_charges_the_prefix_read_before_aggregate_exhaustion() {
    use p11scope::discovery::scan::ScanLimits;

    // As in the per-object case, the budget must fit any allowed mount table
    // before it can exercise the hash. The child's mappings remain small.
    let child = ScannedChild::new("hash-prefix-child", Some(64 * 1024 * 1024 + 2));
    let modules = child.scan();
    let len = std::fs::metadata(&child.exe).unwrap().len();
    let total_bytes = len - 1;
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: len,
        total_bytes,
    });
    let (pinned, skipped) =
        p11scope::discovery::identity::pin_scanned_objects(child.pid(), &modules, &mut budget)
            .unwrap();
    assert_eq!(
        pinned.pinned().count(),
        0,
        "a partial digest is never trusted"
    );
    assert_eq!(
        budget.attempted_io_bytes(),
        total_bytes,
        "the completed prefix remains charged"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture") && skip.reason.contains("ceiling")),
        "the unread hash remainder must be explicit: {skipped:?}"
    );
}

#[test]
fn expired_deadline_refuses_pin_hash_before_reading() {
    let child = ScannedChild::new("hash-deadline-child", None);
    let modules = child.scan();
    let view = ProcessView::open(modules[0].view, child.pid()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(0));
    let (pinned, skipped) =
        p11scope::discovery::identity::pin_scanned_view_objects(&view, &modules, &mut budget)
            .unwrap();
    assert_eq!(pinned.pinned().count(), 0);
    assert_eq!(budget.attempted_io_bytes(), 0);
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture discovery deadline")),
        "the refused hash must name the deadline: {skipped:?}"
    );
}

#[test]
fn expired_deadline_refuses_pin_view_construction_before_reading() {
    let child = ScannedChild::new("pin-construction-deadline-child", None);
    let modules = child.scan();
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(0));
    let error =
        p11scope::discovery::identity::pin_scanned_objects(child.pid(), &modules, &mut budget)
            .expect_err("an expired budget cannot construct a process view");
    assert_eq!(
        error,
        "capture discovery deadline reached; remaining provider bytes were not scanned"
    );
    assert_eq!(budget.attempted_io_bytes(), 0);

    let (pinned, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        child.pid(),
        &modules,
        &mut CaptureWorkBudget::default(),
    )
    .unwrap();
    assert!(
        skipped.is_empty(),
        "healthy construction/pinning: {skipped:?}"
    );
    assert_eq!(pinned.pinned().count(), 1);
}
