
    #[test]
    fn a_loader_fallback_never_heals_another_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // The mount row is present but corrupt: no loader table can heal it.
        let corrupt = format!(
            "{} 1 not-a-device / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );
        let error = identity_with_loader_fallback(
            &file,
            Some(&corrupt),
            Some(LoaderPid::for_self_for_test().expect("pin the live test process")),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("an invalid mount device must still fail");
        assert!(
            error.contains("invalid mount device"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_loader_table_read_is_budgeted() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 0,
            total_bytes: 0,
        });
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(LoaderPid::for_self_for_test().expect("pin the live test process")),
            &mut budget,
        )
        .expect_err("a stopped budget must refuse the loader read");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a budgeted-out fallback keeps the first error text byte-for-byte"
        );
    }

    #[test]
    fn a_scan_object_changed_after_pinning_is_not_accepted() {
        use crate::discovery::scan::ScannedModule;
        use std::io::Write as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("changed-after-pin.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let changed_path = path.clone();
        let _hook = BeforeHashHookGuard::install(move |_| {
            let mut changed = std::fs::OpenOptions::new()
                .append(true)
                .open(changed_path)
                .unwrap();
            changed.write_all(&[0]).unwrap();
        });

        let (pinned, skipped) = pin_scanned_view_objects(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();

        assert_eq!(pinned.pinned().count(), 0, "a changed hash has no pin");
        assert_eq!(skipped.len(), 1, "the changed object is reported once");
        assert_eq!(
            skipped[0].reason,
            "file changed while it was being identified - retry"
        );
    }

    /// Another mode while the bytes are read is no change of the bytes: the
    /// file is read once more, and the programs that use it keep it.
    #[test]
    fn a_file_whose_mode_changes_while_it_is_read_is_pinned() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("other-mode.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let mapping = mapping_file_key(&open_object(&path).unwrap()).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        let _hook = BeforeHashHookGuard::install(move |_| {
            // The new ctime differs from that of the copy.
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o711)).unwrap();
        });
        let (pinned, skipped) = pin_scanned_view_objects(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert_eq!(pinned.pinned().count(), 1, "{skipped:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(pinned.check_unchanged(), Ok(true));
    }

    #[test]
    fn a_deadline_expiring_at_the_actual_hash_gate_reads_no_object_bytes() {
        use crate::discovery::scan::SCAN_DEADLINE_REASON;
        use std::cell::Cell;
        use std::rc::Rc;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("deadline-at-hash.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        let before_hash = Rc::new(Cell::new(None));
        let observed = before_hash.clone();
        let _hook = BeforeHashHookGuard::install(move |budget| {
            observed.set(Some(budget.attempted_io_bytes()));
            budget.set_deadline(Some(0));
        });
        let mut budget = CaptureWorkBudget::default();
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        let metadata_bytes = before_hash
            .get()
            .expect("the actual hash boundary was reached");
        assert!(
            metadata_bytes > 0,
            "mount identity was proved before cancellation"
        );
        assert_eq!(
            budget.attempted_io_bytes(),
            metadata_bytes,
            "no hash byte was read"
        );
        assert_eq!(budget.stopped_reason(), Some(SCAN_DEADLINE_REASON));
        assert_eq!(pinned.pinned().count(), 0);
        assert_eq!(skipped.len(), 1);
        // An expired per-tick deadline defers the pin (named cause,
        // pending retry on a fresh deadline) instead of refusing it: a
        // refusal would reject the key, nuking live views' verified
        // coverage for transient time pressure.
        assert_eq!(skipped[0].subject, PIN_WAIT_SUBJECT);
        assert!(
            skipped[0].reason.contains(SCAN_DEADLINE_REASON),
            "{skipped:?}"
        );
        assert!(
            skipped[0].reason.contains("waits for the next tick"),
            "{skipped:?}"
        );

        let (healthy, skipped) =
            pin_scanned_view_objects(&view, &[module], &mut CaptureWorkBudget::default()).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(
            healthy.pinned().count(),
            1,
            "fresh healthy hashing still succeeds"
        );
    }

    #[test]
    fn identical_file_bytes_are_read_once_per_capture() {
        use crate::discovery::scan::ScannedModule;
        use std::io::Write as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cached-read.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let file_len = file.metadata().unwrap().len();
        assert!(file_len > 0, "the fixture must have bytes worth caching");
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let mut budget = CaptureWorkBudget::default();

        // First pin reads the whole file (plus the mount table).
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_first = budget.attempted_io_bytes();
        assert!(
            charged_first >= file_len,
            "first pin charges the file read: {charged_first} >= {file_len}"
        );

        // Repeat pin of the unchanged file: mount-table bytes only, no file re-read.
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_second = budget.attempted_io_bytes() - charged_first;
        assert!(
            charged_second < file_len,
            "repeat pin must not re-read {file_len} file bytes (charged {charged_second})"
        );

        // A changed file (new size pin) is read and charged again.
        let mut changed = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        changed.write_all(&[0]).unwrap();
        drop(changed);
        let new_len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(new_len, file_len + 1);
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_third = budget.attempted_io_bytes() - charged_first - charged_second;
        assert!(
            charged_third >= new_len,
            "changed file is read again: {charged_third} >= {new_len}"
        );
    }

    #[test]
    fn same_size_content_rewrite_rotates_the_pin_and_rereads() {
        use crate::discovery::scan::ScannedModule;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("same-size.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let file_len = file.metadata().unwrap().len();
        assert!(file_len > 0, "the fixture must have bytes worth caching");
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let mut budget = CaptureWorkBudget::default();

        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_first = budget.attempted_io_bytes();
        let old_pin = pin_of(&open_object(&path).unwrap()).unwrap();

        // Rewrite the content without changing the size: the pin must rotate
        // on ctime alone. The loop only absorbs coarse-timestamp filesystems;
        // a pin that ignored ctime would never rotate and still fail below.
        let mut bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > 1024, "the fixture must cover both edits");
        let mut new_pin = None;
        for _ in 0..500 {
            bytes[64] = bytes[64].wrapping_add(1);
            bytes[1024] = bytes[1024].wrapping_add(1);
            std::fs::write(&path, &bytes).unwrap();
            let candidate = pin_of(&open_object(&path).unwrap()).unwrap();
            assert_eq!(candidate.parts().1, file_len, "the rewrite keeps the size");
            if candidate != old_pin {
                new_pin = Some(candidate);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let new_pin = new_pin.expect("the same-size rewrite rotates the pin");
        assert_ne!(new_pin, old_pin);

        // The rescan accepts the rotated file and charges the re-read.
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_second = budget.attempted_io_bytes() - charged_first;
        assert!(
            charged_second >= file_len,
            "rotated file is read again: {charged_second} >= {file_len}"
        );
    }

    #[test]
    fn borrowed_fd_pin_matches_file_pin() {
        // The witness finalize re-check stats a borrowed fd: the same
        // `(ino, size, ctime)` identity `pin_of` reads from the File.
        use std::os::unix::io::AsFd as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fd-pin.so");
        std::fs::write(&path, [0x7fu8, b'E', b'L', b'F']).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert_eq!(pin_of_fd(file.as_fd()).unwrap(), pin_of(&file).unwrap());
    }

    #[test]
    fn decoder_abi_mismatch_refuses_the_module_before_ownership() {
        let key = overlay(210);
        let mut scanned = module(key);
        scanned.decoder_abi = Some(ElfAbi::Ilp32);
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        own_all_raws(&mut pinned);

        let (bound, skipped) = bind_scanned_modules(&[scanned.clone()], &mut pinned);

        assert!(bound.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].subject, scanned.path);
        assert!(skipped[0].reason.contains("decoder ABI disagrees"));
        assert!(pinned.ownership.is_empty(), "a refused decode owns nothing");
    }

    #[test]
    fn matching_ilp32_decoder_abi_binds_but_a_lp64_dependency_does_not() {
        let provider = overlay(211);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.decoder_abi = Some(ElfAbi::Ilp32);
        scanned.tables[0].entries[0].object = dependency;

        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        set_pin_abi(&mut pinned, provider, ElfAbi::Ilp32);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);

        set_pin_abi(&mut pinned, dependency, ElfAbi::Ilp32);
        let mut matching = pinned.clone();
        let (bound, skipped) = bind_scanned_modules(&[scanned.clone()], &mut matching);
        assert!(skipped.is_empty());
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].scanned.tables[0].entries.len(), 1);
        assert_eq!(bound[0].entry_objects[0].len(), 1);
        let ownership = matching.ownership.values().next().unwrap();
        assert_eq!(ownership.tables.len(), 1);
        assert_eq!(ownership.targets.len(), 1);

        set_pin_abi(&mut pinned, dependency, ElfAbi::Lp64);
        let (bound, skipped) = bind_scanned_modules(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1, "matching ILP32 provider is retained");
        assert!(bound[0].scanned.tables[0].entries.is_empty());
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].reason.contains("different target ABI"));
        assert_eq!(pinned.ownership.values().next().unwrap().tables.len(), 1);
        assert!(pinned.ownership.values().next().unwrap().targets.is_empty());
    }

    #[test]
    fn retained_view_object_open_rejects_a_fifo_without_data_open() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("interpreter");
        let fifo_name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();

        let error = open_view_object(&view, &fifo, &mut CaptureWorkBudget::default())
            .expect_err("a FIFO is not a loader object");
        assert!(error.contains("not a regular file"), "{error}");
    }

    /// The same objects, opened on a real filesystem rather than through an overlay.
    fn image_pins(entries: &[(ObjectKey, &str, i64)]) -> PinnedObjects {
        pin_set(entries, false)
    }

    fn manifest_pins(key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
        let mut pins = pin_set(&[(key, sha256, ctime)], true);
        let (raw, id) = pins.raw_to_id.pop_first().expect("one scan raw alias");
        assert!(raw.mount_namespace.is_some());
        let raw = RawObjectInstance::manifest(key, PATH.into()).expect("absolute manifest path");
        pins.by_id.get_mut(&id).expect("entry for raw alias").raw = raw.clone();
        pins.raw_to_id.insert(raw, id);
        pins
    }

    fn count_manifest_file() -> (
        tempfile::TempDir,
        PathBuf,
        Manifest,
        p11scope_manifest::identity::InspectedObject,
    ) {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("count-object.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&vec![0u8; 1 << 20])
            .unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let inspected = inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let mut manifest = manifest_for(object_key(mapping));
        manifest.schema = p11scope_manifest::manifest::SCHEMA.into();
        manifest.module_path = path.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.objects[0].identity = inspected.identity.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].identity = inspected.identity.clone();
        manifest.surfaces[0].functions[0].resolution = Resolution::NullPointer;
        assert!(validate_structure(&manifest).is_empty());
        (dir, path, manifest, inspected)
    }

    fn count_manifest_read_budget() -> CaptureWorkBudget {
        let bytes = std::fs::metadata("/proc/self/mountinfo")
            .unwrap()
            .len()
            .max(std::fs::read("/proc/self/mountinfo").unwrap().len() as u64)
            + (64 << 10);
        CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 8 << 20,
            total_bytes: bytes,
        })
    }

    fn cache_count_inspection(
        path: &Path,
        inspected: p11scope_manifest::identity::InspectedObject,
        budget: &mut CaptureWorkBudget,
    ) {
        let file = std::fs::File::open(path).unwrap();
        let key = object_key(mapping_file_key(&file).unwrap());
        let cache_key =
            InspectedFileKey::for_open_file(&file, key.device, key.inode, pin_of(&file).unwrap())
                .unwrap();
        assert!(budget.note_inspected_file(cache_key, inspected));
    }

    #[test]
    fn count_manifest_cold_identity_reads_obey_the_collection_allowance() {
        let (_dir, path, manifest, _) = count_manifest_file();
        let mut budget = count_manifest_read_budget();
        assert!(std::fs::metadata(path).unwrap().len() > budget.limits().total_bytes);
        let pinning =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .expect("a cold identity hash past the allowance gaps the object");
        assert_eq!(pinning.pins.pinned().count(), 0);
        assert_eq!(pinning.skipped.len(), 1);
        assert!(budget.attempted_io_bytes() <= budget.limits().total_bytes);
    }

    #[test]
    fn count_manifest_cache_hit_needs_no_second_whole_file_read() {
        let (_dir, path, manifest, inspected) = count_manifest_file();
        let mut budget = count_manifest_read_budget();
        cache_count_inspection(&path, inspected, &mut budget);
        let result =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .unwrap();
        assert!(result.stale.is_empty());
        assert_eq!(result.pins.pinned().count(), 1);
        assert!(budget.attempted_io_bytes() < std::fs::metadata(path).unwrap().len());
    }

    #[test]
    fn count_manifest_changed_file_revalidates_and_charges_the_new_bytes() {
        use std::io::Write as _;
        let (_dir, path, manifest, inspected) = count_manifest_file();
        let mut budget = CaptureWorkBudget::default();
        cache_count_inspection(&path, inspected, &mut budget);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        let result =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .unwrap();
        assert_eq!(result.stale.len(), 1);
        assert_eq!(result.pins.pinned().count(), 0);
        assert!(
            budget.attempted_io_bytes() >= std::fs::metadata(path).unwrap().len(),
            "a changed pin must miss the inspection cache and pay for the fresh hash"
        );
    }

    /// A manifest names its file for the whole capture, so one new mode or one
    /// write of the same bytes while it is read must not leave it out.
    #[test]
    fn a_manifest_file_touched_while_it_is_read_is_read_again() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_dir, path, manifest, _) = count_manifest_file();
        let _hook = BeforeHashHookGuard::install(move |_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        });
        let mut budget = CaptureWorkBudget::default();
        let result =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .unwrap();
        assert!(result.skipped.is_empty(), "{:?}", result.skipped);
        assert_eq!(result.pins.pinned().count(), 1);
    }

    #[test]
    fn manifest_pinning_with_prior_enforces_combined_object_cap() {
        // Packet 6.13 round-3 (re-audit finding 3, N+1): one real retained
        // pre-arm pin plus a 512-object manifest exceeds the shared
        // 512-object budget — the manifest side refuses with the combined
        // limit message, before opening anything.
        let dir = tempfile::tempdir().unwrap();
        let prearm_path = dir.path().join("prearm-real.so");
        std::fs::copy("/bin/sh", &prearm_path).unwrap();
        let prearm = pin_prearm_objects_in_views_with_budget(
            std::slice::from_ref(&prearm_path),
            &[],
            None,
            0,
            0,
            &mut CaptureWorkBudget::default(),
        )
        .expect("one real pre-arm pin");
        let prior_objects = prearm.pins.pinned().count();
        let prior_bytes = prearm.pins.pinned_object_bytes();
        assert_eq!(prior_objects, 1);

        let (_manifest_dir, _path, mut manifest, _) = count_manifest_file();
        let identity = manifest.objects[0].identity.clone();
        for id in 1..(MAX_OBJECTS as u32) {
            manifest.objects.push(ObjectRecord {
                id,
                path: format!("/nonexistent-613r3/obj-{id}"),
                identity: identity.clone(),
            });
        }
        assert_eq!(manifest.objects.len(), MAX_OBJECTS);
        assert!(
            validate_structure(&manifest).is_empty(),
            "the N+1 manifest is structurally valid, so only the budget can refuse it"
        );
        let result = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            prior_objects,
            prior_bytes,
        );
        assert!(
            result.is_err(),
            "1 retained + 512 manifest objects exceed the shared cap"
        );
        let error = result.unwrap_err();
        assert!(
            matches!(error, ManifestPinError::Fatal(_)),
            "a budget refusal is Fatal, not Invalid: {error:?}"
        );
        let limit = format!("{MAX_OBJECTS}-object limit");
        assert!(
            error
                .problems()
                .iter()
                .any(|problem| problem.contains(&limit)),
            "refusal names the combined object cap: {:?}",
            error.problems()
        );
    }

    #[test]
    fn manifest_pinning_with_prior_accepts_combined_object_boundary() {
        // Boundary twin: 511 already-retained objects plus one manifest
        // object sit exactly at the shared cap and pin; one more prior
        // refuses. The accept case guards against over-refusal.
        let (_dir, _path, manifest, _) = count_manifest_file();
        let pinning = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            MAX_OBJECTS - 1,
            0,
        )
        .expect("511 retained + 1 manifest object is exactly the cap");
        assert!(pinning.stale.is_empty());
        assert_eq!(pinning.pins.pinned().count(), 1);
        let result = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            MAX_OBJECTS,
            0,
        );
        assert!(
            result.is_err(),
            "512 retained + 1 manifest object exceed the shared cap"
        );
        let limit = format!("{MAX_OBJECTS}-object limit");
        assert!(
            result
                .unwrap_err()
                .problems()
                .iter()
                .any(|problem| problem.contains(&limit)),
            "refusal names the combined object cap"
        );
    }

    #[test]
    fn manifest_pinning_with_prior_enforces_combined_byte_cap() {
        // Byte twin: a manifest object pins exactly at the shared byte cap
        // and refuses one byte past it.
        let (_dir, path, manifest, _) = count_manifest_file();
        let size = std::fs::metadata(&path).unwrap().len();
        pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            0,
            MAX_TOTAL_OBJECT_BYTES - size,
        )
        .expect("bytes exactly at the shared cap pin");
        let result = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            0,
            MAX_TOTAL_OBJECT_BYTES - size + 1,
        );
        let pinning = result.expect("one byte past the shared cap gaps the object");
        assert_eq!(pinning.pins.pinned().count(), 0);
        assert_eq!(pinning.skipped.len(), 1);
        let limit = format!("{MAX_TOTAL_OBJECT_BYTES}-byte limit");
        assert!(
            pinning
                .skipped
                .iter()
                .any(|skip| skip.reason.contains(&limit)),
            "gap names the combined byte cap"
        );
    }

    #[test]
    fn count_manifest_pinning_with_prior_enforces_combined_cap() {
        // The per-pass count reader charges the same shared budget: a full
        // retained set plus one count object refuses before any read.
        let (_dir, _path, manifest, _) = count_manifest_file();
        let result = pin_count_manifest_objects_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            MAX_OBJECTS,
            0,
        );
        assert!(
            result.is_err(),
            "512 retained + 1 count object exceed the shared cap"
        );
        let limit = format!("{MAX_OBJECTS}-object limit");
        assert!(
            result
                .unwrap_err()
                .problems()
                .iter()
                .any(|problem| problem.contains(&limit)),
            "refusal names the combined object cap"
        );
    }

    #[test]
    fn count_manifest_same_digest_other_file_cannot_reuse_the_inspection() {
        let (dir, path, mut manifest, inspected) = count_manifest_file();
        let other = dir.path().join("distinct.so");
        std::fs::copy(&path, &other).unwrap();
        let mut budget = count_manifest_read_budget();
        cache_count_inspection(&path, inspected, &mut budget);
        let key = object_key(mapping_file_key(&std::fs::File::open(&other).unwrap()).unwrap());
        manifest.module_path = other.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].device_major = key.device.major;
        manifest.provenance_objects[0].device_minor = key.device.minor;
        manifest.provenance_objects[0].inode = key.inode;
        let pinning =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .expect("a non-witnessed file gaps instead of reusing the inspection");
        assert_eq!(pinning.pins.pinned().count(), 0);
        assert_eq!(pinning.skipped.len(), 1);
    }

    #[test]
    #[ignore = "private count-manifest cache helper; invoked by count_manifest_full_and_tail_share_the_scan_inspection_cache"]
    fn count_manifest_actual_full_copy_and_tail_fit_the_cached_read_allowance() {
        let paths = [
            std::env::var("P11SCOPE_COUNT_MANIFEST_FULL")
                .expect("an actual full-copy helper manifest"),
            std::env::var("P11SCOPE_COUNT_MANIFEST_TAIL").expect("an actual tail helper manifest"),
        ];
        let manifests: Vec<_> = paths
            .iter()
            .map(|path| crate::discovery::engine::read_manifest_file(Path::new(path)).unwrap())
            .collect();
        let mut budget = count_manifest_read_budget();
        let mut held = Vec::new();
        let mut file_bytes = Vec::new();
        for (manifest, expected) in manifests.iter().zip([68, 32]) {
            assert!(validate_structure(manifest).is_empty());
            let targets: BTreeSet<_> = manifest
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
            assert_eq!(targets.len(), expected);
            assert_eq!(manifest.objects.len(), 1);
            let path = Path::new(&manifest.module_path);
            let file = std::fs::File::open(path).unwrap();
            file_bytes.push(file.metadata().unwrap().len());
            let inspected = inspect_file_with_reader_exporting(
                &file,
                |file, bytes, offset| file.read_at(bytes, offset),
                &standard_function_names(),
            )
            .unwrap();
            assert_eq!(inspected.identity, manifest.objects[0].identity);
            assert_eq!(inspected.abi, ElfAbi::Lp64);
            cache_count_inspection(path, inspected, &mut budget);
            held.push(file);
        }
        assert!(file_bytes[0] > budget.limits().total_bytes);
        for manifest in &manifests {
            let result =
                pin_count_manifest_objects_in_views_with_prior(manifest, &[], &mut budget, 0, 0)
                    .unwrap();
            assert!(result.stale.is_empty());
            assert_eq!(result.pins.pinned().count(), 1);
            assert!(result.pins.check_unchanged().unwrap());
        }
        assert!(budget.attempted_io_bytes() < file_bytes[0]);
        println!(
            "COUNT_MANIFEST_INPUTS full_bytes={} tail_bytes={} count_pin_io={} allowance={}",
            file_bytes[0],
            file_bytes[1],
            budget.attempted_io_bytes(),
            budget.limits().total_bytes
        );
        drop(held);
    }

    fn manifest_for(key: ObjectKey) -> Manifest {
        let identity = ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some("fixture".into()),
            sha256: Some(SHA.repeat(8)),
            reusable: true,
            note: None,
        };
        Manifest {
            schema: "test".into(),
            module_path: PATH.into(),
            objects: vec![ObjectRecord {
                id: 0,
                path: PATH.into(),
                identity: identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path: PATH.into(),
                device_major: key.device.major,
                device_minor: key.device.minor,
                inode: key.inode,
                identity,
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
                functions: vec![FunctionRecord {
                    name: "C_Initialize".into(),
                    resolution: Resolution::Resolved {
                        object: 0,
                        file_offset: 0x1000,
                    },
                }],
            }],
            vendor_interfaces: vec![],
            alias_groups: vec![],
            selection_evidence: Default::default(),
            getters: Vec::new(),
        }
    }

    fn unavailable_pins(key: ObjectKey, views: &[u64]) -> (PinnedObjects, Vec<Skipped>) {
        let mut raw = image_pins(&[(key, "aaaaaaaa", 1)])
            .by_id
            .pop_first()
            .unwrap()
            .1
            .raw;
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for view in views {
            raw.mount_namespace = Some(MountNamespaceId {
                device: 1,
                inode: *view,
            });
            record_scanned_candidate(
                &mut pins,
                ProcessViewId::for_test(*view as u32),
                raw.clone(),
                Err(PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: format!("/private/view-{view}.so: unavailable"),
                }),
                &mut skipped,
                true,
            );
        }
        (pins, skipped)
    }

    fn ambiguity_count(skipped: &[Skipped]) -> usize {
        skipped
            .iter()
            .filter(|skip| skip.reason.contains("physical identity is ambiguous"))
            .count()
    }

    #[test]
    fn fstatfs_failure_is_an_error_not_non_overlay() {
        use std::os::fd::FromRawFd as _;
        // SAFETY: the number names no open descriptor and is never closed.
        let closed = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(i32::MAX) });
        let error = is_on(&closed, OVERLAYFS_SUPER_MAGIC).expect_err("an invalid fd must not mean non-overlay");
        assert!(error.contains("fstatfs failed"), "{error}");
    }

    #[test]
    fn only_not_found_is_a_deferred_open_staleness() {
        assert_eq!(
            classify_locator_error(std::io::ErrorKind::NotFound),
            Some(ManifestStaleReason::OpenStale)
        );
        for fatal in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::OutOfMemory,
            std::io::ErrorKind::Other,
        ] {
            assert_eq!(classify_locator_error(fatal), None, "{fatal:?}");
        }
    }
