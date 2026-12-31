    #[test]
    fn a_retained_pin_reuses_calibration_but_still_checks_the_scanned_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libpinned.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let calibrated = MappedFile {
            identity: StatFileId::from_word(37, 9, None),
            fs_magic: Some(0x9123_683e),
        };
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        module.mapped_identity = Some(calibrated.identity);
        let (pins, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
            &|_| Ok(calibrated),
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id = pins.pinned().next().unwrap().id;
        let target = pins.retain_inventory_target(id).unwrap();
        let reusable = pins.by_id[&id].reusable_mapped_file().is_some();
        let probes = std::cell::Cell::new(0);
        let probe = |_: &std::fs::File| {
            probes.set(probes.get() + 1);
            Ok(calibrated)
        };
        let mut budget = CaptureWorkBudget::default()
            .with_retained_mapped_identities(RetainedMappedIdentities::from_targets([&target]));
        let (reused, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(probes.get(), usize::from(!reusable));
        // Sweep matching uses the same retained proof, without a third probe.
        if reusable {
            assert_eq!(
                reused.object_mapped_identity(reused.pinned().next().unwrap().id),
                Ok(calibrated)
            );
        }
        module.mapped_identity = Some(StatFileId::from_word(47, 9, None));
        let (refused, skipped) = pin_scanned_view_objects_with(
            &view,
            &[module],
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(probes.get(), 2 * usize::from(!reusable));
        assert_eq!(refused.pinned().count(), 0);
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("identity_mismatch"))
        );
    }

    /// File one real object with a scripted mapped proof, like
    /// `a_retained_pin_reuses_calibration_but_still_checks_the_scanned_file`.
    /// Returns the filed pins, their id and the scanned module.
    fn file_with_scripted_proof(
        path: &std::path::Path,
        calibrated: MappedFile,
    ) -> (PinnedObjects, PinnedObjectId, ScannedModule) {
        let file = std::fs::File::open(path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        module.mapped_identity = Some(calibrated.identity);
        let (pins, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
            &|_| Ok(calibrated),
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id = pins.pinned().next().unwrap().id;
        (pins, id, module)
    }

    /// A uniquely-numbered tmpfs file (/dev/shm, inode64 on any modern
    /// kernel) with a scripted tmpfs proof. Fails loudly without /dev/shm:
    /// the reuse under test needs a real tmpfs mount.
    fn tmpfs_pinnable_object(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let path = dir.path().join(name);
        std::fs::copy("/bin/sh", &path).unwrap();
        (dir, path)
    }

    #[test]
    fn tmpfs_unique_inode_pin_reuses_mapped_proof_without_reprobing() {
        let (_dir, path) = tmpfs_pinnable_object("libpinned.so");
        let calibrated = MappedFile {
            identity: StatFileId::from_word(37, 9, None),
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (pins, id, module) = file_with_scripted_proof(&path, calibrated);
        // The entry site: a pin-unchanged unique-inode tmpfs proof reuses.
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        // The lender site: the next pass borrows it without a fresh probe.
        let target = pins.retain_inventory_target(id).unwrap();
        let probes = std::cell::Cell::new(0);
        let probe = |_: &std::fs::File| {
            probes.set(probes.get() + 1);
            Ok(calibrated)
        };
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let mut budget = CaptureWorkBudget::default()
            .with_retained_mapped_identities(RetainedMappedIdentities::from_targets([&target]));
        let (reused, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(probes.get(), 0);
        // Sweep matching uses the same retained proof, still probeless.
        assert_eq!(
            reused.object_mapped_identity(reused.pinned().next().unwrap().id),
            Ok(calibrated)
        );
        assert_eq!(probes.get(), 0);
    }

    #[test]
    fn tmpfs_pin_change_forces_a_fresh_mapped_probe() {
        let (_dir, path) = tmpfs_pinnable_object("libchanging.so");
        let calibrated = MappedFile {
            identity: StatFileId::from_word(37, 9, None),
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        // Any content change moves size/ctime, so the pin no longer matches.
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn tmpfs_overlay_entry_keeps_fresh_mapped_probes() {
        let (_dir, path) = tmpfs_pinnable_object("liboverlay.so");
        let calibrated = MappedFile {
            identity: StatFileId::from_word(37, 9, None),
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (mut pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        pins.by_id.get_mut(&id).unwrap().overlay = true;
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn unknown_stored_magic_never_reuses_mapped_proof() {
        let (_dir, path) = tmpfs_pinnable_object("lib9p.so");
        let calibrated = MappedFile {
            identity: StatFileId::from_word(37, 9, None),
            // 9P (V9FS_SUPER_MAGIC): retention needs the proof itself to
            // be tmpfs, not just the fd under it.
            fs_magic: Some(0x0102_1997),
        };
        let (pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn the_pin_refuses_a_reopened_file_that_is_not_the_one_the_scan_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libpinned.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let read = StatFileId::from_word(37, 9, None);
        let module = |mapped_identity| ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity,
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
        let pin = |module: ScannedModule, pinned: Result<StatFileId, String>| {
            let mut budget = CaptureWorkBudget::default();
            let (objects, skipped) = pin_scanned_view_objects_with(
                &view,
                std::slice::from_ref(&module),
                &mut budget,
                &|_| {
                    pinned.clone().map(|identity| MappedFile {
                        identity,
                        fs_magic: None,
                    })
                },
                None,
                Filing::Untracked,
                &mut Vec::new(),
            )
            .unwrap();
            (objects.pinned().count(), skipped)
        };

        // Same maps key, but the path now resolves to another subvolume's
        // file (btrfs): refused, never pinned as the scanned object.
        let (count, skipped) = pin(module(Some(read)), Ok(StatFileId::from_word(47, 9, None)));
        assert_eq!(count, 0);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].reason.contains("identity_mismatch"),
            "{skipped:?}"
        );
        // The file the scan read: pinned.
        let (count, skipped) = pin(module(Some(read)), Ok(read));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
        // An unreadable pin side keeps the key check as the proof.
        let (count, skipped) = pin(module(Some(read)), Err("EPERM".into()));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
        // No scanned identity (map_files unreadable at scan time): key only.
        let (count, skipped) = pin(module(None), Ok(StatFileId::from_word(47, 9, None)));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
    }

    /// DR-C1b-3: a stat relative to the held `map_files` directory reads
    /// exactly what the full-path stat reads — the followed `vm_file`'s
    /// identity as root, the same `EPERM` unprivileged — and a range that
    /// is not one mapping is not found either way.
    #[test]
    fn a_held_map_files_directory_reads_what_the_path_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libdirfd.so");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        // SAFETY: a private read-only page of a valid fd, unmapped below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let _guard = SelfMapping { base, len: 4096 };
        let start = base as u64;
        let pid = std::process::id();
        let held = MapFilesDir::open(pid).expect("the own map_files directory opens");
        for (low, high) in [(start, start + 4096), (start, start + 8192)] {
            let by_path = map_files_identity(pid, low, high);
            let by_dir = held.identity(low, high);
            match (&by_path, &by_dir) {
                (Ok(path_identity), Ok(dir_identity)) => {
                    assert_eq!(path_identity, dir_identity);
                    assert_eq!(dir_identity.ino, file.metadata().unwrap().ino());
                }
                (Err(path_error), Err(dir_error)) => {
                    assert_eq!(path_error.raw_os_error(), dir_error.raw_os_error());
                    assert_ne!(dir_error.raw_os_error(), Some(libc::ENOSYS));
                }
                _ => panic!("the two reads disagree: {by_path:?} vs {by_dir:?}"),
            }
        }
    }

    /// The stack-rendered `map_files` entry name is exactly what
    /// `format!("{start:x}-{end:x}")` produces, NUL-terminated with no
    /// interior NUL: every hex width, realistic mapping bounds, the `u64`
    /// extremes, and a deterministic pseudo-random sweep.
    #[test]
    fn stack_map_files_names_match_format() {
        fn check(start: u64, end: u64) {
            let mut name = [0u8; MAP_FILES_NAME_LEN];
            let len = write_map_files_name(start, end, &mut name);
            let expected = format!("{start:x}-{end:x}");
            assert_eq!(&name[..len], expected.as_bytes(), "{start:x}-{end:x}");
            assert_eq!(name[len], 0, "missing NUL terminator");
            assert!(
                !name[..len].contains(&0),
                "interior NUL in {start:x}-{end:x}"
            );
            assert_eq!(
                std::ffi::CStr::from_bytes_with_nul(&name[..len + 1])
                    .unwrap()
                    .to_str()
                    .unwrap(),
                expected
            );
        }

        let mut edges = vec![
            0,
            1,
            9,
            10,
            15,
            16,
            17,
            255,
            256,
            4095,
            4096,
            0x400000,
            0x7f0000000000,
            0x7fffffffffff,
            u64::MAX - 1,
            u64::MAX,
        ];
        for width in 0..16u32 {
            let bound = 1u64 << (4 * width);
            edges.extend([bound.saturating_sub(1), bound]);
            if width < 15 {
                edges.push(bound + 1);
            }
        }
        for &start in &edges {
            for &end in &edges {
                check(start, end);
            }
        }
        let mut state = 0x1234_5678_9abc_def1u64;
        for _ in 0..20_000 {
            let mut next = || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            check(next(), next());
        }
    }

    /// Heap allocations per 1,000 `map_files` entry names, `format!` +
    /// `CString` vs the stack writer (C7 A2 measurement; the counter is
    /// per thread, so this runs in the default suite; `--nocapture`
    /// prints the counts).
    #[test]
    fn map_files_name_allocation_count_per_thousand() {
        let (_, old_allocs, old_bytes) = crate::test_alloc::count_allocs_during(|| {
            for i in 0..1000u64 {
                let start = 0x7f00_0000_0000 + i * 0x1000;
                let name = std::ffi::CString::new(format!("{start:x}-{:x}", start + 0x1000))
                    .map_err(std::io::Error::other)
                    .unwrap();
                std::hint::black_box(name);
            }
        });
        let (_, stack_allocs, stack_bytes) = crate::test_alloc::count_allocs_during(|| {
            for i in 0..1000u64 {
                let start = 0x7f00_0000_0000 + i * 0x1000;
                let mut name = [0u8; MAP_FILES_NAME_LEN];
                let len = write_map_files_name(start, start + 0x1000, &mut name);
                std::hint::black_box((name, len));
            }
        });
        println!("format per 1000 names: {old_allocs} allocs, {old_bytes} bytes");
        println!("stack per 1000 names: {stack_allocs} allocs, {stack_bytes} bytes");
        assert!(
            old_allocs >= 1000,
            "format! + CString allocates per name: {old_allocs}"
        );
        assert_eq!(
            (stack_allocs, stack_bytes),
            (0, 0),
            "the stack writer must not allocate"
        );
    }

    /// Indicative wall time per `map_files` entry name, `format!` +
    /// `CString` vs the stack writer (a criterion-free loop, not a
    /// benchmark; run single-threaded:
    /// `test -- --ignored map_files_name_timing --test-threads=1 --nocapture`).
    #[test]
    #[ignore = "manual: indicative map_files-name timing loop, no pass/fail bar; run by hand single-threaded"]
    fn map_files_name_timing_per_thousand() {
        use std::time::Instant;

        const ROUNDS: u64 = 100_000;
        let start = Instant::now();
        for i in 0..ROUNDS {
            let bound = 0x7f00_0000_0000 + i * 0x1000;
            let name = std::ffi::CString::new(format!("{bound:x}-{:x}", bound + 0x1000))
                .map_err(std::io::Error::other)
                .unwrap();
            std::hint::black_box(name);
        }
        let old = start.elapsed();
        let start = Instant::now();
        for i in 0..ROUNDS {
            let bound = 0x7f00_0000_0000 + i * 0x1000;
            let mut name = [0u8; MAP_FILES_NAME_LEN];
            let len = write_map_files_name(bound, bound + 0x1000, &mut name);
            std::hint::black_box((name, len));
        }
        let stack = start.elapsed();
        println!(
            "format per 1000 names: {:.1} ns/name",
            old.as_nanos() as f64 / ROUNDS as f64
        );
        println!(
            "stack per 1000 names: {:.1} ns/name",
            stack.as_nanos() as f64 / ROUNDS as f64
        );
    }

    #[test]
    fn the_held_side_is_the_self_mapped_vm_file_and_fails_closed_unprivileged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libheld.so");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let empty_path = dir.path().join("empty.so");
        std::fs::write(&empty_path, b"").unwrap();
        assert!(self_mapped_file(&std::fs::File::open(&empty_path).unwrap()).map(|mapped| mapped.identity).is_err());
        // An independent mapping of the same file, as a target would hold.
        let other = std::fs::File::open(&path).unwrap();
        // SAFETY: a private read-only page of a valid fd, unmapped below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                other.as_raw_fd(),
                4096,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let _guard = SelfMapping { base, len: 4096 };
        let start = base as u64;
        let target = map_files_identity(std::process::id(), start, start + 4096);
        match self_mapped_file(&held).map(|mapped| mapped.identity) {
            Ok(identity) => {
                assert_eq!(target.unwrap(), identity, "one file, one vm_file identity");
                let metadata = held.metadata().unwrap();
                assert_eq!(identity.ino, metadata.ino());
                // The same entry's statfs is the held file's filesystem.
                let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
                // SAFETY: a valid fd; `buf` is read only on success.
                assert_eq!(
                    unsafe { libc::fstatfs(held.as_raw_fd(), buf.as_mut_ptr()) },
                    0
                );
                // SAFETY: initialized by the successful `fstatfs`.
                // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
                #[allow(clippy::unnecessary_cast)]
                let magic = (unsafe { buf.assume_init().f_type }) as u64 & 0xffff_ffff;
                assert_eq!(self_mapped_file(&held).unwrap().fs_magic, Some(magic));
            }
            Err(error) => {
                // Unprivileged: following map_files is EPERM on both sides.
                assert!(error.contains("Operation not permitted"), "{error}");
                assert_eq!(
                    target.unwrap_err().raw_os_error(),
                    Some(libc::EPERM),
                    "the target side fails closed the same way"
                );
            }
        }
    }
