
    /// Seeded property twin for `same_pin_content`: random pin sets always
    /// match an identical rebuild (any insertion order), and one random
    /// mutation from the catalog always breaks the match. The generator
    /// is a fixed-seed xorshift — no new dependency for two properties.
    #[test]
    fn same_pin_content_holds_over_random_pin_sets_and_mutations() {
        fn xorshift(state: &mut u64) -> u64 {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            x
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        // Restoration (controller ruling 18:58): every mutation arm must
        // actually run, so the refused-pairs arm is counted.
        let mut arm_rounds = [0u32; 6];
        for round in 0..200u64 {
            let count = 1 + (xorshift(&mut state) % 3) as usize;
            let mut entries: Vec<(ObjectKey, String, i64)> = Vec::new();
            for i in 0..count {
                entries.push((
                    overlay(200 + round * 4 + i as u64),
                    format!("{:x}", xorshift(&mut state) & 0xffff),
                    (xorshift(&mut state) % 1000) as i64,
                ));
            }
            let refs: Vec<(ObjectKey, &str, i64)> = entries
                .iter()
                .map(|(k, s, c)| (*k, s.as_str(), *c))
                .collect();
            let base = pin_set(&refs, false);
            let mut twin_entries = refs.clone();
            twin_entries.reverse();
            let twin = pin_set(&twin_entries, false);
            assert!(
                base.same_pin_content(&twin),
                "round {round}: identical content must match in any order"
            );

            let arm = xorshift(&mut state) % 6;
            arm_rounds[arm as usize] += 1;
            let mutated = match arm {
                0 => {
                    let mut m = pin_set(&refs, false);
                    m.by_id.values_mut().next().unwrap().sha256.push('x');
                    m
                }
                1 => {
                    let mut m = pin_set(&refs, false);
                    let pin = &mut m.by_id.values_mut().next().unwrap().pin;
                    let (ino, size, (secs, nanos)) = pin.parts();
                    *pin = scopekit_identity::file::change::Pin::from_parts(
                        ino,
                        size,
                        (secs + 1, nanos),
                    );
                    m
                }
                2 => {
                    let mut m = pin_set(&refs, false);
                    m.by_id.values_mut().next().unwrap().abi = ElfAbi::Ilp32;
                    m
                }
                3 => {
                    let mut m = pin_set(&refs, false);
                    m.reject_key(refs[0].0);
                    m
                }
                4 => {
                    let mut m = pin_set(&refs, false);
                    m.refused_keys.insert((ProcessViewId(90), refs[0].0));
                    m
                }
                _ => {
                    let mut extra = refs.clone();
                    extra.push((overlay(900 + round), "extra", 1));
                    pin_set(&extra, false)
                }
            };
            assert!(
                !base.same_pin_content(&mutated),
                "round {round}: one mutation must break the match"
            );
        }
        assert!(
            arm_rounds.iter().all(|rounds| *rounds > 0),
            "every mutation arm ran, the refused-pairs arm included: {arm_rounds:?}"
        );
    }

    #[test]
    fn retained_target_charge_is_bounded_before_the_first_copy() {
        let mut pins = test_fixture::real_scan_pin(
            Path::new("/usr/bin/true"),
            None,
            1,
            "bank-pre-copy-charge",
        );
        let id = pins.pinned().next().unwrap().id;
        assert_eq!(
            pins.retained_target_copy_allocation_charge(PinnedObjectId(u32::MAX)),
            None
        );
        let entry = pins.by_id.get_mut(&id).unwrap();
        entry.raw.path = String::with_capacity(4096);
        entry.raw.path.push_str("/raw/namespace/provider.so");
        entry.path = String::with_capacity(1024);
        entry.path.push_str("/display/provider.so");
        entry.sha256.reserve(2048);
        entry.build_id = Some(String::with_capacity(512));
        entry.build_id.as_mut().unwrap().push_str("owned-build-id");
        let before = pins.revision();
        let bound = pins.retained_target_copy_allocation_charge(id).unwrap();
        let original = &pins.by_id[&id];
        let expected = [
            Some(&original.raw.path),
            Some(&original.path),
            Some(&original.sha256),
            original.build_id.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|text| text.capacity() + 32)
        .sum::<usize>();
        assert_eq!(bound, expected);
        assert!(
            bound > pins.summary(id).unwrap().path.len() + 1024,
            "raw namespace text and spare capacities must be included"
        );
        assert_eq!(pins.revision(), before, "preallocation lookup is read-only");
        let retained = pins.retain_inventory_target(id).unwrap();
        assert!(
            retained.retained_copy_allocation_charge().unwrap() <= bound,
            "fresh String clones may trim capacity, but cannot exceed the pre-copy bound"
        );
        assert_eq!(retained.entry.raw.path, "/raw/namespace/provider.so");
        assert_eq!(retained.entry.path, "/display/provider.so");
        assert_eq!(pins.revision(), before);
    }

    #[test]
    fn retained_provider_copy_charge_covers_each_actual_cloned_allocation() {
        let pins = test_fixture::real_scan_pin(
            Path::new("/usr/bin/true"),
            None,
            1,
            "provider-copy-charge",
        );
        let id = pins.pinned().next().unwrap().id;
        let mut target = pins.retain_inventory_target(id).unwrap();
        target.entry.raw.path.reserve(129);
        target.entry.path.reserve(257);
        target.entry.sha256.reserve(513);
        let mut build_id = String::with_capacity(128);
        build_id.push_str("a-real-owned-build-id");
        target.entry.build_id = Some(build_id);
        for allocation_case in 0..3 {
            match allocation_case {
                1 => target.entry.build_id = None,
                2 => {
                    // Tiny fresh allocations also exercise the pinned clone
                    // bound; these strings are allocation inputs, not proof.
                    target.entry.raw.path = "r".to_owned();
                    target.entry.path = "p".to_owned();
                    target.entry.sha256 = "s".to_owned();
                    target.entry.build_id = Some("b".to_owned());
                }
                _ => {}
            }
            let charge = target.retained_copy_allocation_charge().unwrap();
            let copy = target.share();
            let sources = [
                Some(&target.entry.raw.path),
                Some(&target.entry.path),
                Some(&target.entry.sha256),
                target.entry.build_id.as_ref(),
            ];
            let copies = [
                Some(&copy.entry.raw.path),
                Some(&copy.entry.path),
                Some(&copy.entry.sha256),
                copy.entry.build_id.as_ref(),
            ];
            let mut actual = 0;
            let mut expected = 0;
            for (source, copy) in sources.into_iter().zip(copies) {
                assert_eq!(source.is_some(), copy.is_some());
                if let (Some(source), Some(copy)) = (source, copy) {
                    assert_eq!(source, copy);
                    assert!(
                        copy.capacity() <= source.capacity(),
                        "pinned fresh String clone bound"
                    );
                    if !source.is_empty() {
                        assert_ne!(source.as_ptr(), copy.as_ptr());
                    }
                    if source.capacity() != 0 {
                        expected += source.capacity()
                            + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
                    }
                    if copy.capacity() != 0 {
                        actual += copy.capacity()
                            + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
                    }
                }
            }
            assert_eq!(
                charge, expected,
                "both independently cloned path fields are included"
            );
            assert!(charge >= actual);
            assert!(target.entry.file.ptr_eq(&copy.entry.file));
            assert!(Arc::ptr_eq(&target.entry.exports, &copy.entry.exports));
        }
    }

    type BeforeHashHook = Box<dyn FnOnce(&mut CaptureWorkBudget)>;

    thread_local! {
        static BEFORE_HASH_HOOK: RefCell<Option<BeforeHashHook>> = RefCell::new(None);
    }

    struct BeforeHashHookGuard;

    impl BeforeHashHookGuard {
        fn install(hook: impl FnOnce(&mut CaptureWorkBudget) + 'static) -> Self {
            BEFORE_HASH_HOOK.with(|slot| {
                assert!(slot.borrow_mut().replace(Box::new(hook)).is_none());
            });
            Self
        }
    }

    impl Drop for BeforeHashHookGuard {
        fn drop(&mut self) {
            BEFORE_HASH_HOOK.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }

    pub(super) fn run_before_hash_test_hook(budget: &mut CaptureWorkBudget) {
        let hook = BEFORE_HASH_HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook(budget);
        }
    }

    fn set_pin_abi(pins: &mut PinnedObjects, key: ObjectKey, abi: ElfAbi) {
        let entry = pins
            .by_id
            .values_mut()
            .find(|entry| entry.raw.key == key)
            .expect("fixture pin");
        entry.abi = abi;
    }

    /// The backing identity a pre-6.8 kernel prints for an overlay mapping:
    /// `00:15` is 0:21, the measured 6.1 rendering of the `overlay(41)` fd.
    fn backing_key() -> ObjectKey {
        ObjectKey {
            device: Device {
                major: 0,
                minor: 21,
            },
            inode: INODE,
        }
    }

    fn probe_tempfile() -> (tempfile::TempDir, std::fs::File) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probed.so");
        std::fs::write(&path, "p11scope-self-mapping-probe:page-one").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        (dir, file)
    }

    #[test]
    fn equal_fd_and_maps_keys_accept_without_consulting_the_probe() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, None);
        let mut budget = CaptureWorkBudget::default();
        assert!(opened_file_matches_maps(
            &file,
            overlay(41),
            overlay(41),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.overlay_checks.get(), 0);
        assert_eq!(probe.probes.get(), 0);
    }

    #[test]
    fn overlay_probe_match_accepts_a_split_identity() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert!(opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.probes.get(), 1);
    }

    #[test]
    fn overlay_probe_mismatch_refuses() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, Some(overlay(43)));
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
    }

    #[test]
    fn non_overlay_mismatch_refuses_without_probing() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(false, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.overlay_checks.get(), 1);
        assert_eq!(probe.probes.get(), 0);
    }

    #[test]
    fn inconclusive_probe_refuses() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, None);
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
    }

    #[test]
    fn overlay_probe_skips_unmappable_files_without_probing() {
        let empty = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::File::open(empty.path()).unwrap();
        let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.probes.get(), 0);
    }

    #[test]
    fn self_mapped_fallback_key_returns_a_differing_probed_key() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &probe),
            Some(backing_key())
        );
    }

    #[test]
    fn self_mapped_fallback_key_stays_none_without_a_retry_worth_making() {
        let (_dir, file) = probe_tempfile();
        let mut budget = CaptureWorkBudget::default();
        let refused = FakeSelfMappingProbe::new(false, Some(backing_key()));
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &refused),
            None
        );
        assert_eq!(refused.probes.get(), 0);
        let inconclusive = FakeSelfMappingProbe::new(true, None);
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &inconclusive),
            None
        );
        let same = FakeSelfMappingProbe::new(true, Some(overlay(41)));
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &same),
            None,
            "a probe that repeats the fd key must not trigger a same-key retry"
        );
    }

    // The maps-line parser tests moved with the parser to
    // `p11scope_manifest::identity`; the adapter below is covered through
    // the real-probe tests against the shared kernel probe.

    /// Independent oracle for the real probe: map the file here and read the
    /// kernel's own maps line for that address with a deliberately minimal
    /// parse, so the probe's read path and parser are both checked. Compared
    /// against the maps rendering, never fstat: on btrfs the same file's
    /// st_dev (anonymous subvolume device, observed 0:37) differs from its
    /// maps s_dev (observed 00:23) — the reason retained identity resolves
    /// through mountinfo.
    fn maps_key_for_fresh_mapping(file: &std::fs::File) -> ObjectKey {
        use std::os::fd::AsRawFd as _;
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED, "the oracle mapping must succeed");
        let addr = addr as u64;
        let text = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mut found = None;
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let range = fields.next().unwrap();
            let (start, end) = range.split_once('-').unwrap();
            let (start, end) = (
                u64::from_str_radix(start, 16).unwrap(),
                u64::from_str_radix(end, 16).unwrap(),
            );
            if start <= addr && addr < end {
                let device = fields.nth(2).unwrap();
                let inode: u64 = fields.next().unwrap().parse().unwrap();
                let (major, minor) = device.split_once(':').unwrap();
                found = Some(ObjectKey {
                    device: Device {
                        major: u64::from_str_radix(major, 16).unwrap(),
                        minor: u64::from_str_radix(minor, 16).unwrap(),
                    },
                    inode,
                });
                break;
            }
        }
        assert_eq!(unsafe { libc::munmap(addr as *mut libc::c_void, 4096) }, 0);
        found.expect("the fresh mapping has a maps line")
    }

    #[test]
    fn real_probe_reports_the_key_maps_shows_for_a_plain_mapping() {
        let (_dir, file) = probe_tempfile();
        let mut budget = CaptureWorkBudget::default();
        let io_before = budget.attempted_io_bytes();
        let probed = KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget)).map(p11scope_manifest::identity::maps_object_key)
            .expect("a plain temp file probes");
        assert!(
            budget.attempted_io_bytes() > io_before,
            "the probe's /proc/self/maps read is charged to the capture budget"
        );
        assert_eq!(probed, maps_key_for_fresh_mapping(&file));
        assert_eq!(
            probed.inode,
            file.metadata().unwrap().ino(),
            "the same file keeps its inode in both renderings"
        );
    }

    /// A retained pre-exec interpreter has no target mapping to compare yet.
    /// On old overlayfs kernels its fd key must not become the live hook key.
    #[test]
    fn preexec_loader_key_uses_the_exact_kernel_maps_identity_on_overlay() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let maps_key = ObjectKey {
            device: Device {
                major: 0,
                minor: 21,
            },
            inode: 712_355,
        };
        let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut budget, &probe).unwrap(),
            maps_key,
            "the live loader record will name the maps identity, not the overlay fd device"
        );
    }

    /// A retained pre-exec interpreter on btrfs splits like an old
    /// overlayfs one: its fd key must not become the live hook key
    /// without the kernel proof.
    #[test]
    fn preexec_loader_key_uses_the_exact_kernel_maps_identity_on_btrfs() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let maps_key = ObjectKey {
            device: Device {
                major: 0,
                minor: 23,
            },
            inode: 712_355,
        };
        let probe = FakeSelfMappingProbe::new_btrfs(Some(maps_key));
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut budget, &probe).unwrap(),
            maps_key,
            "the live loader record will name the maps identity, not the btrfs fd device"
        );
        assert_eq!(probe.probes.get(), 1, "btrfs consults the kernel probe");
    }

    #[test]
    fn preexec_loader_key_refuses_an_inconclusive_overlay_probe() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let probe = FakeSelfMappingProbe::new(true, None);
        assert!(
            preexec_object_key_with(&view, &file, &mut CaptureWorkBudget::default(), &probe)
                .is_err(),
            "an unproven fd identity cannot authorize a future mapped loader"
        );
    }

    #[test]
    fn preexec_loader_key_keeps_the_mount_identity_off_overlayfs() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let probe = FakeSelfMappingProbe::new(false, None);
        let mut budget = CaptureWorkBudget::default();
        let fd_key = retained_object_key(&view, &file, &mut budget).unwrap();
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut budget, &probe).unwrap(),
            fd_key
        );
        assert_eq!(probe.probes.get(), 0, "ordinary mounts need no extra probe");
    }

    #[test]
    fn preexec_loader_key_asks_the_kernel_when_membership_checks_fail() {
        // A failed fstatfs never authorizes the plain fd key: the
        // unplaced file goes to the kernel probe, and an
        // inconclusive probe refuses instead of proving a future
        // mapping — while a kernel answer is used when it answers.
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let probe = FakeSelfMappingProbe::failing_checks(None);
        assert!(
            preexec_object_key_with(&view, &file, &mut CaptureWorkBudget::default(), &probe)
                .is_err(),
            "an unplaced fd with an inconclusive probe refuses"
        );
        assert_eq!(
            probe.probes.get(),
            1,
            "the membership failure consults the kernel probe"
        );
        let maps_key = ObjectKey {
            device: Device {
                major: 0,
                minor: 21,
            },
            inode: 712_355,
        };
        let probe = FakeSelfMappingProbe::failing_checks(Some(maps_key));
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut CaptureWorkBudget::default(), &probe)
                .unwrap(),
            maps_key,
            "a kernel answer names the maps identity past the failure"
        );
    }

    #[test]
    fn preexec_loader_key_refuses_an_exhausted_capture_budget() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert!(!budget.charge(u64::MAX));
        assert!(preexec_object_key(&view, &file, &mut budget).is_err());
    }

    #[test]
    fn real_probe_refuses_an_empty_file() {
        let empty = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::File::open(empty.path()).unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            KernelSelfMappingProbe.kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget)).map(p11scope_manifest::identity::maps_object_key),
            None
        );
    }

    #[test]
    fn real_probe_refuses_an_unmappable_fd() {
        use std::os::unix::fs::OpenOptionsExt as _;
        let (dir, _) = probe_tempfile();
        // O_PATH fds cannot back a mapping, so mmap fails and the probe is
        // inconclusive rather than wrong.
        let unmappable = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(dir.path().join("probed.so"))
            .unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            KernelSelfMappingProbe
                .kernel_maps_key(&unmappable, &mut super::BudgetAdapter(&mut budget)).map(p11scope_manifest::identity::maps_object_key),
            None
        );
    }

    #[test]
    fn real_probe_refuses_when_the_budget_is_exhausted() {
        let (_dir, file) = probe_tempfile();
        let mut budget = CaptureWorkBudget::default();
        assert!(
            !budget.charge(u64::MAX),
            "an oversized charge trips the ceiling"
        );
        assert_eq!(
            KernelSelfMappingProbe.kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget)).map(p11scope_manifest::identity::maps_object_key),
            None
        );
        // Ruling 11:38: the tripped interval renews — the probe
        // admits again instead of stalling permanently.
        assert_eq!(budget.pass_owner().end_pass(), Some(WORK_CEILING_REASON));
        KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget)).map(p11scope_manifest::identity::maps_object_key)
            .expect("the renewed interval readmits the probe");
    }

    /// H-3: one cache reads a view's mount table once and serves every later
    /// identity from it, giving the same keys as a fresh read each time. A
    /// table the kernel reports changed is read again; another view reads its
    /// own.
    #[test]
    fn a_cached_mount_table_is_read_once_and_again_after_a_change() {
        let witness = crate::process::MountChangeWitness::new();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let files: Vec<_> = ["/proc/self/exe", "/bin/sh", "/proc/self/status"]
            .iter()
            .map(|path| std::fs::File::open(path).unwrap())
            .collect();
        let mut budget = CaptureWorkBudget::default();
        let fresh: Vec<_> = files
            .iter()
            .map(|file| retained_object_key(&view, file, &mut budget).unwrap())
            .collect();

        let mut unchanged = MountTableCache::default();
        let before = crate::process::mountinfo_reads_for_test();
        let cached: Vec<_> = files
            .iter()
            .map(|file| {
                retained_object_key_cached(&view, file, &mut unchanged, &mut budget).unwrap()
            })
            .collect();
        assert_eq!(cached, fresh);
        let unchanged_reads = crate::process::mountinfo_reads_for_test() - before;

        let mut changing = MountTableCache::with_change_detector_for_test(|_| true);
        let before = crate::process::mountinfo_reads_for_test();
        for (file, key) in files.iter().zip(&fresh) {
            assert_eq!(
                retained_object_key_cached(&view, file, &mut changing, &mut budget).unwrap(),
                *key
            );
        }
        assert_eq!(crate::process::mountinfo_reads_for_test() - before, 3);

        let other = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
        let before = crate::process::mountinfo_reads_for_test();
        retained_object_key_cached(&other, &files[0], &mut unchanged, &mut budget).unwrap();
        retained_object_key_cached(&other, &files[1], &mut unchanged, &mut budget).unwrap();
        let other_reads = crate::process::mountinfo_reads_for_test() - before;
        // A mount change elsewhere on the host must be read again; only an
        // unchanged table has to be read exactly once per view.
        if !witness.changed() {
            assert_eq!(unchanged_reads, 1, "one read serves every identity");
            assert_eq!(other_reads, 1, "another view reads its own table, once");
        }
    }

    #[test]
    fn open_view_object_refuses_an_identity_matching_mountinfo_prefix() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let full = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let (path, prefix) = [temporary.path(), Path::new("/proc/self/status")]
            .into_iter()
            .find_map(|path| {
                let file = open_regular(path).ok()?;
                let mut prefix = String::new();
                let mut budget = CaptureWorkBudget::default();
                for line in full.lines() {
                    prefix.push_str(line);
                    prefix.push('\n');
                    if identity_of_in_mountinfo(&file, &prefix, &mut budget).is_ok() {
                        return (prefix.len() < full.len()).then_some((path, prefix));
                    }
                }
                None
            })
            .expect("a controlled regular file must have a matching non-final mount row");
        let file = open_regular(path).unwrap();
        assert!(
            identity_of_in_mountinfo(&file, &prefix, &mut CaptureWorkBudget::default()).is_ok(),
            "the prefix contains this opened fd's matching mount ID"
        );
        assert!(
            !full[prefix.len()..].is_empty(),
            "a table suffix must exist"
        );

        let leg_budget = || {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: u64::try_from(prefix.len()).unwrap(),
                total_bytes: u64::try_from(prefix.len() + 1).unwrap(),
            })
        };
        // A view nobody keeps across passes (no parking grant, controller
        // ruling N3) refuses one-shot with the refusal reason and parks
        // nothing: no resume is promised.
        let transient = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
        let refused = open_view_object(&transient, path, &mut leg_budget())
            .expect_err("an incomplete table never yields a key");
        assert_eq!(
            refused,
            crate::discovery::scan::mount_table_read_reason(
                std::process::id(),
                scopekit_procfs::mountinfo::MOUNTINFO_CEILING_REASON
            )
        );
        assert_eq!(transient.parked_mount_table_bytes_for_test(), None);

        // The retained view (its owner grants parking) parks instead, and
        // the next pass resumes from the parked bytes to the same object.
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        view.grant_mount_table_parking(pool.reserver());
        let witness = crate::process::MountChangeWitness::new();
        let reads = crate::process::mountinfo_reads_for_test();
        let mut budget = leg_budget();
        let error = open_view_object(&view, path, &mut budget)
            .expect_err("the real identity caller must return no key from an incomplete table");
        // The mount table is bounded by the per-object leg: a budget too
        // small to prove the complete table refuses at the mountinfo
        // byte ceiling, never with a key (controller ruling 18:58, A).
        assert!(error.contains("mountinfo byte ceiling"), "{error}");
        // Exactly the parked-resume outcome, never the one-shot refusal
        // (both texts carry "mountinfo byte ceiling"): this pass read the
        // leg plus its one probe byte and parked them on the view.
        let parked = u64::try_from(prefix.len() + 1).unwrap();
        assert_eq!(
            error,
            crate::discovery::scan::mount_table_read_reason(
                std::process::id(),
                &format!(
                    "{} ({parked} bytes read so far)",
                    crate::discovery::scan::MOUNTINFO_RESUME_REASON
                ),
            )
        );
        assert_eq!(view.parked_mount_table_bytes_for_test(), Some(parked));

        let (opened, key) = open_view_object(&view, path, &mut CaptureWorkBudget::default())
            .expect("the same caller accepts the EOF-proven complete table");
        assert_eq!(
            key,
            object_key(identity_of(&opened, &mut CaptureWorkBudget::default()).unwrap())
        );
        // Pass 2 resumed the parked read: one table open across both
        // passes, and the slot is empty again.
        if !witness.changed() {
            assert_eq!(crate::process::mountinfo_reads_for_test() - reads, 1);
        }
        assert_eq!(view.parked_mount_table_bytes_for_test(), None);
    }

    #[test]
    fn a_missing_mount_id_re_reads_the_table_once_before_failing() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // A table that names every mount except this fd's own: the resolver
        // reports the mount missing, exactly as under mount-table churn.
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let fresh = format!(
            "{} 1 9:9 / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let found = identity_of_in_mountinfo_with_reread(&file, stale, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Ok(fresh.clone())
        })
        .expect("one re-read must heal a churned mount row");
        assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
        assert_eq!(found.mount_id, observer.mount_id);
        assert_eq!(
            (found.device_major, found.device_minor),
            (9, 9),
            "the key must resolve in the re-read table, not the stale one"
        );
        assert_eq!(found.inode, observer.inode, "inode still comes from fstat");
    }

    #[test]
    fn a_persistently_missing_mount_id_keeps_todays_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let error = identity_of_in_mountinfo_with_reread(&file, stale, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Ok(stale.to_string())
        })
        .expect_err("a mount missing from both reads must still fail");
        assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "persistent absence keeps today's error text byte-for-byte"
        );
    }

    #[test]
    fn failed_re_read_keeps_the_first_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let error = identity_of_in_mountinfo_with_reread(&file, stale, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Err("stale".into())
        })
        .expect_err("a failed re-read must keep the first missing-mount error");
        assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a failed re-read keeps the first error text byte-for-byte"
        );
    }

    #[test]
    fn failed_re_read_with_a_park_refusal_reports_the_refusal() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let refused = format!(
            "{} ({} bytes read so far)",
            crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
            11
        );
        let error = identity_of_in_mountinfo_with_reread(
            &file,
            stale,
            &mut CaptureWorkBudget::default(),
            |_| Err(refused.clone()),
        )
        .expect_err("a refused re-read must report the refusal");
        assert_eq!(
            error, refused,
            "a pool refusal preempts the unverified missing-mount claim"
        );
    }
