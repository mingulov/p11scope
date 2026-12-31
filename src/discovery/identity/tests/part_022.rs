
    /// Acquire one re-proven pin through the table, or fail with the
    /// named expectation. The live reason is immaterial while the
    /// table holds room: every twin below asserts `Held`.
    fn acquire_held_for_test(table: &mut HandleTable, proved: ProvedEntry, message: &str) -> Held {
        let ProvedEntry { file, meta } = proved;
        match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("{message}: deferred with {reason:?}")
            }
        }
    }

    /// A scripted ext4 mapped proof under `key` (what a privileged
    /// `map_files` read would prove): same shape as `share_pair_for`'s
    /// injected proof, for table-level twins that file directly.
    fn mapped_proof_for_test(key: ObjectKey) -> MappedFile {
        let (Ok(major), Ok(minor)) = (
            u32::try_from(key.device.major),
            u32::try_from(key.device.minor),
        ) else {
            panic!("fixture device does not fit: {:?}", key.device);
        };
        MappedFile {
            identity: StatFileId::from_word(libc::makedev(major, minor), key.inode, None),
            fs_magic: Some(0xef53),
        }
    }

    /// Handle-table twin of `reviewed_one_scan_pin_per_physical_file`:
    /// one filed handle per physical file, shared across views. A second
    /// view's proven pin over the same file shares the resident fd
    /// instead of filing a new row, so the reserve debit counts zero new
    /// fds for it. Same fixtures, same ext4 `key_is_identity` proof.
    #[test]
    fn handle_table_share_lends_one_fd_per_physical_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, Some(0xef53));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the same file shares",
        );
        assert!(!borrower.inserted, "a share files no new row");
        assert_eq!(table.len(), 1);
        assert!(
            std::sync::Arc::ptr_eq(lender.handle.arc(), borrower.handle.arc()),
            "the second view shares the retained pin's fd",
        );
        assert_eq!(
            borrower.mapped, lender.mapped,
            "the borrower inherits the resident proof",
        );
    }

    /// Healthy control for the share twin above: each view opens its own
    /// fd at pin time, before any sharing. Passes before and after the
    /// fix: sharing swaps the fd afterwards, construction still opens.
    #[test]
    fn reviewed_scan_pins_open_per_view_before_sharing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, Some(0xef53));
        assert_eq!(retained.entry_count_for_test(), 1);
        assert_eq!(incoming.entry_count_for_test(), 1);
        assert!(
            !std::sync::Arc::ptr_eq(
                &retained.file_for(retained_id).unwrap(),
                &incoming.file_for(incoming_id).unwrap(),
            ),
            "each view opens its own fd before sharing",
        );
    }

    /// Handle-table twin of
    /// `reviewed_shared_scan_pin_refuses_unproven_filesystem`: btrfs is
    /// retained by `may_retain` but is NOT on
    /// `KEY_IS_IDENTITY_FILESYSTEMS` (one maps device for every
    /// subvolume), so the same key there never shares. Same fixtures,
    /// same `0x9123683e` magic.
    #[test]
    fn handle_table_share_refuses_unproven_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) =
            share_pair_for(&path, Some(0x9123_683e));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "btrfs keys never share a pin");
        assert_eq!(table.len(), 2);
        assert!(
            !std::sync::Arc::ptr_eq(lender.handle.arc(), borrower.handle.arc()),
            "the unproven filesystem keeps its own fd",
        );
    }

    /// Handle-table twin of `reviewed_shared_scan_pin_refuses_without_proof`:
    /// a resident without a `mapped` proof lends nothing, even for the
    /// same file and key. Same fixtures.
    #[test]
    fn handle_table_share_refuses_without_proof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, None);
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "an unproven pin never lends its fd");
        assert_eq!(table.len(), 2);
    }

    /// Handle-table twin of
    /// `reviewed_shared_scan_pin_keeps_distinct_files_apart`: distinct
    /// files never share, however proven both pins are. Same fixtures,
    /// same distinct ext4 files.
    #[test]
    fn handle_table_share_keeps_distinct_files_apart() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::write(&first, b"first-bytes").unwrap();
        std::fs::write(&second, b"second-bytes").unwrap();
        let (retained, retained_id, _, _) = share_pair_for(&first, Some(0xef53));
        let (_, _, incoming, incoming_id) = share_pair_for(&second, Some(0xef53));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "a distinct file keeps its own fd");
        assert_eq!(table.len(), 2);
    }

    /// Handle-table twin of `reviewed_shared_scan_pin_releases_with_last_view`:
    /// a shared fd outlives each single share but closes with the last
    /// one — release on drop, through the shared `Arc`, with no
    /// explicit close path. Rows hold only `Weak`s, so the table never
    /// keeps a dead fd open. Same fixtures.
    #[test]
    fn handle_table_share_releases_with_last_view() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, Some(0xef53));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the same file shares",
        );
        assert!(!borrower.inserted);
        let weak = std::sync::Arc::downgrade(borrower.handle.arc());
        drop(borrower);
        assert!(
            weak.upgrade().is_some(),
            "one dropped share leaves the shared fd open",
        );
        drop(lender);
        assert!(
            weak.upgrade().is_none(),
            "the last dropped share closes the shared fd",
        );
        let stats = table.prune(usize::MAX);
        assert_eq!((stats.reaped, stats.pending), (1, 0));
        assert_eq!(table.len(), 0);
    }

    /// Handle-table twin of `reviewed_shared_scan_pin_refuses_pre_copy_up`:
    /// a witness-proven pre-copy-up observation pins the lower file
    /// behind the merged mapping: its key names another file, so it
    /// never shares (and is never lent to) a plain pin under the same
    /// key. Same fixtures.
    #[test]
    fn handle_table_share_refuses_pre_copy_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, mut incoming, incoming_id) =
            share_pair_for(&path, Some(0xef53));
        incoming.by_id.get_mut(&incoming_id).unwrap().pre_copy_up = true;
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "a pre-copy-up pin keeps its own fd");
        assert_eq!(table.len(), 2);
    }

    /// Task-6 shared-count twin (supersedes the fix6 A2 shared-count
    /// original): two views over one file file one row; dropping the
    /// second file's view and pruning leaves one row.
    #[test]
    fn handle_table_shared_files_count_once() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::write(&first, b"first-bytes").unwrap();
        std::fs::write(&second, b"second-bytes").unwrap();
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let retained = test_fixture::real_scan_pin(&first, None, 0, sha);
        let incoming = test_fixture::real_scan_pin(&second, None, 1, sha);
        let mut shared = test_fixture::real_scan_pin(&first, None, 1, sha);
        let shared_id = *shared.by_id.keys().next().unwrap();
        let retained_handle = retained.by_id.values().next().unwrap().file.clone();
        shared.by_id.get_mut(&shared_id).unwrap().file = retained_handle;
        let mut table = HandleTable::new(1000);
        let mut held = Vec::new();
        for pins in [&retained, &incoming, &shared] {
            for entry in pins.by_id.values() {
                held.push(table.adopt_existing(&entry.file));
            }
        }
        assert_eq!(table.len(), 2, "the shared pin adds no new row");
        drop(incoming);
        held.remove(1);
        table.prune(usize::MAX);
        assert_eq!(table.len(), 1, "two views over one file file one row");
    }

    /// Copies of `/bin/true` as pinnable scan modules for the pin-wait
    /// twins. Each module's key is the production maps-comparable
    /// resolution for its copy, so the pin path's own identity guard
    /// passes on any filesystem and the twins exercise only handle
    /// exhaustion, never identity resolution.
    fn pin_wait_modules(
        view: &ProcessView,
        dir: &Path,
        count: usize,
        budget: &mut CaptureWorkBudget,
    ) -> Vec<ScannedModule> {
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut mounts = MountTableCache::default();
        (0..count)
            .map(|n| {
                let path = dir.join(format!("lib{n:03}.so"));
                std::fs::write(&path, &bytes).unwrap();
                let (_file, key) =
                    open_view_object_cached(view, &path, &mut mounts, budget).unwrap();
                let mut module = test_fixture::module(key);
                module.view = view.id();
                module.mount_namespace = view.mount_namespace();
                module.key = key;
                module.path = path.to_str().unwrap().to_string();
                module.tables = Vec::new();
                module
            })
            .collect()
    }

    /// Healthy control for the exhaustion twin below: with headroom every
    /// pin lands and no wait is filed. Green before and after the fix; a
    /// red here means the fixture (not the code) is wrong.
    #[test]
    fn reviewed_pin_open_headroom_pins_without_wait() {
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 2, &mut budget);
        let (pins, skipped) = pin_scanned_view_objects(&view, &modules, &mut budget).unwrap();
        assert!(skipped.is_empty(), "headroom pins cleanly: {skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 2);
        assert!(pins.rejected_keys.is_empty());
    }

    /// View-collapse fix6 A3: EMFILE/ENFILE while opening a
    /// library waits for the next tick — a counted named gap, never a
    /// permanent skip. With soft AND hard `RLIMIT_NOFILE` at 64, pinning
    /// 96 libraries exhausts the table mid-pass: every failure must file
    /// the wait gap, no waited key may be rejected (here or through
    /// `absorb` into the capture-lifetime set), and the same key pins
    /// cleanly once capacity frees. Runs in an isolated child: lowering
    /// the hard limit is process-global and irreversible.
    #[test]
    fn reviewed_pin_open_exhaustion_waits_and_retries() {
        const TEST: &str =
            "discovery::identity::tests::reviewed_pin_open_exhaustion_waits_and_retries";
        if !crate::test_support::isolation::enter(TEST, "pin-wait") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 96, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 64,
            "the box must allow a 64 hard fd limit for the pin-wait child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(64);
        let (pins, skipped) = pin_scanned_view_objects(&view, &modules, &mut budget).unwrap();
        let waited: Vec<_> = skipped
            .iter()
            .filter(|skip| skip.subject == "library file open")
            .collect();
        assert!(
            !waited.is_empty(),
            "exhaustion must wait, never skip silently: {skipped:?}"
        );
        assert_eq!(
            waited.len(),
            skipped.len(),
            "every failure under exhaustion is a wait: {skipped:?}"
        );
        assert!(
            waited
                .iter()
                .all(|skip| skip.reason.contains("waits for the next tick")),
            "the wait gap names the retry: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
        // The capture-lifetime set absorbs the waited pass without
        // inheriting any rejection for the waited keys.
        let mut engine_pins = PinnedObjects::empty();
        let absorb_skips = engine_pins.absorb(pins);
        assert!(
            engine_pins.rejected_keys.is_empty(),
            "absorb carries no wait rejection: {:?}",
            engine_pins.rejected_keys
        );
        drop(absorb_skips);
        drop(engine_pins);
        // Retry after capacity frees: the first module pins cleanly with
        // no skip at all, proving the wait left nothing sticky behind.
        let mut budget = CaptureWorkBudget::default();
        let (retry_pins, retry_skipped) =
            pin_scanned_view_objects(&view, &modules[..1], &mut budget).unwrap();
        assert!(
            retry_skipped.is_empty(),
            "the retry pins cleanly: {retry_skipped:?}"
        );
        assert_eq!(retry_pins.entry_count_for_test(), 1);
    }

    /// Healthy control for the intra-scan burst twin below: one pin with
    /// headroom and the tick threaded lands cleanly — the budget path
    /// changes nothing when the reserve holds. Green before and after.
    #[test]
    fn single_pin_scan_with_reserve_pins_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(skipped.is_empty(), "headroom pins cleanly: {skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 1);
        assert!(pins.rejected_keys.is_empty());
    }

    /// View-collapse fix7 F1 (blocking
    /// `multi_pin_scan_must_defer_before_emfile`, production-ized): the fd
    /// guard admits whole scans while the pin debit runs after the scan
    /// opened every file — one scan with many distinct pins hits `EMFILE`
    /// mid-scan. With soft AND hard `RLIMIT_NOFILE` at 256, blockers
    /// holding the table to exactly 8 projected pin-opens above the
    /// reserve, and the tick threaded into pinning, a single 64-pin scan
    /// must stop after exactly those 8: the rest wait under the named
    /// reserve gap, never rejected, never attempted (no `EMFILE` text
    /// anywhere — the stop comes first), and the whole scan retries
    /// cleanly once capacity frees. Runs in an isolated child: lowering
    /// the hard limit is process-global and irreversible.
    #[test]
    fn multi_pin_scan_must_defer_before_emfile() {
        const TEST: &str = "discovery::identity::tests::multi_pin_scan_must_defer_before_emfile";
        if !crate::test_support::isolation::enter(TEST, "pin-burst") {
            return;
        }
        const PINS: usize = 64;
        const HEADROOM: usize = 8;
        const SOFT: u64 = 256;
        // The 64 distinct modules are built before the limit drops: the
        // fixture's transient opens need room while the limit is high.
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 256 hard fd limit for the pin-burst child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        // Blockers hold the table to exactly HEADROOM projected pin-opens
        // above the reserve; real room stays ample (~136 free), so only
        // the projection can stop this scan — never a real `EMFILE`.
        let target_open = SOFT - crate::fd_budget::VIEW_ADMISSION_FD_RESERVE - HEADROOM as u64;
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= target_open,
                "ambient fds already past the {target_open} target: {open}"
            );
            if open == target_open {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        assert!(
            !crate::fd_budget::reserve_defers(Some(&tick), crate::fd_budget::VIEW_ADMISSION_FD_RESERVE),
            "the blocked table still admits the scan"
        );
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            HEADROOM,
            "the scan stops after exactly the projected headroom: {skipped:?}"
        );
        let waited: Vec<_> = skipped
            .iter()
            .filter(|skip| skip.subject == "library file open")
            .collect();
        assert_eq!(
            waited.len(),
            PINS - HEADROOM,
            "every unprocessed pin waits: {skipped:?}"
        );
        assert_eq!(
            waited.len(),
            skipped.len(),
            "nothing else is skipped: {skipped:?}"
        );
        assert!(
            waited
                .iter()
                .all(|skip| skip.reason.contains(PIN_RESERVE_STOP_DETAIL)),
            "the waits name the pre-emptive reserve stop: {skipped:?}"
        );
        assert!(
            !skipped
                .iter()
                .any(|skip| skip.reason.contains("Too many open files")),
            "no EMFILE: the stop came first: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
        // The capture-lifetime set absorbs the stopped pass without
        // inheriting any rejection for the waited keys.
        let mut engine_pins = PinnedObjects::empty();
        let absorb_skips = engine_pins.absorb(pins);
        assert!(
            engine_pins.rejected_keys.is_empty(),
            "absorb carries no wait rejection: {:?}",
            engine_pins.rejected_keys
        );
        drop(absorb_skips);
        drop(engine_pins);
        // Retry after capacity frees: the whole 64-pin scan pins cleanly
        // with no skip at all, proving the stop left nothing sticky.
        drop(blockers);
        let mut budget = CaptureWorkBudget::default();
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (retry_pins, retry_skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(
            retry_skipped.is_empty(),
            "the retry pins cleanly: {retry_skipped:?}"
        );
        assert_eq!(retry_pins.entry_count_for_test(), PINS);
    }

    /// Parked-fd decision-time twin (finding 3): a granted view's scan
    /// projects one fd of headroom for the mount-table park it may
    /// retain. With soft AND hard `RLIMIT_NOFILE` at 256 and blockers
    /// holding the table to exactly one projected open above the
    /// reserve, the scan defers whole under the named reserve gap before
    /// attempting any open — the park never sneaks past the reserve.
    /// Runs in an isolated child: lowering the hard limit is
    /// process-global and irreversible.
    #[test]
    fn granted_scan_projects_park_headroom_and_defers_whole() {
        const TEST: &str =
            "discovery::identity::tests::granted_scan_projects_park_headroom_and_defers_whole";
        if !crate::test_support::isolation::enter(TEST, "park-headroom") {
            return;
        }
        const PINS: usize = 4;
        const SOFT: u64 = 256;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        view.grant_mount_table_parking(pool.reserver());
        // A tiny leg, so any attempted mountinfo read would park at
        // its leg instead of completing.
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 10,
            total_bytes: u64::MAX,
        });
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 256 hard fd limit for the park-headroom child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        // The exact boundary: one projected pin-open of headroom fits,
        // but the park headroom on top breaches.
        let target_open = SOFT - crate::fd_budget::VIEW_ADMISSION_FD_RESERVE - 1;
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= target_open,
                "ambient fds already past the {target_open} target: {open}"
            );
            if open == target_open {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        assert!(
            !crate::fd_budget::reserve_defers(Some(&tick), crate::fd_budget::VIEW_ADMISSION_FD_RESERVE),
            "the blocked table still admits the scan"
        );
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            0,
            "the scan stops before any open: {skipped:?}"
        );
        assert_eq!(skipped.len(), PINS, "every pin waits: {skipped:?}");
        assert!(
            skipped.iter().all(|skip| skip.subject == PIN_WAIT_SUBJECT),
            "the waits file the defer-whole subject: {skipped:?}"
        );
        assert!(
            skipped
                .iter()
                .all(|skip| skip.reason.contains(PIN_RESERVE_STOP_DETAIL)),
            "the waits name the pre-emptive reserve stop: {skipped:?}"
        );
        assert_eq!(
            view.parked_mount_table_bytes_for_test(),
            None,
            "no park sneaks past the reserve"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
    }

    /// Control for the park-headroom twin: with one more fd of headroom
    /// the same scan attempts its reads and parks at the tiny leg, so
    /// the deferral above is the reserve gate, not an inability to park.
    #[test]
    fn granted_scan_with_park_headroom_parks_at_the_leg() {
        const TEST: &str =
            "discovery::identity::tests::granted_scan_with_park_headroom_parks_at_the_leg";
        if !crate::test_support::isolation::enter(TEST, "park-control") {
            return;
        }
        const PINS: usize = 4;
        const SOFT: u64 = 256;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        view.grant_mount_table_parking(pool.reserver());
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 10,
            total_bytes: u64::MAX,
        });
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 256 hard fd limit for the park-control child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        let target_open = SOFT - crate::fd_budget::VIEW_ADMISSION_FD_RESERVE - 2;
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= target_open,
                "ambient fds already past the {target_open} target: {open}"
            );
            if open == target_open {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(
            view.parked_mount_table_bytes_for_test().is_some(),
            "the tiny leg parks"
        );
        assert!(
            skipped.iter().all(|skip| skip.subject != PIN_WAIT_SUBJECT),
            "nothing waits on the reserve gate: {skipped:?}"
        );
        assert!(
            skipped.iter().all(|skip| skip
                .reason
                .contains(crate::discovery::scan::MOUNTINFO_RESUME_REASON)),
            "every pin names the leg it parked at: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "parked reads reject nothing: {:?}",
            pins.rejected_keys
        );
    }

    /// View-collapse fix8 F2 (blocking reserve probe, kept as the
    /// regression twin): with soft AND hard `RLIMIT_NOFILE` at 512, the
    /// table blocked to a 350 snapshot, and 300 distinct pins requested in
    /// ONE scan, the per-open projected-headroom guard (fix7) must stop
    /// the scan before any open fails — waits under the named reserve
    /// gap, never rejected, never attempted, no `EMFILE` text anywhere.
    /// Runs in an isolated child: lowering the hard limit is
    /// process-global and irreversible.
    #[test]
    fn review_many_distinct_pins_in_one_scan_respects_reserve() {
        const TEST: &str =
            "discovery::identity::tests::review_many_distinct_pins_in_one_scan_respects_reserve";
        if !crate::test_support::isolation::enter(TEST, "f2-reserve") {
            return;
        }
        const PINS: usize = 300;
        const SOFT: u64 = 512;
        const SNAPSHOT: u64 = 350;
        // The 300 distinct modules are built before the limit drops: the
        // fixture's transient opens need room while the limit is high.
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 512 hard fd limit for the f2-reserve child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        // Blockers hold the table at exactly the review's 350 snapshot;
        // real room stays ample (~162 free), so only the projection can
        // stop this scan — never a real `EMFILE`.
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= SNAPSHOT,
                "ambient fds already past the {SNAPSHOT} target: {open}"
            );
            if open == SNAPSHOT {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        assert!(
            !crate::fd_budget::reserve_defers(Some(&tick), crate::fd_budget::VIEW_ADMISSION_FD_RESERVE),
            "the blocked table still admits the scan"
        );
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        // 350 + 0 + 34 + 1 = 385: the 35th open would leave 127 free,
        // below the 128 reserve — so exactly 34 land and 266 wait.
        assert_eq!(
            pins.entry_count_for_test(),
            34,
            "the scan stops after exactly the projected headroom: {skipped:?}"
        );
        let waited: Vec<_> = skipped
            .iter()
            .filter(|skip| skip.subject == "library file open")
            .collect();
        assert_eq!(
            waited.len(),
            PINS - 34,
            "every unprocessed pin waits: {skipped:?}"
        );
        assert_eq!(
            waited.len(),
            skipped.len(),
            "nothing else is skipped: {skipped:?}"
        );
        assert!(
            waited
                .iter()
                .all(|skip| skip.reason.contains(PIN_RESERVE_STOP_DETAIL)),
            "the waits name the pre-emptive reserve stop: {skipped:?}"
        );
        assert!(
            !skipped
                .iter()
                .any(|skip| skip.reason.contains("Too many open files")),
            "no EMFILE: the stop came first: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
        // Retry after capacity frees: the whole 300-pin scan pins cleanly
        // with no skip at all, proving the stop left nothing sticky.
        drop(blockers);
        let mut budget = CaptureWorkBudget::default();
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (retry_pins, retry_skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(
            retry_skipped.is_empty(),
            "the retry pins cleanly: {retry_skipped:?}"
        );
        assert_eq!(retry_pins.entry_count_for_test(), PINS);
    }

    /// Handle-table twin (script A, no mid-scan change) of
    /// `review_one_scan_must_not_hold_more_than_a_thousand_libraries`:
    /// 1001 distinct files against a cap-1000 table stop after exactly
    /// 1000 rows: the rest wait under the named budget gap, never
    /// rejected, and the table holds exactly the cap. Same
    /// `pin_wait_modules` fixture, same rlimit raise and restore.
    #[test]
    fn handle_table_scan_stops_at_exactly_the_cap() {
        const TEST: &str = "discovery::identity::tests::handle_table_scan_stops_at_exactly_the_cap";
        if !crate::test_support::isolation::enter(TEST, "handle-cap") {
            return;
        }
        const PINS: usize = 1001;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 2048,
            "the box must allow a wide soft fd limit for the 1001-handle twin"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::raise_soft_to_hard();
        {
            let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
            assert!(
                !crate::fd_budget::reserve_defers(Some(&tick), crate::fd_budget::VIEW_ADMISSION_FD_RESERVE),
                "the wide-open table admits the scan"
            );
            let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
            let (pins, skipped) = pin_scanned_view_objects_with_table(
                &view,
                &modules,
                &mut budget,
                Some(&tick),
                table.filer(),
                DeferredReason::Live,
            )
            .unwrap();
            assert_eq!(
                table.len(),
                crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES,
                "the scan stops at exactly the handle cap: {skipped:?}"
            );
            assert_eq!(
                pins.entry_count_for_test(),
                crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES,
                "every row carries its entry: {skipped:?}"
            );
            let waited: Vec<_> = skipped
                .iter()
                .filter(|skip| skip.subject == "library file open")
                .collect();
            assert_eq!(
                waited.len(),
                PINS - crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES,
                "every over-cap pin waits: {skipped:?}"
            );
            assert_eq!(
                waited.len(),
                skipped.len(),
                "nothing else is skipped: {skipped:?}"
            );
            assert!(
                waited
                    .iter()
                    .all(|skip| skip.reason.contains(PIN_BUDGET_STOP_DETAIL)),
                "the waits name the pre-emptive budget stop: {skipped:?}"
            );
            assert!(
                pins.rejected_keys.is_empty(),
                "waited keys are never rejected: {:?}",
                pins.rejected_keys
            );
            assert_eq!(
                table.stats().admits,
                crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64,
                "the scan inserts exactly the cap, never 1001"
            );
            assert_eq!(table.stats().shares, 0, "distinct files never share");
        }
    }
