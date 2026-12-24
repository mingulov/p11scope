
    /// Pre-open prune twin: a table that only *looks* full (every row
    /// dead) prunes before the fast path files a wait — the pin lands
    /// instead of stopping the scan under a false budget gap.
    #[test]
    fn handle_table_preopen_prunes_dead_rows_before_waiting() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let mut table = HandleTable::new(1);
        // One dead row at the cap: the Held drops while its row stands.
        let fill = dir.path().join("fill.so");
        std::fs::write(&fill, b"fill-bytes").unwrap();
        let metadata = std::fs::metadata(&fill).unwrap();
        let maps = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = ProvedEntry::for_test(
            std::fs::File::open(&fill).unwrap(),
            maps,
            "fill-digest",
            None,
        );
        let ProvedEntry { file, meta } = proved;
        let held = match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("prefill admits: deferred with {reason:?}")
            }
        };
        assert!(held.inserted);
        drop(held);
        assert_eq!(table.len(), 1, "the dead row still stands");
        let prunes_before = table.stats().prunes;
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &view,
            &modules,
            &mut budget,
            None,
            table.filer(),
            DeferredReason::Live,
        )
        .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            1,
            "the pin lands after the prune: {skipped:?}"
        );
        assert!(
            !skipped
                .iter()
                .any(|skip| skip.reason.contains(PIN_BUDGET_STOP_DETAIL)),
            "no false budget stop: {skipped:?}"
        );
        assert!(
            table.stats().prunes > prunes_before,
            "the fast path pruned before deciding"
        );
    }

    /// Census twin: a stop from the pre-open shortcut counts in the
    /// census defers exactly like an acquire refusal — the `-v` census
    /// must not under-report budget stops.
    #[test]
    fn handle_table_preopen_stop_counts_in_census_defers() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let mut table = HandleTable::new(1);
        // One live row at the cap: the pin cannot share, so the
        // pre-open shortcut stops the scan before any open.
        let fill = dir.path().join("fill.so");
        std::fs::write(&fill, b"fill-bytes").unwrap();
        let metadata = std::fs::metadata(&fill).unwrap();
        let maps = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = ProvedEntry::for_test(
            std::fs::File::open(&fill).unwrap(),
            maps,
            "fill-digest",
            None,
        );
        let ProvedEntry { file, meta } = proved;
        let live = match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("prefill admits: deferred with {reason:?}")
            }
        };
        assert!(live.inserted);
        let (_pins, skipped) = pin_scanned_view_objects_with_table(
            &view,
            &modules,
            &mut budget,
            None,
            table.filer(),
            DeferredReason::Live,
        )
        .unwrap();
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains(PIN_BUDGET_STOP_DETAIL)),
            "the shortcut stops the scan: {skipped:?}"
        );
        assert_eq!(table.stats().admits, 1, "no acquire ran past the shortcut");
        assert_eq!(
            table.stats().defers,
            1,
            "the pre-open stop counts in the census defers"
        );
        drop(live);
    }

    /// One-shot wording twin: a one-shot lane never retries, so its
    /// budget stop says the run does not retry instead of waiting
    /// for a next tick that never comes.
    #[test]
    fn handle_table_inspect_stop_names_no_retry() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let mut table = HandleTable::new(1);
        // One live row at the cap: the Held is kept, so no prune can
        // free room and the fresh pin must stop.
        let fill = dir.path().join("fill.so");
        std::fs::write(&fill, b"fill-bytes").unwrap();
        let metadata = std::fs::metadata(&fill).unwrap();
        let maps = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = ProvedEntry::for_test(
            std::fs::File::open(&fill).unwrap(),
            maps,
            "fill-digest",
            None,
        );
        let ProvedEntry { file, meta } = proved;
        let held = match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("prefill admits: deferred with {reason:?}")
            }
        };
        assert!(held.inserted);
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &view,
            &modules,
            &mut budget,
            None,
            table.filer(),
            DeferredReason::Inspect,
        )
        .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            0,
            "the pin stops at the full table: {skipped:?}"
        );
        assert!(
            !skipped.iter().any(|skip| skip.reason.contains("next tick")),
            "no next tick in a one-shot lane: {skipped:?}"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("the run does not retry")),
            "the stop names the terminal wait: {skipped:?}"
        );
        drop(held);
    }

    /// Handle-table twin (script B, file replaced between two acquires
    /// of one maps key) of
    /// `review_one_scan_must_not_hold_more_than_a_thousand_libraries`:
    /// the replacement files its own row — never a silent share — with
    /// no gaps while the table holds room, and `len` stays within the
    /// cap. The 1001 case cannot return: routing is by proven file
    /// identity, and the cap is checked at every insert.
    #[test]
    fn handle_table_replacement_files_two_rows_without_exceeding_cap() {
        let dir = tempfile::tempdir().unwrap();
        let lower = dir.path().join("lib.so");
        let upper = dir.path().join("lib.so.1");
        std::fs::write(&lower, b"same-bytes").unwrap();
        std::fs::write(&upper, b"same-bytes").unwrap();
        // One maps key (the merged mapping), two kernel files, one
        // digest: only the proven file identity routes them apart.
        let maps = {
            let metadata = std::fs::metadata(&lower).unwrap();
            ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            }
        };
        let mut table = HandleTable::new(2);
        let first = acquire_held_for_test(
            &mut table,
            ProvedEntry::for_test(
                std::fs::File::open(&lower).unwrap(),
                maps,
                "aa",
                Some(mapped_proof_for_test(maps)),
            ),
            "the lower file admits",
        );
        assert!(first.inserted);
        let second = acquire_held_for_test(
            &mut table,
            ProvedEntry::for_test(
                std::fs::File::open(&upper).unwrap(),
                maps,
                "aa",
                Some(mapped_proof_for_test(maps)),
            ),
            "the replacement admits beside it",
        );
        assert!(
            second.inserted,
            "a replaced file never silently shares the old row"
        );
        assert_eq!(table.len(), 2);
        assert!(
            table.len() <= 2,
            "the replacement stays within the cap, never 1001"
        );
    }

    /// Handle-table twin of `budget_stop_never_starves_a_fully_shared_scan`:
    /// a full table still shares: two borrowers over proven ext4 lender
    /// rows file no new rows and no gaps. The table is pre-filled with
    /// 998 live rows (same rlimit raise and restore as the 1001-handle
    /// twin); the two lenders carry the same ext4 `0xef53` proofs.
    #[test]
    fn handle_table_full_table_shares_without_gaps() {
        const TEST: &str =
            "discovery::identity::tests::handle_table_full_table_shares_without_gaps";
        if !crate::test_support::isolation::enter(TEST, "handle-full-share") {
            return;
        }
        const PREFILL: usize = 998;
        let dir = tempfile::tempdir().unwrap();
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 2048,
            "the box must allow a wide soft fd limit for the full-table twin"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::raise_soft_to_hard();
        let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
        let mut live = Vec::new();
        for n in 0..PREFILL {
            let path = dir.path().join(format!("prefill{n:04}.so"));
            std::fs::write(&path, format!("prefill-{n}")).unwrap();
            let metadata = std::fs::metadata(&path).unwrap();
            let maps = ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            };
            let held = acquire_held_for_test(
                &mut table,
                ProvedEntry::for_test(
                    std::fs::File::open(&path).unwrap(),
                    maps,
                    &format!("prefill-{n:04}"),
                    None,
                ),
                "prefill admits",
            );
            assert!(held.inserted);
            live.push(held);
        }
        assert_eq!(table.len(), PREFILL);
        // Two lenders with ext4 proofs fill the table exactly.
        let mut lenders = Vec::new();
        for name in ["lend-a.so", "lend-b.so"] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"lender-bytes").unwrap();
            let metadata = std::fs::metadata(&path).unwrap();
            let maps = ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            };
            let lender = acquire_held_for_test(
                &mut table,
                ProvedEntry::for_test(
                    std::fs::File::open(&path).unwrap(),
                    maps,
                    "lender",
                    Some(mapped_proof_for_test(maps)),
                ),
                "the lender admits",
            );
            assert!(lender.inserted);
            lenders.push((path, maps, lender));
        }
        assert_eq!(
            table.len(),
            crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES
        );
        // Both borrowers share at the cap: no rows, no gaps.
        for (path, maps, lender) in &lenders {
            let borrower = acquire_held_for_test(
                &mut table,
                ProvedEntry::for_test(std::fs::File::open(path).unwrap(), *maps, "lender", None),
                "a fully shared scan proceeds at the cap",
            );
            assert!(!borrower.inserted, "the share files no new row");
            assert!(
                std::sync::Arc::ptr_eq(lender.handle.arc(), borrower.handle.arc()),
                "the borrower shares the lender's fd",
            );
            assert_eq!(borrower.mapped, lender.mapped);
        }
        assert_eq!(
            table.len(),
            crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES
        );
        assert_eq!(
            table.stats().admits,
            crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64
        );
        assert_eq!(table.stats().shares, 2);
    }

    /// A manifest over real files with real inspected identities: every
    /// object pins when the table holds room, so trusted tests fail on
    /// budget behavior, never on identity mismatch.
    fn manifest_for_files(paths: &[PathBuf]) -> Manifest {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key};
        use scopekit_heldfile::open_object;
        let mut objects = Vec::new();
        let mut provenance = Vec::new();
        for (id, path) in paths.iter().enumerate() {
            let file = open_object(path).unwrap();
            let inspected = inspect_file(&file).unwrap();
            let mapping = mapping_file_key(&file).unwrap();
            let spath = path.to_str().unwrap().to_string();
            objects.push(ObjectRecord {
                id: id as u32,
                path: spath.clone(),
                identity: inspected.identity.clone(),
            });
            provenance.push(ProvenanceObject {
                path: spath,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            });
        }
        Manifest {
            schema: p11scope_manifest::manifest::SCHEMA.into(),
            module_path: paths[0].to_str().unwrap().into(),
            objects,
            provenance_objects: provenance,
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions: Vec::new(),
            }],
            vendor_interfaces: vec![],
            alias_groups: vec![],
            selection_evidence: Default::default(),
            getters: Vec::new(),
        }
    }

    /// Task-3 reservation twin (cap-4 seam, R=3): scans fill `cap - R`,
    /// trusted objects admit with zero trusted gaps, the next scan
    /// defers with the existing budget gap, manifests stay intact, and
    /// the reservation releases after the loop.
    #[test]
    fn handle_table_reservation_holds_rows_for_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut trusted_paths = Vec::new();
        for n in 0..3 {
            let path = dir.path().join(format!("trusted{n}.so"));
            std::fs::write(&path, &bytes).unwrap();
            trusted_paths.push(path);
        }
        let manifest = manifest_for_files(&trusted_paths);
        let modules = pin_wait_modules(&view, dir.path(), 2, &mut budget);
        let views = vec![view];
        let mut table = HandleTable::new(4);
        table.reserve_rows(3);
        assert_eq!(table.scan_cap(), 1);
        // Scans fill `cap - R`.
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[..1],
            &mut budget,
            None,
            table.filer(),
            DeferredReason::Live,
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 1);
        assert_eq!(table.len(), 1);
        // Trusted objects admit into the reservation with zero gaps.
        let pinning = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
            &manifest,
            &views,
            &mut budget,
            Filing::Acquire(table.filer(), DeferredReason::Trusted),
        )
        .unwrap();
        assert_eq!(
            pinning.pins.entry_count_for_test(),
            3,
            "{:?}",
            pinning.skipped
        );
        assert!(
            pinning.skipped.is_empty(),
            "reserved trusted objects take no gaps: {:?}",
            pinning.skipped
        );
        assert_eq!(table.len(), 4);
        // The next scan defers with the existing budget gap.
        let (_pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[1..],
            &mut budget,
            None,
            table.filer(),
            DeferredReason::Live,
        )
        .unwrap();
        assert_eq!(skipped.len(), 1);
        assert!(
            skipped[0].reason.contains(PIN_BUDGET_STOP_DETAIL),
            "the wait names the pre-emptive budget stop: {skipped:?}"
        );
        table.release_rows(3);
        assert_eq!(
            table.scan_cap(),
            4,
            "the reservation releases after the loop"
        );
    }

    /// Task-3 two-manifest twin: two manifests totalling more than 512
    /// objects reserve uncapped — R is the full total, all trusted
    /// objects fit, and scans admit into `cap - R`.
    #[test]
    fn handle_table_reservation_uncapped_past_512() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut first_paths = Vec::new();
        let mut second_paths = Vec::new();
        for n in 0..257 {
            let path = dir.path().join(format!("first{n:03}.so"));
            std::fs::write(&path, &bytes).unwrap();
            first_paths.push(path);
        }
        for n in 0..256 {
            let path = dir.path().join(format!("second{n:03}.so"));
            std::fs::write(&path, &bytes).unwrap();
            second_paths.push(path);
        }
        let first = manifest_for_files(&first_paths);
        let second = manifest_for_files(&second_paths);
        let first_path = dir.path().join("first.json");
        let second_path = dir.path().join("second.json");
        std::fs::write(&first_path, serde_json::to_vec(&first).unwrap()).unwrap();
        std::fs::write(&second_path, serde_json::to_vec(&second).unwrap()).unwrap();
        // R counts every trusted object with no 512 clamp.
        let reserved = crate::discovery::engine::count_trusted_reservation_rows(
            &[first_path, second_path],
            &[],
        );
        assert_eq!(reserved, 513);
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let mut table = HandleTable::new(600);
        table.reserve_rows(reserved.min(table.cap()));
        assert_eq!(table.scan_cap(), 87);
        // Scans admit into `cap - R` first, like the startup order.
        let views = vec![view];
        let modules = pin_wait_modules(&views[0], dir.path(), 88, &mut budget);
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[..87],
            &mut budget,
            None,
            table.filer(),
            DeferredReason::Live,
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 87);
        assert_eq!(table.len(), 87);
        // All trusted objects fit with zero gaps.
        for manifest in [&first, &second] {
            let pinning = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
                manifest,
                &views,
                &mut budget,
                Filing::Acquire(table.filer(), DeferredReason::Trusted),
            )
            .unwrap();
            assert!(
                pinning.skipped.is_empty(),
                "reserved trusted objects take no gaps: {:?}",
                pinning.skipped
            );
        }
        assert_eq!(table.len(), 600);
        // The next scan defers with the existing budget gap.
        let (_pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[87..],
            &mut budget,
            None,
            table.filer(),
            DeferredReason::Live,
        )
        .unwrap();
        assert_eq!(skipped.len(), 1);
        assert!(
            skipped[0].reason.contains(PIN_BUDGET_STOP_DETAIL),
            "the 88th scan pin waits: {skipped:?}"
        );
        table.release_rows(reserved.min(600));
        assert_eq!(table.scan_cap(), 600);
    }

    /// Task-3 trusted-permanent-gap twin (cap-4 seam, 6 trusted objects):
    /// 4 admit, 2 take the permanent trusted gap, good pins continue,
    /// no retry.
    #[test]
    fn handle_table_trusted_excess_takes_permanent_gap() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut paths = Vec::new();
        for n in 0..6 {
            let path = dir.path().join(format!("object{n}.so"));
            std::fs::write(&path, &bytes).unwrap();
            paths.push(path);
        }
        let manifest = manifest_for_files(&paths);
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId::for_test(7), std::process::id(), &mut budget)
            .unwrap();
        let mut table = HandleTable::new(4);
        let pinning = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
            &manifest,
            &[view],
            &mut budget,
            Filing::Acquire(table.filer(), DeferredReason::Trusted),
        )
        .unwrap();
        assert_eq!(
            pinning.pins.entry_count_for_test(),
            4,
            "{:?}",
            pinning.skipped
        );
        assert_eq!(pinning.skipped.len(), 2, "{:?}", pinning.skipped);
        for skip in &pinning.skipped {
            assert_eq!(
                skip.reason,
                crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED,
                "excess trusted objects take the permanent gap"
            );
        }
        assert_eq!(table.len(), 4);
    }

    /// Owner 1 (admission refactor), behavior table over the
    /// identity-level entry points: an unproven observation — the view
    /// died mid-pin, a budget stopped the pin, the identity probe was
    /// inconclusive — files a named skip for its view and never rejects
    /// the raw key; the failed view binds nothing through a peer's
    /// proof. Only a PROVEN collision rejects the key (control row,
    /// unchanged). Each fault cell is RED pre-refactor: the failure
    /// rejects the key and nukes the proven peer, or the failed view
    /// binds through the peer.
    #[test]
    fn admission_owner1_unproven_observations_never_reject_nor_bind_through_peers() {
        use crate::discovery::scan::{IO_CEILING_REASON, WORK_CEILING_REASON};
        // Representative production failure outcomes, one per fault
        // class (the typed classification of each real site is pinned
        // by the companion classification table).
        let faults = [
            (
                "death",
                PinOutcome::Gone {
                    evidence: ExitEvidence::ProcessGenerationExited,
                    reason: "process generation exited during discovery".to_string(),
                },
            ),
            (
                "budget-io",
                PinOutcome::Wait {
                    cause: WaitCause::IoCeiling,
                    retry: RetryOwner::ViewRescan,
                    reason: IO_CEILING_REASON.to_string(),
                },
            ),
            (
                "budget-work",
                PinOutcome::Wait {
                    cause: WaitCause::WorkCeiling,
                    retry: RetryOwner::ViewRescan,
                    reason: WORK_CEILING_REASON.to_string(),
                },
            ),
            (
                "mismatch",
                PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityMismatch,
                    reason: "identity_mismatch: the mapping is unavailable but the file now opens as a different one (compared via mountinfo)"
                        .to_string(),
                },
            ),
        ];
        let key = ObjectKey {
            device: Device {
                major: 8,
                minor: 210,
            },
            inode: INODE,
        };
        let module_a = module(key);
        let mut module_b = module(key);
        module_b.view = ProcessViewId::for_test(211);
        // The exact-raw shape: same mount namespace, key and path —
        // only the view differs — so the aggregate lookup cannot tell
        // the views apart without per-view proof.
        let raw_a = RawObjectInstance::scanned(&module_a, key, PATH).unwrap();
        let raw_b = RawObjectInstance::scanned(&module_b, key, PATH).unwrap();
        assert_eq!(raw_a, raw_b);
        let proven_peer = || {
            let mut pins = view_pin(&module_a, 1, SHA, 1, false);
            test_fixture::record_scan_ownership(&mut pins, module_a.view, key, PATH);
            pins
        };
        let failed_fresh = |outcome: &PinOutcome| {
            let mut fresh = PinnedObjects::empty();
            let mut skipped = Vec::new();
            record_scanned_candidate(
                &mut fresh,
                module_b.view,
                raw_b.clone(),
                Err(outcome.clone()),
                &mut skipped,
                true,
            );
            (fresh, skipped)
        };

        for (fault, outcome) in &faults {
            // Row `record`: the failure files a named skip, never a
            // key rejection. (No-nuke and fence legs are N/A here:
            // record neither binds nor merges.)
            let (fresh, skipped) = failed_fresh(outcome);
            assert!(
                !fresh.rejects(key),
                "record [{fault}]: an unproven observation must not reject the key"
            );
            // Controller ruling 17:27 (I3): every healable budget
            // wait files PIN_WAIT_SUBJECT, as on dev — so the
            // [budget-io] and [budget-work] rows keep their named
            // skip under the wait subject, not the object path.
            let want_subject = match outcome {
                PinOutcome::Wait { .. } => PIN_WAIT_SUBJECT,
                _ => PATH,
            };
            assert!(
                skipped.iter().any(|skip| skip.subject == want_subject),
                "record [{fault}]: the failed view keeps its named skip: {skipped:?}"
            );

            // Row `absorb`, leg A (no-nuke): the carried failure never
            // nukes the retained proven pin.
            let mut retained = proven_peer();
            let (fresh, _) = failed_fresh(outcome);
            let absorb_skips = retained.absorb(fresh);
            assert_eq!(
                retained.pinned().count(),
                1,
                "absorb [{fault}]: the proven peer survives the carried failure"
            );
            assert!(
                !retained.rejects(key),
                "absorb [{fault}]: the key stays admitted"
            );
            assert!(
                !absorb_skips
                    .iter()
                    .any(|skip| skip.reason.contains("ambiguous")),
                "absorb [{fault}]: no ambiguity without a proven collision: {absorb_skips:?}"
            );

            // Row `bind`, leg B (fence): the failed view's module — no
            // pin, no ownership, only a named skip — binds nothing
            // through the peer's identical raw.
            let mut pins = proven_peer();
            let (bound, binding_skips) =
                bind_scanned_modules(std::slice::from_ref(&module_b), &mut pins);
            assert!(
                bound.is_empty(),
                "bind [{fault}]: the failed view must not bind through the peer ({} bound)",
                bound.len()
            );
            assert!(
                binding_skips.iter().any(|skip| skip.subject == PATH),
                "bind [{fault}]: the unbound module stays a named skip: {binding_skips:?}"
            );
            // Peer control: the proving view still binds its own module.
            let mut pins = proven_peer();
            let (bound, _) = bind_scanned_modules(std::slice::from_ref(&module_a), &mut pins);
            assert_eq!(bound.len(), 1, "bind [{fault}]: the peer proof still binds");

            // Row `resolve`: direct `id_for_scanned` enforcement.
            let pins = proven_peer();
            assert!(
                pins.id_for_scanned(&module_b, key, PATH).is_none(),
                "resolve [{fault}]: no proof, no resolution"
            );
            assert!(
                pins.id_for_scanned(&module_a, key, PATH).is_some(),
                "resolve [{fault}]: the peer proof still resolves"
            );

            // Row `sweep`: the proven pin stays the unique raw-key
            // match after the failed observation merges.
            let mut pins = proven_peer();
            let peer_id = pins.id_for_scanned(&module_a, key, PATH).unwrap();
            let (fresh, _) = failed_fresh(outcome);
            pins.absorb(fresh);
            assert_eq!(
                pins.sweep_match_keys().get(&key),
                Some(&peer_id),
                "sweep [{fault}]: the proven pin stays routable"
            );
        }

        // Row `collision` (control, unchanged): two proven different
        // files under one key still reject the key globally.
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        first.absorb(second);
        assert!(first.rejects(key), "collision: the key still rejects");
        assert_eq!(first.pinned().count(), 0, "collision: no pin survives");
    }
