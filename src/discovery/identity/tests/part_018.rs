
    #[test]
    fn conservative_copy_cache_exhaustion_preserves_legacy_clone() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        use std::sync::atomic::AtomicU64;
        let counter = AtomicU64::new(u64::MAX - 1);
        assert!(mint_pin_copy_cache_id(&counter).is_some());
        assert!(mint_pin_copy_cache_id(&counter).is_none());
        assert!(mint_pin_copy_cache_id(&counter).is_none());
        let (_dir, mut source, _) = conservative_cursor_fixture();
        let ordinary = source.clone();
        assert!(source.copy_source != ordinary.copy_source);
        assert_conservative_value(&source, &ordinary);
        source.copy_source = None;
        let legacy = source.clone();
        assert_conservative_value(&source, &legacy);
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        let charged = pool.snapshot().charged_bytes;
        let (answer, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
        });
        assert!(matches!(answer, Err(GraphRefusal::Identity)));
        assert_eq!(allocations, 0);
        assert_eq!(pool.snapshot().charged_bytes, charged);
        assert!(cursor.pinned().is_none());
    }

    #[test]
    fn conservative_copy_final_slice_release_does_not_walk_drained_elements() {
        use std::mem::{ManuallyDrop, align_of, needs_drop, size_of};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Resource-free: suppressing this destructor cannot leak a payload.
        struct DropProbe;
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
        const {
            assert!(needs_drop::<(String, u64)>());
            assert!(!needs_drop::<ManuallyDrop<(String, u64)>>());
            assert!(size_of::<(String, u64)>() == size_of::<ManuallyDrop<(String, u64)>>());
            assert!(align_of::<(String, u64)>() == align_of::<ManuallyDrop<(String, u64)>>());
        }
        let mut probes: Arc<[DropProbe]> = Arc::from([DropProbe, DropProbe, DropProbe]);
        assert!(Arc::get_mut(&mut probes).is_some());
        // SAFETY: resource-free elements, actual unique allocation/no Weak,
        // no live borrow or observer between the check and transfer.
        unsafe { deallocate_drained_unique_arc(probes) };
        assert_eq!(DROPS.load(Ordering::Relaxed), 0);

        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            let mut payloads: Arc<[(String, u64)]> = Arc::from([
                ("one owned allocation".repeat(64), 1),
                ("another owned allocation".repeat(128), 2),
            ]);
            let before = crate::test_alloc::armed_requested_snapshot();
            for item in Arc::get_mut(&mut payloads).unwrap() {
                drop(std::mem::take(&mut item.0));
                assert_eq!(item.0.capacity(), 0);
            }
            let drained = crate::test_alloc::armed_requested_snapshot();
            assert_eq!(before.live_blocks - drained.live_blocks, 2);
            assert!(before.live_bytes > drained.live_bytes);
            assert!(
                drained.live_bytes > 0,
                "the SAME slice allocation is still held"
            );
            assert!(Arc::get_mut(&mut payloads).is_some());
            // SAFETY: every payload has actually been freed above. Remaining
            // elements are valid zero-capacity Strings plus integers, exclusive
            // with no Weak; the final release skips their typed Drop loop.
            unsafe { deallocate_drained_unique_arc(payloads) };
        });
        assert!(!peak.incomplete);
        assert_eq!(peak.live_bytes, 0);
        assert_eq!(peak.live_blocks, 0);
    }

    fn retained_rebind_inputs(
        pool: &crate::semantics_edge::resources::SemanticResourcePool,
        originals: &[ScannedModule],
        short_backing: bool,
    ) -> (Option<RetainedScannedInputs>, usize) {
        // Real owned rows derived from the same normal pin fixture. Measure
        // the actual heterogeneous retained requests; no production bound or
        // receipt is supplied by this test-only input setup.
        let (owned, peak) = crate::test_alloc::requested_peak_during(|| {
            let mut owned = originals.to_vec();
            owned.reserve(7);
            if let Some(first) = owned.first_mut() {
                first.path.reserve(113);
                first.exports.reserve(5);
                if let Some(table) = first.tables.first_mut() {
                    table.entries.reserve(9);
                }
            }
            owned
        });
        assert!(!peak.incomplete);
        let storage_bytes = peak
            .live_bytes
            .checked_add(peak.live_blocks.checked_mul(64).unwrap())
            .unwrap()
            .checked_add(4096)
            .unwrap();
        let storage = pool
            .reserve(if short_backing { 1 } else { storage_bytes })
            .unwrap();
        let original_pointer = owned.as_ptr();
        let original_capacity = owned.capacity();
        let (result, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            RetainedScannedInputs::from_reserved_originals(owned, storage)
        });
        assert_eq!(
            (allocations, bytes),
            (0, 0),
            "input packaging is an O(1) move"
        );
        let input = result.unwrap();
        assert_eq!(input.originals_for_test().as_ptr(), original_pointer);
        assert_eq!(input.original_capacity_for_test(), original_capacity);
        (Some(input), storage_bytes)
    }

    fn finish_scanned_rebind(
        pins: &mut PinnedConservativeCursor,
        input: &mut Option<RetainedScannedInputs>,
        rebind: &mut ScannedRebindCursor,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) {
        for _ in 0..4096 {
            if pins
                .poll_scanned_rebind(input, rebind, reserve, 1, &ClaimAuthority::All)
                .unwrap()
                == GraphStep::Ready
            {
                return;
            }
        }
        panic!("the tiny retained scanned originals must bind over finite credits");
    }

    fn rebind_claim_lengths(pins: &PinnedConservativeCursor) -> [(usize, usize, usize); 3] {
        [ProcessViewId::for_test(1), ProcessViewId::for_test(2), ProcessViewId::for_test(3)].map(|view| {
            pins.reference_rebind_claims_for_test(view)
                .map_or((0, 0, 0), |claims| {
                    (claims.tables.len(), claims.targets.len(), claims.pins.len())
                })
        })
    }

    #[test]
    fn scanned_rebind_cursor_matches_original_binding() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, mut raw) = conservative_cursor_fixture();
        let missing = raw[2].key;
        let missing_path = raw[2].path.clone();
        // Same actual normalized provider; no filesystem reopen may be hidden
        // in the rebind lookup. Its real pin was accepted before this spelling.
        let canonical = PathBuf::from(&raw[0].path);
        raw[0].path = canonical
            .parent()
            .unwrap()
            .join("unused/../provider-0.so")
            .to_str()
            .unwrap()
            .into();
        raw[0].tables[0].entries[0].object_path = raw[0].path.clone();
        let duplicate = raw[0].tables[0].entries[0].clone();
        raw[0].tables[0]
            .entries
            .extend(std::iter::repeat_n(duplicate.clone(), 12));
        let mut absent_entry = duplicate;
        absent_entry.object = missing;
        absent_entry.object_path = missing_path;
        raw[0].tables[0].entries.push(absent_entry);
        raw[0]
            .exports
            .push("controlled heterogeneous input text".repeat(37));
        raw[0]
            .interfaces
            .push(crate::discovery::scan::ScannedInterface {
                index: 0,
                name_class: "other",
                name_lossy: Some("private fixture name".repeat(9)),
                name_private: Some(vec![1, 2, 3, 4]),
                flags: 0,
                table: Some(0),
            });
        raw[1].decoder_abi = Some(ElfAbi::Ilp32);
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::from([missing]));
        let baseline = pool.snapshot().charged_bytes;
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let mut expected = pins.pinned().unwrap().clone();
        expected.reset_derived_claims();
        let (expected_modules, expected_skips) = bind_scanned_modules(&raw, &mut expected);
        assert!(!expected_modules.is_empty());
        assert!(
            expected_skips.len() >= 3,
            "entry, ABI, and missing-provider negatives are genuine"
        );
        let (mut input, input_bytes) = retained_rebind_inputs(&pool, &raw, false);
        let pointer = input.as_ref().unwrap().originals_for_test().as_ptr();
        let held = pool.snapshot().charged_bytes;
        let mut rebind = ScannedRebindCursor::new();
        let (zero, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            pins.poll_scanned_rebind(&mut input, &mut rebind, &reserve, 0, &ClaimAuthority::All)
        });
        assert_eq!(zero.unwrap(), GraphStep::Yielded);
        assert_eq!((allocations, bytes), (0, 0));
        assert_eq!(pool.snapshot().charged_bytes, held);
        assert_eq!(
            input.as_ref().unwrap().originals_for_test().as_ptr(),
            pointer
        );
        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            for _ in 0..4096 {
                let before_claims = rebind_claim_lengths(&pins);
                let mut before_refs = [0usize; 3];
                for (count, entry) in before_refs.iter_mut().zip(source.by_id.values()) {
                    *count = Arc::strong_count(&entry.exports);
                }
                let step = pins
                    .poll_scanned_rebind(&mut input, &mut rebind, &reserve, 1, &ClaimAuthority::All)
                    .unwrap();
                let after_claims = rebind_claim_lengths(&pins);
                let changed = before_claims
                    .into_iter()
                    .zip(after_claims)
                    .filter(|(before, after)| before != after)
                    .count();
                assert!(
                    changed <= 1,
                    "one credit cannot reset or bind every process view"
                );
                let growth = before_claims
                    .into_iter()
                    .zip(after_claims)
                    .map(|(before, after)| {
                        after.0.saturating_sub(before.0)
                            + after.1.saturating_sub(before.1)
                            + after.2.saturating_sub(before.2)
                    })
                    .sum::<usize>();
                assert!(
                    growth <= 2,
                    "one entry may add its target+pin, never a whole table of claims"
                );
                for (before, entry) in before_refs.into_iter().zip(source.by_id.values()) {
                    assert!(Arc::strong_count(&entry.exports).saturating_sub(before) <= 1);
                }
                if step == GraphStep::Ready {
                    break;
                }
            }
        });
        assert!(!peak.incomplete);
        assert!(input.is_none(), "the same original Vec was taken once");
        let actual_modules = rebind
            .modules()
            .expect("all originals and claims reach structural readiness");
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(rebind.skipped().unwrap(), expected_skips);
        for (actual, expected) in actual_modules.iter().zip(&expected_modules) {
            assert!(Arc::ptr_eq(&actual.exports, &expected.exports));
            for (actual, expected) in actual.scanned.tables.iter().zip(&expected.scanned.tables) {
                assert_eq!(actual.live_return, expected.live_return);
                assert_eq!(actual.manifest_supported, expected.manifest_supported);
            }
        }
        assert_conservative_value(&expected, pins.pinned().unwrap());
        assert!(rebind.required_input_bytes().unwrap() <= input_bytes);
        assert!(
            rebind.required_bytes().unwrap() >= peak.peak_bytes.max(peak.realloc_overlap_bytes)
        );
        assert_eq!(
            pool.snapshot().charged_bytes,
            held + rebind.required_bytes().unwrap()
        );
        for _ in 0..4096 {
            if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        assert!(rebind.modules().is_none());
        for _ in 0..4096 {
            if pins
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    /// Drive the conservative copy plus the terminal scanned rebind
    /// over `modules` and return both the direct bind and the rebind
    /// outcomes, so pre-copy-up twins assert equivalence without
    /// repeating the cursor dance.
    fn rebind_equivalence(
        source: &PinnedObjects,
        modules: &[ScannedModule],
    ) -> (
        Vec<ReconciledModule>,
        Vec<Skipped>,
        Vec<ReconciledModule>,
        Vec<Skipped>,
    ) {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(source, &mut pins, &selection, &reserve);
        let mut expected = pins.pinned().unwrap().clone();
        expected.reset_derived_claims();
        let (expected_modules, expected_skips) = bind_scanned_modules(modules, &mut expected);
        let (mut input, _) = retained_rebind_inputs(&pool, modules, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        let actual_modules = rebind.modules().unwrap().to_vec();
        let actual_skips = rebind.skipped().unwrap().to_vec();
        (
            expected_modules,
            expected_skips,
            actual_modules,
            actual_skips,
        )
    }

    /// The terminal scanned rebind preserves decode-attempt
    /// provenance: an unattempted hook-export module rebinds
    /// unattempted, an attempted one rebinds attempted.
    /// Reconstructing the module in the graph instead of moving it
    /// fails this twin.
    #[test]
    fn terminal_rebind_preserves_decode_attempt_provenance() {
        let (_dir, source, modules) = conservative_cursor_fixture();
        for attempted in [false, true] {
            let mut module = modules[0].clone();
            module.exports = vec!["C_GetFunctionList".to_string()];
            module.tables = vec![];
            module.interfaces = vec![];
            module.table_decode_attempted = attempted;
            let (_, _, actual, _) = rebind_equivalence(&source, std::slice::from_ref(&module));
            assert_eq!(actual.len(), 1, "attempted={attempted}: the module rebinds");
            assert_eq!(
                actual[0].scanned.table_decode_attempted, attempted,
                "attempted={attempted}: the rebind moves the bit untouched"
            );
        }
    }

    /// Re-file provider-0's pin in `source` as the witness-proven
    /// pre-copy-up side: the absorb-time shape `mark_pre_copy_up`
    /// stages for one-object sets, located by its filed plain raw.
    fn refile_provider_pin_as_pre_copy_up(source: &mut PinnedObjects, module: &ScannedModule) {
        let mut filed =
            RawObjectInstance::scanned(module, module.key, &module.path).expect("absolute path");
        filed.pre_copy_up = false;
        let id = source
            .raw_to_id
            .remove(&filed)
            .expect("provider-0 pin filed plain");
        let entry = source.by_id.get_mut(&id).expect("entry for the raw");
        entry.raw.pre_copy_up = true;
        entry.pre_copy_up = true;
        filed.pre_copy_up = true;
        source.raw_to_id.insert(filed, id);
    }

    #[test]
    fn scanned_rebind_resolves_pre_copy_up_provider_like_direct_bind() {
        // Only the pre-copy-up pin exists for provider-0 (its lower
        // row): direct bind resolves both pre modules, and the
        // terminal rebind must resolve them too instead of filing
        // the named MODULE_MISSING skip the install would swap in.
        let (_dir, mut source, mut raw) = conservative_cursor_fixture();
        raw[0].pre_copy_up = Some(0);
        raw[3].pre_copy_up = Some(0);
        refile_provider_pin_as_pre_copy_up(&mut source, &raw[0]);
        let subset = vec![raw[0].clone(), raw[3].clone()];
        let (expected_modules, expected_skips, actual_modules, actual_skips) =
            rebind_equivalence(&source, &subset);
        assert!(expected_skips.is_empty(), "{expected_skips:?}");
        assert_eq!(expected_modules.len(), 2);
        assert!(
            actual_skips
                .iter()
                .all(|skip| !skip.subject.contains("provider-0")),
            "pre-copy-up providers must rebind, got: {actual_skips:?}"
        );
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(actual_skips, expected_skips);
    }

    #[test]
    fn scanned_rebind_routes_copy_up_pair_by_proof_like_direct_bind() {
        // The ruled plain+pre pair: the plain module resolves the
        // upper pin and the pre module the lower pin. The terminal
        // rebind must route by proof too instead of binding the
        // lower facts to the upper object.
        let (dir, mut source, mut raw) = conservative_cursor_fixture();
        let mut lower = image_pins(&[(raw[0].key, "bbbbbbbb", 2)]);
        reback(&mut lower, &backing_file(&dir, "lower-0.so"));
        // Same observation locus as provider-0's filed pin: the same
        // mount namespace, key and merge path, differing only by proof.
        let (mut locus, lower_old) = lower.raw_to_id.pop_first().expect("one forged raw");
        locus.mount_namespace = Some(raw[0].mount_namespace);
        locus.path = normalize_target_path(&raw[0].path).expect("absolute path");
        let entry = lower.by_id.get_mut(&lower_old).expect("entry for the raw");
        entry.raw.mount_namespace = locus.mount_namespace;
        entry.raw.path = locus.path.clone();
        entry.path = locus.path.clone();
        lower.raw_to_id.insert(locus, lower_old);
        mark_pre_copy_up(&mut lower);
        let absorbed = source.absorb(lower);
        assert!(absorbed.is_empty(), "{absorbed:?}");
        raw[0].pre_copy_up = Some(0);
        let lower_id = source
            .id_for_scanned(&raw[0], raw[0].key, &raw[0].path)
            .expect("the pre module resolves");
        let upper_id = source
            .id_for_scanned(&raw[3], raw[3].key, &raw[3].path)
            .expect("the plain module resolves");
        assert_ne!(lower_id, upper_id);
        assert!(
            source.summary(lower_id).unwrap().pre_copy_up,
            "direct bind routes the pre module to the lower pin"
        );
        assert!(
            !source.summary(upper_id).unwrap().pre_copy_up,
            "direct bind routes the plain module to the upper pin"
        );
        let subset = vec![raw[0].clone(), raw[3].clone()];
        let (expected_modules, expected_skips, actual_modules, actual_skips) =
            rebind_equivalence(&source, &subset);
        assert!(expected_skips.is_empty(), "{expected_skips:?}");
        assert_eq!(
            [expected_modules[0].object, expected_modules[1].object],
            [lower_id, upper_id]
        );
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(actual_skips, expected_skips);
    }

    #[test]
    fn scanned_rebind_cursor_denies_carried_views_but_reconciles_their_rows() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, mut source, raw) = conservative_cursor_fixture();
        // Shape view 1 as carried: its row rides (the shared provider-0
        // pin stays resolvable through view 2's co-ownership) but it owns
        // no claims — the terminal input shape for a retired view.
        source.drop_view_claims(ProcessViewId::for_test(1));
        assert!(source.view_claims(ProcessViewId::for_test(1)).is_none());
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        // The terminal authority authorizes the live views only — the
        // carried view's row rides the rebind but files nothing.
        let authority = ClaimAuthority::Views(BTreeSet::from([ProcessViewId::for_test(2), ProcessViewId::for_test(3)]));
        for _ in 0..4096 {
            if pins
                .poll_scanned_rebind(&mut input, &mut rebind, &reserve, 1, &authority)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        let modules = rebind
            .modules()
            .expect("the carried row still reaches structural readiness");
        assert_eq!(
            modules.len(),
            raw.len(),
            "every row reconciles, carried included"
        );
        assert!(
            pins.reference_rebind_claims_for_test(ProcessViewId::for_test(1))
                .is_none(),
            "the carried view files no terminal claims"
        );
        for view in [ProcessViewId::for_test(2), ProcessViewId::for_test(3)] {
            let claims = pins
                .reference_rebind_claims_for_test(view)
                .unwrap_or_else(|| panic!("the live view keeps its terminal claims: {view:?}"));
            assert!(
                !claims.tables.is_empty() && !claims.pins.is_empty(),
                "the live view's terminal claims still name its objects: {view:?}"
            );
        }
    }

    #[test]
    fn scanned_rebind_cursor_refuses_unverified_forward_like_original_binding() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const MISDIRECTED_OFFSET: u64 = 0x20;
        let (_dir, mut source, mut raw) = conservative_cursor_fixture();
        // The pinned target's own exports define the bootstrap at the
        // verified offset only; the misdirected offset is unproven.
        let target = source
            .id_for_scanned(&raw[1], raw[1].key, &raw[1].path)
            .expect("the second provider is pinned");
        source.by_id.get_mut(&target).unwrap().exports = Arc::from(vec![
            ("C_GetFunctionList".to_string(), VERIFIED_OFFSET),
            ("C_GetInterface".to_string(), VERIFIED_OFFSET),
        ]);
        // A cross-object forward pair out of the first module: one
        // genuine interposition (binds), one wrong offset (refused) —
        // plus the interface-getter twins, which verify the same way.
        // Each interface getter appears both verified and misdirected,
        // so neither bind path can drop one getter's check unnoticed.
        let forward_key = raw[1].key;
        let forward_path = raw[1].path.clone();
        assert_ne!(forward_key, raw[0].key);
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetFunctionList",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: VERIFIED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetFunctionList",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: MISDIRECTED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetInterface",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: VERIFIED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetInterface",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: MISDIRECTED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetInterfaceList",
            object: forward_key,
            object_path: forward_path,
            file_offset: MISDIRECTED_OFFSET,
        });
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        // Both paths start from the same copied pins.
        let mut expected = pins.pinned().unwrap().clone();
        expected.reset_derived_claims();
        // The pushed cross-view forward names a file this view's scan
        // would have pinned: production owns it under the entry's view.
        own_all_raws_under(&mut expected, raw[0].view);
        let (expected_modules, expected_skips) = bind_scanned_modules(&raw, &mut expected);
        // The original binding proves the pair: verified binds, wrong offset
        // refuses with the shared reason.
        let expected_entries = &expected_modules[0].scanned.tables[0].entries;
        assert!(
            expected_entries.iter().any(|entry| {
                entry.name == "C_GetFunctionList" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the verified forward binds: {expected_entries:?}"
        );
        assert!(
            !expected_entries.iter().any(|entry| {
                entry.name == "C_GetFunctionList" && entry.file_offset == MISDIRECTED_OFFSET
            }),
            "the misdirected forward never binds: {expected_entries:?}"
        );
        assert!(
            expected_skips.iter().any(|skip| {
                skip.subject == "C_GetFunctionList"
                    && skip.reason.contains(UNVERIFIED_FORWARD_REFUSAL)
            }),
            "the wrong offset refuses with the shared reason: {expected_skips:?}"
        );
        assert!(
            expected_entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the verified interface forward binds: {expected_entries:?}"
        );
        assert!(
            !expected_entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == MISDIRECTED_OFFSET
            }),
            "the misdirected interface forward never binds: {expected_entries:?}"
        );
        assert!(
            expected_skips.iter().any(|skip| {
                skip.subject == "C_GetInterface"
                    && skip.reason.contains("C_GetInterface")
                    && skip.reason.contains("not attached")
            }),
            "the misdirected interface forward refuses naming the check: {expected_skips:?}"
        );
        assert!(
            !expected_entries
                .iter()
                .any(|entry| entry.name == "C_GetInterfaceList"),
            "the misdirected interface-list forward never binds: {expected_entries:?}"
        );
        assert!(
            expected_skips.iter().any(|skip| {
                skip.subject == "C_GetInterfaceList"
                    && skip.reason.contains("C_GetInterfaceList")
                    && skip.reason.contains("not attached")
            }),
            "the misdirected interface list refuses naming the check: {expected_skips:?}"
        );
        // The cursor must reach the same binding over finite credits.
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let held = pool.snapshot().charged_bytes;
        let mut rebind = ScannedRebindCursor::new();
        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        });
        assert!(!peak.incomplete);
        let actual_modules = rebind
            .modules()
            .expect("the forward pair rebinds to structural readiness");
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(rebind.skipped().unwrap(), expected_skips);
        // The cursor's own branch ran: same verified bind, same refusal text.
        let actual_entries = &actual_modules[0].scanned.tables[0].entries;
        assert!(
            actual_entries.iter().any(|entry| {
                entry.name == "C_GetFunctionList" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the cursor binds the verified forward: {actual_entries:?}"
        );
        assert!(
            rebind.skipped().unwrap().iter().any(|skip| {
                skip.subject == "C_GetFunctionList"
                    && skip.reason.contains(UNVERIFIED_FORWARD_REFUSAL)
            }),
            "the cursor refuses the wrong offset: {:?}",
            rebind.skipped().unwrap()
        );
        assert!(
            actual_entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the cursor binds the verified interface forward: {actual_entries:?}"
        );
        assert!(
            rebind.skipped().unwrap().iter().any(|skip| {
                skip.subject == "C_GetInterface"
                    && skip.reason.contains("C_GetInterface")
                    && skip.reason.contains("not attached")
            }),
            "the cursor refuses the misdirected interface forward: {:?}",
            rebind.skipped().unwrap()
        );
        assert!(
            rebind.skipped().unwrap().iter().any(|skip| {
                skip.subject == "C_GetInterfaceList"
                    && skip.reason.contains("C_GetInterfaceList")
                    && skip.reason.contains("not attached")
            }),
            "the cursor refuses the misdirected interface list: {:?}",
            rebind.skipped().unwrap()
        );
        // Byte accounting covers the new refusal suffix.
        assert!(
            rebind.required_bytes().unwrap() >= peak.peak_bytes.max(peak.realloc_overlap_bytes)
        );
        assert_eq!(
            pool.snapshot().charged_bytes,
            held + rebind.required_bytes().unwrap()
        );
        for _ in 0..4096 {
            if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        assert!(rebind.modules().is_none());
        for _ in 0..4096 {
            if pins
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }
