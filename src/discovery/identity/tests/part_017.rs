
    /// The dangerous direction. Inode numbers are unique only per filesystem, so two
    /// genuinely different providers on two real devices can share one — and merging
    /// them would be a worse defect than the double-counting above.
    #[test]
    fn two_different_files_sharing_an_inode_number_are_never_merged() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE,
        };
        for mut pins in [
            // Same inode number, different bytes: two providers, two modules.
            pins(&[(real(1), SHA, 1), (real(17), "0badc0de", 1)]),
            // Same inode number and the same bytes, but not the same inode: two
            // copies of one build, each its own file and its own attach target.
            pins(&[(real(1), SHA, 1), (real(17), SHA, 2)]),
            // Nothing hashed either one, so nothing identifies them.
            pins(&[(real(1), "", 1), (real(17), "", 1)]),
        ] {
            own_all_raws(&mut pins);
            let modules = vec![module(real(1)), module(real(17))];
            let (modules, collapsed, lost) = reconcile_scanned_modules(&modules, &mut pins);
            assert_eq!((collapsed, lost), (0, vec![]));
            let plan = crate::plan::build_from_reconciled_modules(&modules);
            assert_eq!(plan.modules.len(), 2, "{:?}", plan.modules);
            assert_eq!(plan.slots.len(), 2, "{:?}", plan.slots);
        }
    }

    /// Two *different* providers — different digests, so never merged — in two
    /// containers, both forwarding into one shared dependency. The dependency is one
    /// target with the measured shared-overlay shape. It becomes one slot claimed by
    /// two modules, with explicit collapse uncertainty: Task 8's rule must still hold.
    /// Without rewriting *entry* objects this is two slots and `module_ambiguous` reads
    /// 0 — the ambiguity would vanish rather than be reported.
    #[test]
    fn one_dependency_reached_through_two_mounts_is_one_ambiguous_slot() {
        const DEP: u64 = 56_317_999;
        let dep = |minor| ObjectKey {
            device: Device { major: 0, minor },
            inode: DEP,
        };
        let forwarding = |device_minor, dependency| {
            let mut module = module(overlay(device_minor));
            module.tables[0].entries[0].object = dependency;
            module
        };
        let modules = vec![forwarding(102, dep(102)), forwarding(104, dep(104))];
        let mut pinned = pins(&[
            // The two providers happen to share an inode number too: only their
            // digests separate them, and that is enough.
            (overlay(102), "aaaaaaaa", 1),
            (overlay(104), "bbbbbbbb", 1),
            (dep(102), "dddddddd", 1),
            (dep(104), "dddddddd", 1),
        ]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, uncertainty) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(uncertainty.len(), 1, "{uncertainty:?}");
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.modules.len(), 2, "{:?}", plan.modules);
        assert_eq!(plan.slots.len(), 1, "{:?}", plan.slots);
        assert_eq!(plan.slots[0].module_ids.len(), 2);
        assert!(plan.slots[0].semantic_ambiguous);
        assert_eq!(
            plan.slots[0].semantics,
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        assert_eq!(plan.module_ambiguous, 1);
    }

    /// The mapping that decoded nothing — its process's `/proc/<pid>/mem` was
    /// unreadable, or it was over the scan's byte caps — must not shadow the one
    /// that read the tables just because it was scanned first. Its emptiness is not
    /// a loss of its own: the object skip that caused it is already published.
    #[test]
    fn the_mapping_that_decoded_the_tables_is_the_one_kept() {
        let mut empty = module(overlay(104));
        empty.tables.clear();
        let modules = vec![empty, module(overlay(102))];
        let mut pinned = pins(&[(overlay(104), SHA, 1), (overlay(102), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, uncertainty) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(uncertainty.len(), 1, "{uncertainty:?}");
        assert_eq!(modules.len(), 2, "both process views are retained");
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            1
        );
    }

    /// Function tables are read from *per-process* memory, so two overlay candidates
    /// can decode different targets — a table patched in memory in one container, or a
    /// dependency mapped in only one mount namespace. Both views' targets must survive.
    #[test]
    fn all_process_views_overlay_target_union_is_retained() {
        let mut patched = module(overlay(104));
        let mut extra = patched.tables[0].entries[0].clone();
        extra.name = "C_Sign";
        extra.file_offset = 0x9000;
        patched.tables[0].entries.push(extra);
        let modules = vec![module(overlay(102)), patched];
        let mut pinned = pins(&[(overlay(102), SHA, 1), (overlay(104), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        // Both views survive, so the only record is the unavoidable physical-
        // identity uncertainty; neither view's target is lost.
        assert_eq!(lost.len(), 1, "{lost:?}");
        assert!(lost[0].reason.contains("cannot prove physical identity"));
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 2);
        assert_eq!(
            plan.entries_seen, 2,
            "the shared entry is one record and the patched target extends its union"
        );

        // Reversed: the mapping that wins on count is missing a target the other had.
        let mut a = module(overlay(102));
        a.tables[0].entries[0].file_offset = 0x1000;
        let mut b = module(overlay(104));
        b.tables[0].entries[0].file_offset = 0x2000;
        b.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: overlay(104),
            object_path: PATH.into(),
            file_offset: 0x3000,
        });
        let modules = vec![a, b];
        let mut pinned = pins(&[(overlay(102), SHA, 1), (overlay(104), SHA, 1)]);
        own_all_raws(&mut pinned);
        let (modules, _, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(lost.len(), 1, "only overlay uncertainty remains: {lost:?}");
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            3,
            "the union of both process views must be attached"
        );
    }

    #[test]
    fn overlay_target_union_is_order_independent() {
        let mut existing = module(overlay(102));
        let mut extra = existing.tables[0].entries[0].clone();
        extra.name = "C_Sign";
        extra.file_offset = 0x3000;
        existing.tables[0].entries.push(extra);

        let mut incoming = module(overlay(104));
        incoming.tables[0].entries[0].file_offset = 0x2000;
        let modules = vec![existing, incoming];
        let mut pinned = pins(&[(overlay(102), SHA, 1), (overlay(104), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, _, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(lost.len(), 1, "only overlay uncertainty remains: {lost:?}");
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            3
        );
    }

    /// B2: the pin-sweep gate's watermark. Membership mutations advance
    /// the revision; no-op removals do not; a sweep over an unchanged
    /// revision is a provable skip (counter, not timing).
    #[test]
    fn pin_revision_advances_on_membership_change_only() {
        let mut pins = PinnedObjects::empty();
        assert_eq!(pins.revision(), 0);
        // A merge ran: conservative bump even for an empty donor.
        let _ = pins.absorb(PinnedObjects::empty());
        assert_eq!(pins.revision(), 1);
        // A replace bumps twice (the replace plus the incoming merge).
        let _ = pins.replace_view_pins_proven(
            ProcessViewId::for_test(3),
            PinnedObjects::empty(),
            &[],
            RetirementProof::IdentityChanged,
        );
        assert_eq!(pins.revision(), 3);
        // Removing a view that was never there changes nothing.
        assert!(
            pins.retire_view_only_if_proven_gone(ProcessViewId::for_test(9), RetirementProof::Exited)
                .is_none()
        );
        assert_eq!(pins.revision(), 3);
        // The gate counts the skip; the next sweep needs a new revision.
        let mut gate = crate::timing::PinSweepGate::new();
        assert!(gate.should_sweep(pins.revision(), false));
        assert!(!gate.should_sweep(pins.revision(), false));
        assert_eq!((gate.sweeps(), gate.skips()), (1, 1));
        let _ = pins.absorb(PinnedObjects::empty());
        assert!(gate.should_sweep(pins.revision(), false));
        assert_eq!((gate.sweeps(), gate.skips()), (2, 1));
    }

    pub(super) fn conservative_cursor_fixture()
    -> (tempfile::TempDir, PinnedObjects, Vec<ScannedModule>) {
        let dir = tempfile::tempdir().unwrap();
        let mut source = PinnedObjects::empty();
        let mut modules = Vec::new();
        for index in 0..3 {
            let path = dir.path().join(format!("provider-{index}.so"));
            std::fs::copy("/usr/bin/true", &path).unwrap();
            let view = ProcessView::open(ProcessViewId::for_test(index + 1), std::process::id()).unwrap();
            // Btrfs st_dev names the subvolume, unlike maps/mountinfo. Obtain
            // the actual comparable key through the SAME retained view before
            // sending the row through ordinary opened-file pin validation.
            let key = view_object_key(&view, &path, &mut CaptureWorkBudget::default()).unwrap();
            let mut scanned = module(key);
            scanned.view = view.id();
            scanned.mount_namespace = view.mount_namespace();
            scanned.path = path.to_str().unwrap().into();
            for table in &mut scanned.tables {
                for entry in &mut table.entries {
                    entry.object_path = scanned.path.clone();
                }
            }
            let (pins, skipped) = pin_scanned_view_objects(
                &view,
                std::slice::from_ref(&scanned),
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            assert!(skipped.is_empty(), "{skipped:?}");
            assert!(source.absorb(pins).is_empty());
            modules.push(scanned);
        }
        // A second ACTUAL process-view pin shares the first opened provider.
        // The controlled table rows exercise value transformation only; they
        // do not constitute a bootstrap/attachment receipt.
        let view = ProcessView::open(ProcessViewId::for_test(2), std::process::id()).unwrap();
        let mut shared = modules[0].clone();
        shared.view = view.id();
        let (pins, skipped) = pin_scanned_view_objects(
            &view,
            std::slice::from_ref(&shared),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert!(skipped.is_empty());
        assert!(source.absorb(pins).is_empty());
        modules.push(shared);
        assert!(bind_scanned_modules(&modules, &mut source).1.is_empty());
        let entry = source.by_id.values_mut().next().unwrap();
        entry.path.reserve(3000);
        entry.build_id = Some("nested-owned-build-id".repeat(64));
        (dir, source, modules)
    }

    fn conservative_selection(
        pool: &crate::semantics_edge::resources::SemanticResourcePool,
        retired: BTreeSet<ProcessViewId>,
        rejected: BTreeSet<ObjectKey>,
    ) -> ConservativePinSelection {
        let bytes = ConservativePinSelection::storage_bound(retired.len(), rejected.len()).unwrap();
        let storage = pool.reserve(bytes).unwrap();
        ConservativePinSelection::from_reserved_originals(
            retired,
            rejected,
            storage,
            &pool.reserver(),
        )
        .unwrap()
    }

    fn assert_conservative_value(expected: &PinnedObjects, actual: &PinnedObjects) {
        assert_eq!(actual.raw_to_id, expected.raw_to_id);
        assert_eq!(actual.refused_keys, expected.refused_keys);
        assert_eq!(actual.rejected_keys, expected.rejected_keys);
        assert_eq!(actual.proven_collision_keys, expected.proven_collision_keys);
        assert_eq!(actual.ambiguous_keys, expected.ambiguous_keys);
        assert_eq!(actual.ambiguity_published, expected.ambiguity_published);
        assert_eq!(actual.ownership, expected.ownership);
        assert_eq!(actual.raw_ownership, expected.raw_ownership);
        assert_eq!(actual.next_id, expected.next_id);
        assert_eq!(actual.overlay_uncertain, expected.overlay_uncertain);
        assert_eq!(actual.changed.get(), expected.changed.get());
        assert_eq!(actual.revision(), expected.revision());
        assert_eq!(actual.by_id.len(), expected.by_id.len());
        for (id, old) in &expected.by_id {
            let new = &actual.by_id[id];
            assert_eq!(new.raw, old.raw);
            assert_eq!(new.mapping, old.mapping);
            assert_eq!(new.pin, old.pin);
            assert_eq!(new.mapped, old.mapped);
            assert_eq!(new.path, old.path);
            assert_eq!(new.sha256, old.sha256);
            assert_eq!(new.build_id, old.build_id);
            assert_eq!(new.abi, old.abi);
            assert_eq!(new.overlay, old.overlay);
            assert_eq!(new.collapsed, old.collapsed);
            assert!(
                new.file.ptr_eq(&old.file),
                "the SAME opened File is retained"
            );
            assert!(Arc::ptr_eq(&new.exports, &old.exports));
        }
    }

    fn finish_conservative_copy(
        source: &PinnedObjects,
        cursor: &mut PinnedConservativeCursor,
        selection: &ConservativePinSelection,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) {
        for _ in 0..4096 {
            if source
                .poll_conservative_copy(cursor, selection, reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                return;
            }
        }
        panic!("the tiny real-file copy must finish over bounded credits");
    }

    /// Twin (V2/B2 killing test): the conservative copy carries
    /// refusal history — a source with refused pairs replays them,
    /// so filing the key for the refusing view afterwards still
    /// contradicts.
    #[test]
    fn conservative_copy_carries_refused_pairs_into_the_replay() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        // The refusing view's observation, then a peer view's proof.
        record_scanned_candidate(
            &mut pins,
            ProcessViewId::for_test(1),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            false,
        );
        record_scanned_candidate(
            &mut pins,
            ProcessViewId::for_test(2),
            raw.clone(),
            Ok(entry),
            &mut skipped,
            false,
        );
        assert_eq!(pins.pinned().count(), 1);
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(ProcessViewId::for_test(1), key)]),
            "the source carries one refused pair"
        );
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let reserve = pool.reserver();
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let copy = cursor.pinned().expect("the copy reaches Ready").clone();
        assert_eq!(
            copy.refused_keys, pins.refused_keys,
            "refusal history survives the copy"
        );
        assert!(
            !copy.refused_keys.is_empty(),
            "non-vacuous: the source refused"
        );
        // A later filing by the refusing view still contradicts.
        let entry = copy.by_id.values().next().unwrap().clone();
        let mut replayed = copy;
        let mut filed = Vec::new();
        record_scanned_candidate(
            &mut replayed,
            ProcessViewId::for_test(1),
            raw,
            Ok(entry),
            &mut filed,
            false,
        );
        assert!(
            replayed.rejects(key),
            "filing after the copied refusal group-rejects"
        );
        assert!(
            filed
                .iter()
                .any(|skip| skip.reason.contains("contradicts filed")),
            "the contradiction leaves a named gap: {filed:?}"
        );
    }

    #[test]
    fn conservative_copy_cursor_preserves_originals_and_peak() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, modules) = conservative_cursor_fixture();
        let rejected = modules[1].key;
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(
            &pool,
            BTreeSet::from([ProcessViewId::for_test(1)]),
            BTreeSet::from([rejected]),
        );
        let reserve = pool.reserver();
        let mut expected = source.clone();
        expected.retire_view_only_if_proven_gone(ProcessViewId::for_test(1), RetirementProof::Exited);
        let expected_skipped = expected.reapply_rejected_keys(&BTreeSet::from([rejected]));
        let source_revision = source.revision();
        let initial_charge = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        let (zero, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            source.poll_conservative_copy(&mut cursor, &selection, &reserve, 0)
        });
        assert_eq!(zero.unwrap(), GraphStep::Yielded);
        assert_eq!((allocations, bytes), (0, 0));
        assert_eq!(pool.snapshot().charged_bytes, initial_charge);
        assert!(cursor.pinned().is_none());
        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            for _ in 0..4096 {
                let mut before = [0usize; 3];
                for (count, entry) in before.iter_mut().zip(source.by_id.values()) {
                    *count = Arc::strong_count(entry.file.arc());
                }
                let step = source
                    .poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                    .unwrap();
                for (old, entry) in before.into_iter().zip(source.by_id.values()) {
                    assert!(Arc::strong_count(entry.file.arc()).saturating_sub(old) <= 1);
                }
                if step == GraphStep::Ready {
                    break;
                }
            }
            let copy = cursor
                .pinned()
                .expect("bounded copy becomes structurally Ready");
            assert_conservative_value(&expected, copy);
            assert_eq!(cursor.skipped().unwrap(), expected_skipped);
            assert_eq!(source.revision(), source_revision);
            assert!(
                source
                    .by_id
                    .values()
                    .all(|entry| pin_of(&entry.file).unwrap() == entry.pin)
            );
            assert!(pool.snapshot().charged_bytes > initial_charge);
            // Ready borrows remain paid; no swap/take can strand canonical backing.
            for _ in 0..4096 {
                if cursor
                    .reclaim(Some(&source), &selection, &reserve, 1)
                    .unwrap()
                    == GraphStep::Ready
                {
                    break;
                }
            }
            assert!(cursor.pinned().is_none());
            assert_eq!(pool.snapshot().charged_bytes, initial_charge);
        });
        assert!(!peak.incomplete);
        assert_eq!(
            peak.live_bytes, 0,
            "all copied backing dies before its payment refunds"
        );
        assert_eq!(
            peak.live_blocks, 0,
            "empty B-tree roots are real retained allocations"
        );
        assert!(
            cursor.required_bytes().unwrap() >= peak.realloc_overlap_bytes.max(peak.peak_bytes)
        );
    }

    #[test]
    fn conservative_copy_cursor_carries_superseded_keys() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, mut source, modules) = conservative_cursor_fixture();
        let rotated = modules[0].key;
        source.superseded_keys.insert(rotated);
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(
            &pool,
            BTreeSet::from([ProcessViewId::for_test(1)]),
            BTreeSet::from([modules[1].key]),
        );
        let reserve = pool.reserver();
        let mut cursor = PinnedConservativeCursor::new();
        let mut ready = false;
        for _ in 0..4096 {
            match source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1) {
                Ok(GraphStep::Ready) => {
                    ready = true;
                    break;
                }
                Ok(_) => {}
                Err(error) => panic!("the copy runs to Ready: {error:?}"),
            }
        }
        assert!(ready, "the copy runs to Ready");
        let copy = cursor.pinned().expect("a Ready copy resolves");
        assert!(copy.supersedes(rotated), "the copy carries superseded keys");
    }

    /// The copy's up-front bound pays for the superseded-key set it will
    /// rebuild: a source with many recorded rotations needs more than the
    /// same source without them, and the bound covers the measured peak.
    #[test]
    fn conservative_copy_bound_pays_for_superseded_keys() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let required = |extra: u64| {
            let (_dir, mut source, modules) = conservative_cursor_fixture();
            for inode in 0..extra {
                source.superseded_keys.insert(ObjectKey {
                    device: Device { major: 9, minor: 9 },
                    inode: 1_000_000 + inode,
                });
            }
            let pool = SemanticResourcePool::default();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId::for_test(1)]),
                BTreeSet::from([modules[1].key]),
            );
            let reserve = pool.reserver();
            let mut cursor = PinnedConservativeCursor::new();
            let ((), peak) = crate::test_alloc::requested_peak_during(|| {
                finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
                assert_eq!(
                    cursor.pinned().unwrap().superseded_keys.len() as u64,
                    extra,
                    "every rotation is copied"
                );
                for _ in 0..4096 {
                    if cursor
                        .reclaim(Some(&source), &selection, &reserve, 1)
                        .unwrap()
                        == GraphStep::Ready
                    {
                        break;
                    }
                }
            });
            let bound = cursor.required_bytes().unwrap();
            assert!(
                bound >= peak.realloc_overlap_bytes.max(peak.peak_bytes),
                "extra={extra}: bound {bound} covers the peak {peak:?}"
            );
            bound
        };
        let base = required(0);
        let many = required(512);
        assert!(
            many >= base + 512 * std::mem::size_of::<ObjectKey>(),
            "the bound grows with the superseded keys: {base} -> {many}"
        );
    }

    #[test]
    fn conservative_copy_cursor_refuses_changed_resume_fences() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for change in 0..7 {
            let (_dir, mut source, _) = conservative_cursor_fixture();
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId::for_test(1), ProcessViewId::for_test(9), ProcessViewId::for_test(20)]),
                BTreeSet::new(),
            );
            let mut cursor = PinnedConservativeCursor::new();
            assert_ne!(
                source
                    .poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                    .unwrap(),
                GraphStep::Ready
            );
            let foreign = source.clone();
            let other_selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId::for_test(1), ProcessViewId::for_test(10), ProcessViewId::for_test(20)]),
                BTreeSet::new(),
            );
            let other_pool = SemanticResourcePool::default();
            let error = match change {
                0 => foreign.poll_conservative_copy(&mut cursor, &selection, &reserve, 1),
                1 => {
                    let membership = source.revision();
                    source.reset_derived_claims();
                    assert_eq!(source.revision(), membership);
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
                2 => {
                    source.changed.set(true);
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
                3 => source.poll_conservative_copy(&mut cursor, &other_selection, &reserve, 1),
                4 => source.poll_conservative_copy(
                    &mut cursor,
                    &selection,
                    &other_pool.reserver(),
                    1,
                ),
                5 => {
                    let membership = source.revision();
                    source.reset_scan_pin_claims();
                    assert_eq!(source.revision(), membership);
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
                _ => {
                    source.revision = u64::MAX;
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
            };
            assert!(matches!(
                error,
                Err(GraphRefusal::SourceChanged | GraphRefusal::Identity)
            ));
            assert!(cursor.pinned().is_none());
            if change == 0 || change == 3 || change == 4 {
                finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
                assert!(
                    cursor.pinned().is_some(),
                    "foreign calls cannot consume the correct source's work"
                );
            }
        }
    }

    #[test]
    fn conservative_copy_cursor_exact_fit_short_and_overflow() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        assert!(ConservativePinSelection::storage_bound(usize::MAX, 0).is_none());
        assert!(
            conservative_pin_tree_bytes::<RawObjectInstance, PinnedObjectId>(usize::MAX).is_none()
        );
        // Packaging is not authority: reject foreign/short actual payment,
        // returning the SAME immutable original sets and lease untouched.
        for foreign in [false, true] {
            let owner = SemanticResourcePool::default();
            let other = SemanticResourcePool::default();
            let retired = BTreeSet::from([ProcessViewId::for_test(3)]);
            let rejected = BTreeSet::new();
            let required = ConservativePinSelection::storage_bound(1, 0).unwrap();
            let storage = owner
                .reserve(if foreign { required } else { required - 1 })
                .unwrap();
            let reserve = if foreign {
                other.reserver()
            } else {
                owner.reserver()
            };
            let charged = owner.snapshot().charged_bytes;
            let refusal = ConservativePinSelection::from_reserved_originals(
                retired, rejected, storage, &reserve,
            )
            .unwrap_err();
            assert_eq!(owner.snapshot().charged_bytes, charged);
            let (retired, rejected, storage) = refusal.into_originals();
            assert_eq!(retired, BTreeSet::from([ProcessViewId::for_test(3)]));
            assert!(rejected.is_empty());
            assert!(owner.reserver().covers(&storage, required - 1));
            assert_eq!(owner.snapshot().charged_bytes, charged);
        }
        let (_dir, source, _) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        for _ in 0..4096 {
            if cursor.required_bytes().is_some() {
                break;
            }
            assert_ne!(
                source
                    .poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                    .unwrap(),
                GraphStep::Ready
            );
        }
        let required = cursor
            .required_bytes()
            .expect("actual measured storage envelope");
        pool.reference_set_limit(baseline.checked_add(required).unwrap() - 1);
        let counts: Vec<_> = source
            .by_id
            .values()
            .map(|entry| Arc::strong_count(entry.file.arc()))
            .collect();
        let mut refused = false;
        for _ in 0..4096 {
            match source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1) {
                Err(GraphRefusal::Storage(_)) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected copy refusal: {other:?}"),
            }
        }
        assert!(refused);
        assert!(cursor.pinned().is_none());
        assert_eq!(
            counts,
            source
                .by_id
                .values()
                .map(|entry| Arc::strong_count(entry.file.arc()))
                .collect::<Vec<_>>()
        );
        pool.reference_set_limit(baseline.checked_add(required).unwrap());
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        assert_conservative_value(&source, cursor.pinned().unwrap());
        assert_eq!(pool.snapshot().charged_bytes, baseline + required);
        for _ in 0..4096 {
            if cursor
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    #[test]
    fn conservative_copy_cursor_refuses_final_file_close() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, _) = conservative_cursor_fixture();
        let id = *source.by_id.keys().next().unwrap();
        let actual_fd = source.file_for(id).unwrap().as_raw_fd();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        drop(source);
        // There is now no borrowed or separately retained share of this real
        // File. Reclamation may free copied text, but it cannot close the FD.
        for _ in 0..4096 {
            if cursor.retained_reclaim_file_for_test(id) == Some((4, Some(actual_fd))) {
                break;
            }
            assert_ne!(
                cursor.reclaim(None, &selection, &reserve, 1).unwrap(),
                GraphStep::Ready,
            );
        }
        let before = cursor.retained_reclaim_file_for_test(id);
        assert_eq!(before, Some((4, Some(actual_fd))));
        let held = pool.snapshot().charged_bytes;
        assert!(held > baseline);
        assert_eq!(
            cursor.reclaim(None, &selection, &reserve, 0).unwrap(),
            GraphStep::Yielded
        );
        assert_eq!(cursor.retained_reclaim_file_for_test(id), before);
        assert_eq!(pool.snapshot().charged_bytes, held);
        assert!(
            matches!(
                cursor.reclaim(None, &selection, &reserve, 1),
                Err(GraphRefusal::Identity)
            ),
            "no borrowed matching File alias permits a synchronous final close"
        );
        assert_eq!(cursor.retained_reclaim_file_for_test(id), before);
        assert_eq!(pool.snapshot().charged_bytes, held);
        // SAFETY: F_GETFD observes the original descriptor; no open/poll/native
        // work between dropping the source and this check can replace its slot.
        assert!(unsafe { libc::fcntl(actual_fd, libc::F_GETFD) } >= 0);
        assert!(cursor.pinned().is_none());
        // The paid cursor is intentionally still retained here. Eventual final
        // File handoff/abandonment belongs to the later Engine/native port.
    }

    #[test]
    fn conservative_copy_cursor_reclaims_unique_nested_and_guarded_shared_arc() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, mut source, _) = conservative_cursor_fixture();
        let id = *source.by_id.keys().next().unwrap();
        source.by_id.get_mut(&id).unwrap().exports = Arc::from(vec![
            ("controlled-first-label".repeat(8), 1),
            ("controlled-second-label".repeat(16), 2),
            ("controlled-third-label".repeat(32), 3),
        ]);
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        // Only this entry's unique export backing is under test. Other real
        // entries are conservatively rejected before copying, so their final
        // File owners are not an unrelated pending handoff in this control.
        let rejected = source
            .by_id
            .iter()
            .filter_map(|(other, entry)| (*other != id).then_some(entry.raw.key))
            .collect();
        let selection = conservative_selection(&pool, BTreeSet::new(), rejected);
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        assert_eq!(cursor.pinned().unwrap().by_id.len(), 1);
        let alias = source.exports_for(id);
        // Settle our File share under the borrowed LIVE actual source, then
        // stop BEFORE touching its exports. No final FD close is delegated to
        // the pure helper when the source goes away below.
        for _ in 0..4096 {
            let step = cursor
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap();
            assert_ne!(step, GraphStep::Ready);
            if cursor.retained_reclaim_file_for_test(id) == Some((5, None)) {
                break;
            }
        }
        assert_eq!(cursor.retained_reclaim_file_for_test(id), Some((5, None)));
        assert_eq!(cursor.retained_exports_for_test(id).unwrap().len(), 3);
        drop(source);
        let held = pool.snapshot().charged_bytes;
        let mut shared_refusal = false;
        for _ in 0..4096 {
            match cursor.reclaim(None, &selection, &reserve, 1) {
                Err(GraphRefusal::Identity) => {
                    shared_refusal = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected reclamation refusal: {other:?}"),
            }
        }
        assert!(
            shared_refusal,
            "an unknown shared last-drop race retains actual paid ownership"
        );
        assert!(pool.snapshot().charged_bytes > baseline);
        assert!(pool.snapshot().charged_bytes <= held);
        assert_eq!(alias.iter().filter(|(text, _)| !text.is_empty()).count(), 3);
        let weak = Arc::downgrade(&alias);
        drop(alias);
        assert!(matches!(
            cursor.reclaim(None, &selection, &reserve, 1),
            Err(GraphRefusal::Identity)
        ));
        assert!(pool.snapshot().charged_bytes > baseline);
        drop(weak);
        let mut prior = 3usize;
        for _ in 0..4096 {
            let step = cursor.reclaim(None, &selection, &reserve, 1).unwrap();
            let left = cursor.retained_exports_for_test(id).map_or(0, |exports| {
                exports.iter().filter(|(text, _)| !text.is_empty()).count()
            });
            assert!(
                prior.saturating_sub(left) <= 1,
                "one credit cannot destroy the complete nested array"
            );
            prior = left;
            if step == GraphStep::Ready {
                break;
            }
        }
        assert_eq!(prior, 0);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }
