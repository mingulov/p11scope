
    #[test]
    fn scanned_rebind_cursor_keeps_claim_growth_paid() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for exit in 0..3 {
            let (_dir, source, mut raw) = conservative_cursor_fixture();
            let entry = raw[0].tables[0].entries[0].clone();
            raw[0].tables[0]
                .entries
                .extend(std::iter::repeat_n(entry, 24));
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
            let baseline = pool.snapshot().charged_bytes;
            let mut pins = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut pins, &selection, &reserve);
            let pin_charge = pool.snapshot().charged_bytes;
            let view = raw[0].view;
            let old_capacity = pins
                .pinned()
                .unwrap()
                .view_claims(view)
                .unwrap()
                .pins
                .capacity();
            let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
            let mut rebind = ScannedRebindCursor::new();
            for _ in 0..4096 {
                assert_ne!(
                    pins.poll_scanned_rebind(
                        &mut input,
                        &mut rebind,
                        &reserve,
                        1,
                        &ClaimAuthority::All
                    )
                    .unwrap(),
                    GraphStep::Ready
                );
                if pins
                    .reference_rebind_claims_for_test(view)
                    .is_some_and(|claims| {
                        claims.pins.capacity() > old_capacity && !claims.targets.is_empty()
                    })
                {
                    break;
                }
            }
            assert!(input.is_none());
            assert!(
                pins.pinned().is_none(),
                "partial mutable claims are not a Ready output"
            );
            assert!(
                pins.reference_rebind_claims_for_test(view)
                    .unwrap()
                    .pins
                    .capacity()
                    > old_capacity
            );
            let claim_bytes = rebind.required_claim_bytes().unwrap();
            assert!(claim_bytes > 0);
            if exit == 2 {
                // This tests PAYMENT lifetime only, not a bounded abandonment
                // completion: that separate Engine/native obligation stays open.
                drop(rebind);
                assert_eq!(pool.snapshot().charged_bytes, pin_charge + claim_bytes);
                assert!(pins.pinned().is_none());
                assert!(
                    pins.reference_rebind_claims_for_test(view)
                        .unwrap()
                        .pins
                        .capacity()
                        > old_capacity
                );
                drop(pins);
                assert_eq!(pool.snapshot().charged_bytes, baseline);
                continue;
            }
            if exit == 1 {
                rebind.cancel();
                assert!(matches!(
                    pins.poll_scanned_rebind(
                        &mut input,
                        &mut rebind,
                        &reserve,
                        1,
                        &ClaimAuthority::All
                    ),
                    Err(GraphRefusal::Cancelled)
                ));
                assert!(pins.pinned().is_none());
            } else {
                finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
                assert!(rebind.modules().is_some());
            }
            for _ in 0..4096 {
                if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                    break;
                }
            }
            assert!(rebind.modules().is_none());
            drop(rebind);
            assert_eq!(pool.snapshot().charged_bytes, pin_charge + claim_bytes);
            assert!(
                pins.reference_rebind_claims_for_test(view)
                    .unwrap()
                    .pins
                    .capacity()
                    > old_capacity
            );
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

        // The module cursor can actually become the last export-slice owner.
        // Keep independent LIVE shares of the SAME Files so this setup does
        // not disguise a final FD close as pure per-credit export reclamation.
        let (_dir, mut source, raw) = conservative_cursor_fixture();
        let id = *source.by_id.keys().next().unwrap();
        source.by_id.get_mut(&id).unwrap().exports = Arc::from(vec![
            ("first retained module label".repeat(8), 1),
            ("second retained module label".repeat(16), 2),
            ("third retained module label".repeat(32), 3),
        ]);
        let file_guards: Vec<_> = source
            .by_id
            .values()
            .map(|entry| entry.file.clone())
            .collect();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let (mut input, _) = retained_rebind_inputs(&pool, &raw[..1], false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        assert_eq!(rebind.modules().unwrap().len(), 1);
        let alias = source.exports_for(id);
        drop(source);
        drop(pins);
        let mut refused = false;
        for _ in 0..4096 {
            match rebind.reclaim(None, &reserve, 1) {
                Err(GraphRefusal::Identity) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected last-owner refusal: {other:?}"),
            }
        }
        assert!(
            refused,
            "unknown shared exports retain their actual module owner and payment"
        );
        assert_eq!(alias.iter().filter(|(text, _)| !text.is_empty()).count(), 3);
        assert!(pool.snapshot().charged_bytes > baseline);
        let weak = Arc::downgrade(&alias);
        drop(alias);
        assert!(matches!(
            rebind.reclaim(None, &reserve, 1),
            Err(GraphRefusal::Identity)
        ));
        drop(weak);
        let mut prior = 3usize;
        for _ in 0..4096 {
            let step = rebind.reclaim(None, &reserve, 1).unwrap();
            let left = rebind
                .reference_pending_exports_for_test(id)
                .map_or(0, |exports| {
                    exports.iter().filter(|(text, _)| !text.is_empty()).count()
                });
            assert!(prior.saturating_sub(left) <= 1);
            prior = left;
            if step == GraphStep::Ready {
                break;
            }
        }
        assert_eq!(prior, 0);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
        for file in &file_guards {
            // SAFETY: read-only check of each retained actual descriptor.
            assert!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) } >= 0);
        }
    }

    #[test]
    fn scanned_rebind_cursor_refuses_changed_inputs_and_short_pool() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, raw) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let (mut short, _) = retained_rebind_inputs(&pool, &raw, true);
        let pointer = short.as_ref().unwrap().originals_for_test().as_ptr();
        let before = pins.pinned().unwrap().clone();
        let mut invalid = ScannedRebindCursor::new();
        let mut refused = false;
        for _ in 0..4096 {
            match pins.poll_scanned_rebind(
                &mut short,
                &mut invalid,
                &reserve,
                1,
                &ClaimAuthority::All,
            ) {
                Err(GraphRefusal::Identity) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected input-backing refusal: {other:?}"),
            }
        }
        assert!(refused);
        assert!(invalid.required_input_bytes().unwrap() > 1);
        assert_eq!(
            short.as_ref().unwrap().originals_for_test().as_ptr(),
            pointer
        );
        assert_conservative_value(&before, pins.pinned().unwrap());
        for _ in 0..4096 {
            if invalid.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        drop(invalid);
        let original = short.take().unwrap();
        let (rows, lease) = original.into_originals();
        assert_eq!(rows.as_ptr(), pointer);
        assert!(reserve.covers(&lease, 1));
        drop(rows);
        drop(lease);

        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        pins.poll_scanned_rebind(&mut input, &mut rebind, &reserve, 1, &ClaimAuthority::All)
            .unwrap();
        assert!(input.is_some());
        // Equal-valued pins from the SAME original source remain a different
        // private candidate allocation. They cannot take this cursor/input.
        let mut foreign_pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut foreign_pins, &selection, &reserve);
        let held = pool.snapshot().charged_bytes;
        assert!(matches!(
            foreign_pins.poll_scanned_rebind(
                &mut input,
                &mut rebind,
                &reserve,
                1,
                &ClaimAuthority::All
            ),
            Err(GraphRefusal::Identity)
        ));
        assert!(input.is_some());
        assert_eq!(pool.snapshot().charged_bytes, held);
        assert_conservative_value(&before, foreign_pins.pinned().unwrap());
        drop(foreign_pins);
        let pointer = input.as_ref().unwrap().originals_for_test().as_ptr();
        let (rows, lease) = input.take().unwrap().into_originals();
        input = Some(RetainedScannedInputs::from_reserved_originals(rows, lease).unwrap());
        assert_eq!(
            input.as_ref().unwrap().originals_for_test().as_ptr(),
            pointer
        );
        assert!(
            matches!(
                pins.poll_scanned_rebind(
                    &mut input,
                    &mut rebind,
                    &reserve,
                    1,
                    &ClaimAuthority::All
                ),
                Err(GraphRefusal::Identity)
            ),
            "consuming/re-wrapping the SAME allocation cannot inherit an earlier sizing cursor"
        );
        for _ in 0..4096 {
            if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        drop(rebind);
        let mut rebind = ScannedRebindCursor::new();
        let before_rebind = pool.snapshot().charged_bytes;
        let other = SemanticResourcePool::default();
        let (foreign, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            pins.poll_scanned_rebind(
                &mut input,
                &mut rebind,
                &other.reserver(),
                1,
                &ClaimAuthority::All,
            )
        });
        assert!(matches!(foreign, Err(GraphRefusal::Identity)));
        assert_eq!((allocations, bytes), (0, 0));
        assert!(input.is_some());
        assert_eq!(pool.snapshot().charged_bytes, before_rebind);
        for _ in 0..4096 {
            if rebind.required_bytes().is_some() {
                break;
            }
            assert_ne!(
                pins.poll_scanned_rebind(
                    &mut input,
                    &mut rebind,
                    &reserve,
                    1,
                    &ClaimAuthority::All
                )
                .unwrap(),
                GraphStep::Ready
            );
        }
        let required = rebind.required_bytes().unwrap();
        assert!(required > 1);
        pool.reference_set_limit(before_rebind.checked_add(required).unwrap() - 1);
        let mut refused = false;
        for _ in 0..4096 {
            match pins.poll_scanned_rebind(
                &mut input,
                &mut rebind,
                &reserve,
                1,
                &ClaimAuthority::All,
            ) {
                Err(GraphRefusal::Storage(_)) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected output/claim refusal: {other:?}"),
            }
        }
        assert!(refused);
        assert!(
            input.is_some(),
            "precharge refusal takes no original and resets no claims"
        );
        assert_conservative_value(&before, pins.pinned().unwrap());
        pool.reference_set_limit(before_rebind.checked_add(required).unwrap());
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        assert!(input.is_none());
        assert_eq!(pool.snapshot().charged_bytes, before_rebind + required);
        assert!(rebind.modules().is_some());
    }

    #[test]
    fn scanned_rebind_cursor_moves_retained_pin_prefix_over_credits() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for cancel in [false, true] {
            let (_dir, mut source, raw) = conservative_cursor_fixture();
            let repeated: Vec<_> = std::iter::repeat_n(raw[0].clone(), 64).collect();
            assert!(bind_scanned_modules(&repeated, &mut source).1.is_empty());
            let view = raw[0].view;
            let expected_prefix = source.view_claims(view).unwrap().pins.clone();
            assert!(expected_prefix.len() > 64);
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
            let baseline = pool.snapshot().charged_bytes;
            let (mut input, _) = retained_rebind_inputs(&pool, &raw[..1], false);
            let mut pins = PinnedConservativeCursor::new();
            let mut rebind = ScannedRebindCursor::new();
            let mut observed_growth = false;
            let mut released_original = false;
            let ((), peak) = crate::test_alloc::requested_peak_during(|| {
                finish_conservative_copy(&source, &mut pins, &selection, &reserve);
                let old_capacity = pins
                    .pinned()
                    .unwrap()
                    .view_claims(view)
                    .unwrap()
                    .pins
                    .capacity();
                let old_bytes = old_capacity * std::mem::size_of::<PinnedObjectId>();
                let mut previous = 0usize;
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = pins
                        .poll_scanned_rebind(
                            &mut input,
                            &mut rebind,
                            &reserve,
                            1,
                            &ClaimAuthority::All,
                        )
                        .unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    let actual = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                    if !observed_growth && actual.capacity() > old_capacity {
                        observed_growth = true;
                        assert!(
                            actual.len() <= 1,
                            "a populated pin prefix cannot move in its allocation credit"
                        );
                        let new_bytes = actual.capacity() * std::mem::size_of::<PinnedObjectId>();
                        assert!(
                            after.live_bytes >= before.live_bytes + new_bytes,
                            "the old actual pin allocation remains held alongside fresh backing"
                        );
                        previous = actual.len();
                    } else if observed_growth && previous < expected_prefix.len() {
                        assert!(
                            actual.len() <= previous + 1,
                            "work1 moves at most one original pin claim"
                        );
                        previous = actual.len();
                    }
                    if observed_growth {
                        let prefix = actual.len().min(expected_prefix.len());
                        assert_eq!(&actual[..prefix], &expected_prefix[..prefix]);
                        if actual.len() >= expected_prefix.len()
                            && before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes
                        {
                            released_original = true;
                        }
                    }

                    if cancel
                        && observed_growth
                        && !actual.is_empty()
                        && actual.len() < expected_prefix.len()
                    {
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        let custody = (current.as_ptr(), current.len(), current.capacity());
                        let held = pool.snapshot();
                        let allocated = crate::test_alloc::armed_requested_snapshot();
                        let pending = (
                            input.is_none(),
                            pins.pinned().is_none(),
                            rebind.modules().is_none(),
                        );
                        assert_eq!(pending, (true, true, true));
                        assert!(matches!(
                            rebind.reclaim(None, &reserve, 1),
                            Err(GraphRefusal::Identity)
                        ));
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        assert_eq!(
                            (current.as_ptr(), current.len(), current.capacity()),
                            custody
                        );
                        assert_eq!(&current[..], &expected_prefix[..current.len()]);
                        assert_eq!(pool.snapshot(), held);
                        assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                        // Normal binding still advances: ownerless refusal did not switch the
                        // original live transfer into its reclaim phase.
                        assert_eq!(
                            pins.poll_scanned_rebind(
                                &mut input,
                                &mut rebind,
                                &reserve,
                                1,
                                &ClaimAuthority::All
                            )
                            .unwrap(),
                            GraphStep::Advanced
                        );
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        assert!(!current.is_empty() && current.len() < expected_prefix.len());
                        assert_eq!(&current[..], &expected_prefix[..current.len()]);
                        let custody = (current.as_ptr(), current.len(), current.capacity());
                        rebind.cancel();
                        let held = pool.snapshot();
                        let allocated = crate::test_alloc::armed_requested_snapshot();
                        assert!(matches!(
                            rebind.reclaim(None, &reserve, 1),
                            Err(GraphRefusal::Identity)
                        ));
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        assert_eq!(
                            (current.as_ptr(), current.len(), current.capacity()),
                            custody
                        );
                        assert_eq!(&current[..], &expected_prefix[..current.len()]);
                        assert_eq!(
                            (
                                input.is_none(),
                                pins.pinned().is_none(),
                                rebind.modules().is_none()
                            ),
                            pending
                        );
                        assert_eq!(pool.snapshot(), held);
                        assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                        assert!(matches!(
                            pins.poll_scanned_rebind(
                                &mut input,
                                &mut rebind,
                                &reserve,
                                1,
                                &ClaimAuthority::All
                            ),
                            Err(GraphRefusal::Cancelled)
                        ));
                        break;
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(observed_growth);
                if cancel {
                    assert!(rebind.modules().is_none());
                } else {
                    assert!(released_original);
                    assert!(rebind.modules().is_some());
                }
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    assert!(
                        before.live_blocks.saturating_sub(after.live_blocks) <= 1,
                        "work1 cancellation cannot destroy a populated original suffix"
                    );
                    if before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes {
                        released_original = true;
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(released_original);
                for _ in 0..4096 {
                    if pins
                        .reclaim(Some(&source), &selection, &reserve, 1)
                        .unwrap()
                        == GraphStep::Ready
                    {
                        break;
                    }
                }
            });
            assert!(!peak.incomplete);
            assert_eq!(peak.live_bytes, 0);
            assert_eq!(peak.live_blocks, 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
    }

    #[test]
    fn scanned_rebind_cursor_moves_original_skip_prefix_over_credits() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for cancel in [false, true] {
            let (_dir, mut source, raw) = conservative_cursor_fixture();
            source.reject_key(raw[2].key);
            let mut negative = raw[0].clone();
            negative.tables[0].entries.clear();
            for ordinal in 0..64 {
                let mut entry = raw[0].tables[0].entries[0].clone();
                entry.object = raw[2].key;
                entry.object_path = format!(
                    "{}/unused-{ordinal}/../provider-2.so",
                    Path::new(&raw[2].path).parent().unwrap().display()
                );
                negative.tables[0].entries.push(entry);
            }
            // These are original, actual ordinary-binder negative records, with
            // distinct owned path reasons; no scalar debt or readiness is seeded.
            let (mut bound, skipped) = bind_scanned_modules(&[negative], &mut source);
            assert_eq!(skipped.len(), 64);
            let mut original = bound.remove(0).scanned;
            let expected_prefix = original.tables[0].unpinned.clone();
            assert_eq!(expected_prefix.len(), 64);
            let mut entry = raw[0].tables[0].entries[0].clone();
            entry.object = raw[2].key;
            entry.object_path = raw[2].path.clone();
            original.tables[0].entries.push(entry);
            let originals = [original];
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
            let baseline = pool.snapshot().charged_bytes;
            // Establish the retained-request envelope with the existing allocator
            // oracle, then admit a same-shape actual copy BEFORE its allocation.
            let (prepared, _) = retained_rebind_inputs(&pool, &originals, false);
            let (prepared_rows, storage) = prepared.unwrap().into_originals();
            drop(prepared_rows);
            let mut pins = PinnedConservativeCursor::new();
            let mut rebind = ScannedRebindCursor::new();
            let mut observed_growth = false;
            let mut released_original = false;
            let ((), peak) = crate::test_alloc::requested_peak_during(|| {
                let rows = originals.to_vec();
                let mut input =
                    Some(RetainedScannedInputs::from_reserved_originals(rows, storage).unwrap());
                finish_conservative_copy(&source, &mut pins, &selection, &reserve);
                let old_capacity = input.as_ref().unwrap().originals_for_test()[0].tables[0]
                    .unpinned
                    .capacity();
                assert_eq!(
                    old_capacity,
                    expected_prefix.len(),
                    "the actual owned clone has a tight prefix"
                );
                let old_bytes = old_capacity * std::mem::size_of::<Skipped>();
                let mut previous = 0usize;
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = pins
                        .poll_scanned_rebind(
                            &mut input,
                            &mut rebind,
                            &reserve,
                            1,
                            &ClaimAuthority::All,
                        )
                        .unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    if let Some((capacity, actual)) = rebind.reference_current_unpinned_for_test() {
                        if !observed_growth && capacity > old_capacity {
                            observed_growth = true;
                            assert!(
                                actual.len() <= 1,
                                "allocation cannot copy the complete original skip prefix"
                            );
                            assert!(
                                after.live_bytes
                                    >= before.live_bytes
                                        + capacity * std::mem::size_of::<Skipped>(),
                                "old and fresh actual skip buffers overlap until prefix transfer finishes"
                            );
                            previous = actual.len();
                        } else if observed_growth && previous < expected_prefix.len() {
                            assert!(
                                actual.len() <= previous + 1,
                                "work1 moves at most one original skip record"
                            );
                            previous = actual.len();
                        }
                        if observed_growth {
                            let prefix = actual.len().min(expected_prefix.len());
                            assert_eq!(&actual[..prefix], &expected_prefix[..prefix]);
                            if actual.len() >= expected_prefix.len()
                                && before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes
                            {
                                released_original = true;
                            }
                        }

                        if cancel
                            && observed_growth
                            && !actual.is_empty()
                            && actual.len() < expected_prefix.len()
                        {
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            let custody = (current.as_ptr(), current.len(), capacity);
                            let held = pool.snapshot();
                            let allocated = crate::test_alloc::armed_requested_snapshot();
                            let pending = (
                                input.is_none(),
                                pins.pinned().is_none(),
                                rebind.modules().is_none(),
                            );
                            assert_eq!(pending, (true, true, true));
                            assert!(matches!(
                                rebind.reclaim(None, &reserve, 1),
                                Err(GraphRefusal::Identity)
                            ));
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            assert_eq!((current.as_ptr(), current.len(), capacity), custody);
                            assert_eq!(current, &expected_prefix[..current.len()]);
                            assert_eq!(pool.snapshot(), held);
                            assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                            // Normal binding still advances: ownerless refusal did not switch the
                            // original live transfer into its reclaim phase.
                            assert_eq!(
                                pins.poll_scanned_rebind(
                                    &mut input,
                                    &mut rebind,
                                    &reserve,
                                    1,
                                    &ClaimAuthority::All
                                )
                                .unwrap(),
                                GraphStep::Advanced
                            );
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            assert!(!current.is_empty() && current.len() < expected_prefix.len());
                            assert_eq!(current, &expected_prefix[..current.len()]);
                            let custody = (current.as_ptr(), current.len(), capacity);
                            rebind.cancel();
                            let held = pool.snapshot();
                            let allocated = crate::test_alloc::armed_requested_snapshot();
                            assert!(matches!(
                                rebind.reclaim(None, &reserve, 1),
                                Err(GraphRefusal::Identity)
                            ));
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            assert_eq!((current.as_ptr(), current.len(), capacity), custody);
                            assert_eq!(current, &expected_prefix[..current.len()]);
                            assert_eq!(
                                (
                                    input.is_none(),
                                    pins.pinned().is_none(),
                                    rebind.modules().is_none()
                                ),
                                pending
                            );
                            assert_eq!(pool.snapshot(), held);
                            assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                            assert!(matches!(
                                pins.poll_scanned_rebind(
                                    &mut input,
                                    &mut rebind,
                                    &reserve,
                                    1,
                                    &ClaimAuthority::All
                                ),
                                Err(GraphRefusal::Cancelled)
                            ));
                            break;
                        }
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(observed_growth);
                if !cancel {
                    assert!(released_original);
                    let module = &rebind.modules().unwrap()[0];
                    assert_eq!(
                        &module.scanned.tables[0].unpinned[..64],
                        expected_prefix.as_slice()
                    );
                    assert_eq!(module.scanned.tables[0].unpinned.len(), 65);
                    assert_eq!(rebind.skipped().unwrap().len(), 1);
                } else {
                    assert!(rebind.modules().is_none());
                }
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    assert!(
                        before.live_blocks.saturating_sub(after.live_blocks) <= 1,
                        "work1 cancellation cannot destroy a populated original suffix"
                    );
                    if before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes {
                        released_original = true;
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(released_original);
                for _ in 0..4096 {
                    if pins
                        .reclaim(Some(&source), &selection, &reserve, 1)
                        .unwrap()
                        == GraphStep::Ready
                    {
                        break;
                    }
                }
            });
            assert!(!peak.incomplete);
            assert_eq!(peak.live_bytes, 0);
            assert_eq!(peak.live_blocks, 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
    }

    fn drive_pins_installed_reclaim(
        cursor: &mut PinnedConservativeCursor,
        live: &PinnedObjects,
        selection: &ConservativePinSelection,
        handoff: &mut RetiredFileHandoff,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        for _ in 0..4096 {
            match cursor.reclaim_installed(live, selection, handoff, reserve, 1) {
                Ok(GraphStep::Ready) => return Ok(()),
                Ok(_) => {}
                Err(error) => return Err(error),
            }
        }
        panic!("installed pins reclaim must finish over bounded credits");
    }

    fn drive_rebind_installed_reclaim(
        rebind: &mut ScannedRebindCursor,
        pins: &mut PinnedConservativeCursor,
        live: &PinnedObjects,
        handoff: &mut RetiredFileHandoff,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        for _ in 0..4096 {
            match rebind.reclaim_installed(pins, live, handoff, reserve, 1) {
                Ok(GraphStep::Ready) => return Ok(()),
                Ok(_) => {}
                Err(error) => return Err(error),
            }
        }
        panic!("installed rebind reclaim must finish over bounded credits");
    }

    #[test]
    fn conservative_install_sink_keeps_leases_until_old_canonical_reclaimed() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, _) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        let expected = source.clone();
        let before_install = pool.snapshot().charged_bytes;
        assert!(before_install > baseline);
        let mut canonical = source;
        let installed = cursor.install_ready(&mut canonical);
        assert!(
            installed.is_ok(),
            "install_ready accepts a Ready copy with no loan: {installed:?}"
        );
        let backing = installed.unwrap();
        // The swap moved leases; it refunded nothing.
        assert_eq!(pool.snapshot().charged_bytes, before_install);
        assert_conservative_value(&expected, &canonical);
        // The cursor now holds the old canonical.
        let old = cursor.installed_output_for_test();
        assert!(old.is_some(), "installed cursor retains the old canonical");
        assert_conservative_value(&expected, old.unwrap());
        assert_eq!(cursor.installed_state_for_test(), (true, true));
        assert!(cursor.pinned().is_none());
        assert!(cursor.loaned_output().is_none());
        // Nothing is retired, so every old file is live-aliased and the
        // handoff stays empty while the old canonical is reclaimed.
        assert_eq!(
            cursor.retired_entry_count(),
            None,
            "installed cursor answers no pre-install count"
        );
        let handoff = RetiredFileHandoff::reserve(0, &reserve);
        assert!(handoff.is_ok(), "empty handoff reserves: {handoff:?}");
        let mut handoff = handoff.unwrap();
        let handoff_bytes = RetiredFileHandoff::bytes(0);
        assert_eq!(
            pool.snapshot().charged_bytes,
            before_install + handoff_bytes
        );
        let outcome = drive_pins_installed_reclaim(
            &mut cursor,
            &canonical,
            &selection,
            &mut handoff,
            &reserve,
        );
        assert!(
            outcome.is_ok(),
            "old canonical reclaims against live: {outcome:?}"
        );
        // Leases stay charged through reclaim; only the backing drop refunds.
        assert_eq!(
            pool.snapshot().charged_bytes,
            before_install + handoff_bytes
        );
        assert_eq!(handoff.len_for_test(), 0);
        assert_eq!(cursor.installed_state_for_test(), (false, true));
        drop(handoff);
        assert_eq!(pool.snapshot().charged_bytes, before_install);
        drop(canonical);
        drop(backing);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }
