
    #[test]
    fn carried_proofs_scrub_on_overlay_canonicalization() {
        // The folded-away overlay twin merges by identical bytes, so its
        // entries re-prove against the kept entry; its carried pairs
        // scrub rather than remap (fail-closed). The kept twin's pairs
        // stay valid (its file is unchanged).
        let mut pins = pins(&[
            (overlay(1), SHA, 1),
            (overlay(2), SHA, 1),
            (overlay(3), "cc", 9),
        ]);
        let id_of = |pins: &PinnedObjects, key: ObjectKey| {
            pins.raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == key).then_some(*id))
                .expect("the raw resolves")
        };
        let kept = id_of(&pins, overlay(1));
        let folded = id_of(&pins, overlay(2));
        let third = id_of(&pins, overlay(3));
        pins.proven_targets.insert((kept, 0x100));
        pins.proven_targets.insert((folded, 0x200));
        pins.proven_targets.insert((third, 0x300));

        let (count, _) = canonicalize_scanned_overlays(&mut pins);

        assert_eq!(count, 1, "the identical-bytes twin folds");
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != folded),
            "the folded ID's proof scrubs: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(kept, 0x100)),
            "the kept twin's proof survives: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(third, 0x300)),
            "the untouched pin's proof survives: {:?}",
            pins.proven_targets
        );
    }

    #[test]
    fn carried_proofs_scrub_on_key_rejection() {
        // A rejected key refutes its entries' identities, so their
        // carried proofs scrub with them. The surviving key's proofs stay.
        let k1 = overlay(1);
        let k2 = overlay(2);
        let mut pins = image_pins(&[(k1, SHA, 1), (k2, SHA, 2)]);
        own_all_raws(&mut pins);
        let id1 = pins
            .id_for_scanned(&module(k1), k1, PATH)
            .expect("key 1 resolves");
        let id2 = pins
            .id_for_scanned(&module(k2), k2, PATH)
            .expect("key 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));

        pins.reject_key(k1);

        assert!(
            !pins.by_id.contains_key(&id1),
            "the rejected key loses its pin"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != id1),
            "the rejected ID's proof scrubs: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the surviving key's proof stays: {:?}",
            pins.proven_targets
        );
    }

    /// An overlay copy-up key the capture rejected, with the
    /// witness-proven lower file kept: the pre pins first under the
    /// lower path, an identical plain observation merges its raw
    /// onto the pre's id, and a divergent same-key observation under
    /// another path fails the key closed. The merged plain raw stays
    /// routable to the kept lower file. Returns the pins, the
    /// rejected key, the lower path and the lower digest.
    fn rejected_copyup_pins() -> (PinnedObjects, ObjectKey, &'static str, &'static str) {
        const LOWER_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const OTHER_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const LOWER_PATH: &str = "/usr/lib/softhsm/lower/libsofthsm2.so";
        let key = overlay(81);
        let mut pins = image_pins(&[(key, LOWER_SHA, 1)]);
        repath_single_pin(&mut pins, LOWER_PATH);
        mark_pre_copy_up(&mut pins);
        let mut plain = image_pins(&[(key, LOWER_SHA, 1)]);
        repath_single_pin(&mut plain, LOWER_PATH);
        let skipped = pins.absorb(plain);
        assert!(
            skipped.is_empty(),
            "the identical plain merges onto the kept pre: {skipped:?}"
        );
        assert_eq!(pins.pinned().count(), 1, "the merge mints no second object");
        let divergent = image_pins(&[(key, OTHER_SHA, 1)]);
        let skipped = pins.absorb(divergent);
        assert!(
            skipped.is_empty(),
            "the divergent locus fails the key silently: {skipped:?}"
        );
        assert!(
            pins.rejects(key),
            "the divergent locus fails the key closed"
        );
        assert_eq!(
            pins.raw_to_id.len(),
            2,
            "the pre raw and the merged plain raw stay routable"
        );
        (pins, key, LOWER_PATH, LOWER_SHA)
    }

    #[test]
    fn rejected_dependency_key_refuses_its_entries_but_keeps_valid_ones() {
        // Overlay copy-up with a witness-kept lower file: the
        // dependency key is rejected, yet its merged plain raw still
        // resolves to the kept lower pin. A wrapper module's entry
        // into that key must refuse with the reconciled row — binding
        // it would credit calls at the upper file's offsets under the
        // lower file's name — while the wrapper's valid entry binds
        // and owns the only claim. Both the default and the strict
        // bind refuse: the check lives in the shared inner binder.
        let (mut pins, dependency, lower_path, lower_sha) = rejected_copyup_pins();
        let provider = overlay(80);
        let mut wrapper = module(provider);
        wrapper.mount_namespace = module(dependency).mount_namespace;
        wrapper.tables[0].live_return = true;
        wrapper.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: lower_path.into(),
            file_offset: 0x2000,
        });
        let probe = pins
            .id_for_scanned(&wrapper, dependency, lower_path)
            .expect("the rejected key still resolves (the bug shape)");
        assert_eq!(
            pins.summary(probe).map(|pin| pin.sha256),
            Some(lower_sha),
            "the rejected key resolves to the witness-kept lower file"
        );
        let skipped = pins.absorb(view_pin(&wrapper, 3, SHA, 9, false));
        assert!(skipped.is_empty(), "the wrapper pins cleanly: {skipped:?}");
        for (name, (bound, skipped)) in [
            (
                "default",
                bind_scanned_modules(&[wrapper.clone()], &mut pins.clone()),
            ),
            (
                "strict",
                bind_scanned_modules_strict(&[wrapper.clone()], &mut pins.clone()),
            ),
        ] {
            assert_eq!(bound.len(), 1, "{name}: the wrapper module binds");
            let entries = &bound[0].scanned.tables[0].entries;
            assert_eq!(
                entries.len(),
                1,
                "{name}: only the valid entry binds: {entries:?}"
            );
            assert_eq!(entries[0].name, "C_Initialize");
            assert_eq!(
                bound[0].entry_objects[0].len(),
                1,
                "{name}: only the valid entry owns a target"
            );
            assert_eq!(skipped.len(), 1, "{name}: one entry refuses: {skipped:?}");
            assert_eq!(skipped[0].subject, "C_Login");
            assert!(
                skipped[0]
                    .reason
                    .contains("could not be reconciled to a comparable pinned object"),
                "{name}: the rejected dependency keeps the reconciled row: {}",
                skipped[0].reason
            );
        }
    }

    #[test]
    fn rejected_module_key_refuses_the_module_at_the_bind_choke() {
        // The bind choke refuses a rejected module key itself, not
        // just its entries: rebuild and snapshot binds carry no
        // engine pre-filter, so a module whose own key failed closed
        // must drop here with the identity row even though its plain
        // raw still resolves to the witness-kept lower file.
        let (mut pins, dependency, lower_path, _) = rejected_copyup_pins();
        let mut module = module(dependency);
        module.path = lower_path.into();
        assert!(
            pins.id_for_scanned(&module, dependency, lower_path)
                .is_some(),
            "the rejected module key still resolves (the bug shape)"
        );
        let (bound, skipped) = bind_scanned_modules(&[module], &mut pins);
        assert!(bound.is_empty(), "the rejected module never binds");
        assert_eq!(skipped.len(), 1, "one module refuses: {skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("module has no comparable pinned identity"),
            "the rejected module keeps the identity row: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn scanned_rebind_cursor_refuses_rejected_dependency_entries() {
        // The collected-graph rebind cursor is a second
        // attach-granting binder: it resolves modules and entries by
        // direct `raw_to_id` lookup. A rejected dependency key's
        // merged plain raw still resolves to the witness-kept lower
        // file, so the cursor must refuse those entries with the
        // reconciled row — binding them would credit calls at the
        // upper file's offsets under the lower file's name — while
        // the wrapper's valid entry binds and owns the only claim.
        // Same bug shape as the `bind_scanned_modules` choke,
        // through `poll_scanned_rebind` to Ready.
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (mut pins, dependency, lower_path, _) = rejected_copyup_pins();
        let provider = overlay(80);
        let mut wrapper = module(provider);
        wrapper.mount_namespace = module(dependency).mount_namespace;
        wrapper.tables[0].live_return = true;
        wrapper.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: lower_path.into(),
            file_offset: 0x2000,
        });
        let skipped = pins.absorb(view_pin(&wrapper, 3, SHA, 9, false));
        assert!(skipped.is_empty(), "the wrapper pins cleanly: {skipped:?}");
        assert!(
            pins.rejects(dependency),
            "the fixture still fails the dependency closed"
        );
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        assert!(
            cursor
                .pinned()
                .expect("the pins copy is ready")
                .rejects(dependency),
            "the pins copy carries the rejection"
        );
        let raw = vec![wrapper.clone()];
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut cursor, &mut input, &mut rebind, &reserve);
        let modules = rebind.modules().expect("the rebind is ready");
        assert_eq!(modules.len(), 1, "the wrapper module binds");
        let entries = &modules[0].scanned.tables[0].entries;
        assert_eq!(entries.len(), 1, "only the valid entry binds: {entries:?}");
        assert_eq!(entries[0].name, "C_Initialize");
        assert_eq!(
            modules[0].entry_objects[0].len(),
            1,
            "only the valid entry owns a target"
        );
        let skips = rebind.skipped().expect("skips ride with the rebind");
        assert_eq!(skips.len(), 1, "one entry refuses: {skips:?}");
        assert_eq!(skips[0].subject, "C_Login");
        assert!(
            skips[0]
                .reason
                .contains("could not be reconciled to a comparable pinned object"),
            "the rejected dependency keeps the reconciled row: {}",
            skips[0].reason
        );
        let claims = cursor
            .reference_rebind_claims_for_test(wrapper.view)
            .expect("the wrapper view files claims");
        assert_eq!(
            claims.targets.len(),
            1,
            "only the valid entry owns a claim: {:?}",
            claims.targets
        );
        assert_eq!(claims.targets[0].1, 0x1000);
    }

    #[test]
    fn scanned_rebind_cursor_refuses_rejected_module_keys() {
        // The cursor's provider arm refuses a rejected module key
        // itself, not just its entries: the collected-graph seal
        // carries no engine pre-filter, so a module whose own key
        // failed closed must drop here with the identity row even
        // though its plain raw still resolves to the witness-kept
        // lower file.
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (pins, dependency, lower_path, _) = rejected_copyup_pins();
        let mut module = module(dependency);
        module.path = lower_path.into();
        assert!(
            pins.id_for_scanned(&module, dependency, lower_path)
                .is_some(),
            "the rejected module key still resolves (the bug shape)"
        );
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let raw = vec![module];
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut cursor, &mut input, &mut rebind, &reserve);
        let modules = rebind.modules().expect("the rebind is ready");
        assert!(
            modules.is_empty(),
            "the rejected module never binds: {modules:?}"
        );
        let skips = rebind.skipped().expect("skips ride with the rebind");
        assert_eq!(skips.len(), 1, "one module refuses: {skips:?}");
        assert_eq!(skips[0].subject, lower_path);
        assert!(
            skips[0]
                .reason
                .contains("module has no comparable pinned identity"),
            "the rejected module keeps the identity row: {}",
            skips[0].reason
        );
    }

    #[test]
    fn scanned_rebind_cursor_routes_learned_refusals_to_the_learned_row() {
        // The cursor funnels every skip for a run-persistent learned
        // module to the finite learned-tables row: a path-carrying
        // row would collapse to the generic discovery row and hide
        // which capture input lost its tables. The table keeps the
        // per-entry detail for its local consumers, exactly like
        // `bind_scanned_modules`.
        use crate::discovery::engine::Engine;
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (mut pins, dependency, lower_path, _) = rejected_copyup_pins();
        let provider = overlay(70);
        let mut scanned = module(provider);
        scanned.view = Engine::RUN_LEARNED_VIEW_ID;
        scanned.mount_namespace = module(dependency).mount_namespace;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: lower_path.into(),
            file_offset: 0x2000,
        });
        let skipped = pins.absorb(view_pin(&scanned, 1, SHA, 1, false));
        assert!(
            skipped.is_empty(),
            "the learned module pins cleanly: {skipped:?}"
        );
        let mut rejected_module = module(dependency);
        rejected_module.view = Engine::RUN_LEARNED_VIEW_ID;
        rejected_module.path = lower_path.into();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let raw = vec![scanned, rejected_module];
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut cursor, &mut input, &mut rebind, &reserve);
        let modules = rebind.modules().expect("the rebind is ready");
        assert_eq!(modules.len(), 1, "the learned module binds");
        let entries = &modules[0].scanned.tables[0].entries;
        assert_eq!(entries.len(), 1, "only the valid entry binds: {entries:?}");
        assert_eq!(entries[0].name, "C_Initialize");
        let unpinned = &modules[0].scanned.tables[0].unpinned;
        assert_eq!(
            unpinned.len(),
            1,
            "the table keeps the per-entry detail: {unpinned:?}"
        );
        assert_eq!(unpinned[0].subject, "C_Login");
        assert!(
            unpinned[0]
                .reason
                .contains("could not be reconciled to a comparable pinned object"),
            "the table row keeps its detail: {}",
            unpinned[0].reason
        );
        let skips = rebind.skipped().expect("skips ride with the rebind");
        assert_eq!(
            skips.len(),
            2,
            "the refused entry and module each file one row: {skips:?}"
        );
        for skip in skips {
            assert_eq!(skip.subject, crate::render::LEARNED_SKIP_SUBJECT);
            assert_eq!(
                skip.reason,
                crate::render::LEARNED_TABLE_UNBOUND_REASON,
                "every learned refusal names the learned input: {skips:?}"
            );
        }
    }

    #[test]
    fn learned_view_entry_refusals_file_the_learned_row() {
        // Every per-entry refusal arm names the finite learned-tables
        // row for a run-persistent learned module: a path-carrying
        // row would collapse to the generic discovery row and hide
        // which capture input lost its tables (the module-level arms
        // already do this). The table keeps the per-entry detail for
        // its local consumers; the lost stream names the learned
        // input once per refused entry. One entry per arm refuses
        // while the proven same-file entry binds.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const MISDIRECTED_OFFSET: u64 = 0x20;
        const DANGLING_OFFSET: u64 = 0x30;
        let provider = overlay(70);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let unpinned = overlay(71);
        let mut scanned = module(provider);
        scanned.view = crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_GetInterfaceList",
            object: dependency,
            object_path: PATH.into(),
            file_offset: MISDIRECTED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Verify",
            object: unpinned,
            object_path: PATH.into(),
            file_offset: 0x3000,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().exports =
            Arc::from(vec![("C_Initialize".to_string(), 0x1000)]);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_GetInterface".to_string(), VERIFIED_OFFSET)]);
        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);
        assert_eq!(bound.len(), 1, "the learned module binds");
        let entries = &bound[0].scanned.tables[0].entries;
        assert_eq!(
            entries.len(),
            1,
            "only the proven same-file entry binds: {entries:?}"
        );
        assert_eq!(entries[0].name, "C_Initialize");
        let unpinned_rows = &bound[0].scanned.tables[0].unpinned;
        assert_eq!(
            unpinned_rows.len(),
            3,
            "the table keeps one row per refused entry: {unpinned_rows:?}"
        );
        assert_eq!(unpinned_rows[0].subject, "C_GetInterfaceList");
        assert!(
            unpinned_rows[0].reason.contains("forwarded offset"),
            "the forward arm keeps its detail: {}",
            unpinned_rows[0].reason
        );
        assert_eq!(unpinned_rows[1].subject, "C_Sign");
        assert!(
            unpinned_rows[1]
                .reason
                .contains("not a proven function entry"),
            "the strict arm keeps its detail: {}",
            unpinned_rows[1].reason
        );
        assert_eq!(unpinned_rows[2].subject, "C_Verify");
        assert!(
            unpinned_rows[2]
                .reason
                .contains("could not be reconciled to a comparable pinned object"),
            "the unreconciled arm keeps its detail: {}",
            unpinned_rows[2].reason
        );
        assert_eq!(
            skipped.len(),
            3,
            "one lost row per refused entry: {skipped:?}"
        );
        for skip in &skipped {
            assert_eq!(skip.subject, crate::render::LEARNED_SKIP_SUBJECT);
            assert_eq!(
                skip.reason,
                crate::render::LEARNED_TABLE_UNBOUND_REASON,
                "every arm names the learned input: {skipped:?}"
            );
        }
    }

    #[test]
    fn carried_proofs_scrub_on_prune_view_pins() {
        // Pruning a view to its surviving modules reclaims the retired
        // module's pin; its carried proof scrubs with it while the
        // survivor's proof stays.
        let ka = ObjectKey {
            device: Device { major: 0, minor: 1 },
            inode: 101,
        };
        let kb = ObjectKey {
            device: Device { major: 0, minor: 1 },
            inode: 102,
        };
        let ma = module(ka);
        let mb = module(kb);
        assert_eq!(ma.view, mb.view, "both modules share the pruned view");
        let mut pins = image_pins(&[(ka, "aa", 1), (kb, "bb", 2)]);
        reconcile_scanned_modules(&[ma.clone(), mb.clone()], &mut pins);
        own_all_raws(&mut pins);
        let ida = pins
            .id_for_scanned(&ma, ka, &ma.path)
            .expect("module a resolves");
        let idb = pins
            .id_for_scanned(&mb, kb, &mb.path)
            .expect("module b resolves");
        pins.proven_targets.insert((ida, 0x100));
        pins.proven_targets.insert((idb, 0x200));

        pins.prune_view_pins_to_modules_proven(
            ma.view,
            &[ma],
            &[],
            RetirementProof::IdentityChanged,
        );

        assert!(
            !pins.by_id.contains_key(&idb),
            "the retired module loses its pin"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != idb),
            "the retired ID's proof scrubs: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(ida, 0x100)),
            "the surviving module's proof stays: {:?}",
            pins.proven_targets
        );
    }

    #[test]
    fn carried_proofs_retire_with_unreferenced_alias() {
        // Both split refiles retire their unlinked alias through this
        // step: an entry no raw and no claim references anymore takes
        // its carried proofs with it, while a still-referenced entry
        // stays untouched with its proofs.
        let k1 = overlay(1);
        let k2 = overlay(2);
        let mut pins = image_pins(&[(k1, SHA, 1), (k2, SHA, 2)]);
        own_all_raws(&mut pins);
        let id1 = pins
            .id_for_scanned(&module(k1), k1, PATH)
            .expect("id 1 resolves");
        let id2 = pins
            .id_for_scanned(&module(k2), k2, PATH)
            .expect("id 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));
        // The refile already moved id 1's alias away: unlink its raw.
        let raw1 = pins
            .raw_to_id
            .iter()
            .find_map(|(raw, id)| (*id == id1).then(|| raw.clone()))
            .expect("id 1 files a raw");
        pins.raw_to_id.remove(&raw1);

        pins.retire_unreferenced_alias(id1);
        assert!(
            !pins.by_id.contains_key(&id1),
            "the unreferenced alias retires"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != id1),
            "the retired alias's proof scrubs: {:?}",
            pins.proven_targets
        );

        pins.retire_unreferenced_alias(id2);
        assert!(pins.by_id.contains_key(&id2), "the referenced entry stays");
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the referenced entry keeps its proof: {:?}",
            pins.proven_targets
        );
    }

    /// `retain_only` reaches the same end state as one
    /// `remove_unowned_object` per dropped id, across every layer
    /// (entries, raw map, raw custody, proofs, claims), and hands the
    /// dropped entries back instead of dropping them: their files
    /// close wherever the caller sends them, never inside the split.
    #[test]
    fn retain_only_matches_per_id_removal_and_hands_back_the_dropped_entries() {
        let mut base = pin_set(
            &[
                (overlay(102), SHA, 7),
                (overlay(104), SHA, 9),
                (overlay(106), SHA, 11),
                (overlay(108), SHA, 13),
            ],
            false,
        );
        let ids: Vec<PinnedObjectId> = base.by_id.keys().copied().collect();
        assert_eq!(ids.len(), 4);
        for (view, id) in [(1u32, ids[0]), (1, ids[1]), (2, ids[2]), (2, ids[3])] {
            let claims = base.ownership.entry(ProcessViewId::for_test(view)).or_default();
            claims.tables.push(id);
            claims.targets.push((id, 0x40));
            claims.pins.push(id);
            base.proven_targets.insert((id, 0x40));
        }
        let raws: Vec<RawObjectInstance> = base.raw_to_id.keys().cloned().collect();
        for (n, raw) in raws.into_iter().enumerate() {
            base.raw_ownership
                .entry(ProcessViewId::for_test(1 + (n as u32 % 2)))
                .or_default()
                .file_fresh(raw);
        }
        let keep: BTreeSet<PinnedObjectId> = [ids[1], ids[3]].into_iter().collect();
        let dropped_paths: Vec<String> = {
            let mut paths: Vec<String> = [ids[0], ids[2]]
                .iter()
                .map(|id| base.by_id[id].path.clone())
                .collect();
            paths.sort();
            paths
        };

        let mut reference = base.clone();
        for id in [ids[0], ids[2]] {
            assert!(reference.remove_unowned_object(id));
        }
        let mut split = base.clone();
        let before = split.revision;
        let displaced = split.retain_only(&keep);

        assert_eq!(displaced.len(), 2);
        assert_eq!(displaced.paths_for_test(), dropped_paths);
        assert!(
            split.revision > before,
            "a membership change bumps the revision"
        );
        assert!(split.same_pin_content(&reference));
        assert_eq!(
            split.by_id.keys().collect::<Vec<_>>(),
            reference.by_id.keys().collect::<Vec<_>>()
        );
        assert_eq!(split.raw_to_id.map, reference.raw_to_id.map);
        assert_eq!(split.raw_ownership, reference.raw_ownership);
        assert_eq!(split.proven_targets, reference.proven_targets);
        assert_eq!(split.ownership, reference.ownership);
        assert_eq!(split.raw_to_id.len(), 2, "only the kept objects' raws stay");

        let mut whole = base.clone();
        let revision = whole.revision;
        let all: BTreeSet<PinnedObjectId> = ids.iter().copied().collect();
        assert!(whole.retain_only(&all).is_empty());
        assert_eq!(
            whole.revision, revision,
            "keeping everything changes nothing"
        );
        assert!(whole.same_pin_content(&base));
    }

    /// The Final candidate may reuse the First build only when the rescan
    /// produced pin content identical to the first scan's, so the content
    /// comparison must see through scan-local id assignment (insertion
    /// order) while catching every identity-relevant difference.
    #[test]
    fn same_pin_content_sees_through_id_order_and_catches_each_mutation() {
        let one = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        let reordered = pin_set(&[(overlay(104), SHA, 9), (overlay(102), SHA, 7)], false);
        assert!(
            one.same_pin_content(&one),
            "a pin set matches its own content"
        );
        assert!(
            one.same_pin_content(&reordered),
            "scan-local id assignment order is not content"
        );

        let digest = pin_set(
            &[(overlay(102), "beefcafe", 7), (overlay(104), SHA, 9)],
            false,
        );
        assert!(!one.same_pin_content(&digest), "a digest change is content");
        let ctime = pin_set(&[(overlay(102), SHA, 8), (overlay(104), SHA, 9)], false);
        assert!(
            !one.same_pin_content(&ctime),
            "a pin ctime change is content"
        );
        let fewer = pin_set(&[(overlay(102), SHA, 7)], false);
        assert!(!one.same_pin_content(&fewer), "a missing pin is content");

        let mut rejected = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        rejected.reject_key(overlay(102));
        assert!(
            !one.same_pin_content(&rejected),
            "a rejected key is content"
        );

        let mut refused = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        refused
            .refused_keys
            .insert((ProcessViewId::for_test(77), overlay(102)));
        assert!(
            !one.same_pin_content(&refused),
            "a refused view/key pair is content"
        );

        let mut flagged = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let entry = flagged.by_id.values_mut().next().unwrap();
            entry.witness_fault = true;
        }
        assert!(
            !one.same_pin_content(&flagged),
            "a witness-flag change is content"
        );

        let mut exported = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let entry = exported.by_id.values_mut().next().unwrap();
            entry.exports = Arc::from(vec![("C_Initialize".to_string(), 0x1000)]);
        }
        assert!(
            !one.same_pin_content(&exported),
            "an exports change is content"
        );

        let mut raw_owned = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let raw = raw_owned.raw_to_id.keys().next().unwrap().clone();
            raw_owned
                .raw_ownership
                .entry(ProcessViewId::for_test(77))
                .or_default()
                .file_fresh(raw);
        }
        assert!(
            !one.same_pin_content(&raw_owned),
            "a raw-ownership change is content"
        );

        let changed = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        changed.changed.set(true);
        assert!(
            !one.same_pin_content(&changed),
            "a changed-byte latch is content"
        );

        let mut proven = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let id = proven
                .raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == overlay(102)).then_some(*id))
                .expect("the raw resolves");
            proven.proven_targets.insert((id, 0x100));
        }
        assert!(
            !one.same_pin_content(&proven),
            "a carried proof is content: the strict bind keeps it without re-proof"
        );
        let mut reordered_proven =
            pin_set(&[(overlay(104), SHA, 9), (overlay(102), SHA, 7)], false);
        {
            let id = reordered_proven
                .raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == overlay(102)).then_some(*id))
                .expect("the raw resolves");
            reordered_proven.proven_targets.insert((id, 0x100));
        }
        assert!(
            proven.same_pin_content(&reordered_proven),
            "carried proofs compare by raw-backed file, not scan-local id"
        );
    }

    /// The reuse fence compares the committed changed-latch flags across
    /// the tick's two builds, so the comparison must catch a global or a
    /// per-entry latch on either side — including a newly latched entry
    /// under an already-true global — while identical latches match.
    #[test]
    fn same_changed_flags_catches_global_and_per_entry_latches() {
        let one = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        assert!(
            one.same_changed_flags(&one),
            "a pin set matches its own flags"
        );
        let clean = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        assert!(one.same_changed_flags(&clean), "two clean pin sets match");

        let latched = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        latched.changed.set(true);
        assert!(
            !one.same_changed_flags(&latched),
            "a global latch breaks the match"
        );
        one.changed.set(true);
        assert!(
            one.same_changed_flags(&latched),
            "identical global latches match"
        );
        one.changed.set(false);

        let entry_latched = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        entry_latched
            .by_id
            .values()
            .next()
            .unwrap()
            .changed
            .set(true);
        assert!(
            !one.same_changed_flags(&entry_latched),
            "a per-entry latch breaks the match"
        );
        one.by_id.values().next().unwrap().changed.set(true);
        assert!(
            one.same_changed_flags(&entry_latched),
            "identical per-entry latches match"
        );

        // A newly latched entry under an already-true global: the global
        // bit alone cannot see it, the per-entry bits must.
        entry_latched.changed.set(true);
        let both_global = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        both_global.changed.set(true);
        assert!(
            !entry_latched.same_changed_flags(&both_global),
            "a per-entry difference under identical globals breaks the match"
        );

        let fewer = pin_set(&[(overlay(102), SHA, 7)], false);
        assert!(
            !one.same_changed_flags(&fewer),
            "membership differences fail closed"
        );
    }
