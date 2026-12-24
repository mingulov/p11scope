
#[test]
// System-population graph sizing (§13). Memory, drain, forgotten,
// refused and release-to-baseline asserts are hard gates; the stop-time
// model is measured and disclosed (R-40), not gated — only a
// release-build live stop over the 60 s normal-stop figure makes the
// speed-up required. The 1M-credit per-graph hang guard above stays the
// finite bound.
#[ignore = "scale: system-population graph sizing, time measured not gated (R-40); run by exact selector at V2 and L"]
fn collected_graph_peak_fits_pool_at_system_scale() {
    // FD headroom for the 4096 pin files plus the 16384 native links.
    // Unprivileged: the soft cap rises only within the hard cap, and the
    // test fails loudly when the box cannot host the population.
    let _limit = crate::test_support::isolation::FdLimitGuard::raise_soft_to_at_least(32768);
    assert!(
        crate::test_support::isolation::FdLimitGuard::current().rlim_cur >= 32768,
        "the hard fd cap is below the sizing population"
    );
    const VIEWS: u32 = 4096;
    // One shared tempfile backs all 4096 pins: real pins (matching the
    // opened file, so retention succeeds) with distinct overridden keys.
    // Pin lookup keys on the (key, path) pair, so the scanned rows reuse
    // the tempfile path while distinct keys keep every row distinct. The
    // 8 KiB size covers both table entry offsets below.
    let shared_file = tempfile::NamedTempFile::new().expect("a shared pin file");
    std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 8192]).expect("pin bytes");
    let shared_path = shared_file.path().to_path_buf();
    let shared_path_text = shared_path.to_str().expect("a utf-8 pin path").to_string();
    let keys: Vec<ObjectKey> = (0..VIEWS)
        .map(|index| ObjectKey {
            device: Device {
                major: 8,
                minor: u64::from(index),
            },
            inode: 1000 + u64::from(index),
        })
        .collect();
    let mut pins = PinnedObjects::empty();
    for (index, key) in keys.iter().enumerate() {
        let absorbed = pins.absorb(overlay_real_scan_pin(
            &shared_path,
            Some(*key),
            index as u64,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ));
        assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        // Product shape: the absorb path bypasses
        // `record_scanned_candidate`, so attach each view's scan-time
        // ownership (one owned pin plus its raw row) explicitly.
        record_scan_ownership(
            &mut pins,
            ProcessViewId::for_test(index as u32),
            *key,
            &shared_path_text,
        );
    }
    // §13 backs the population through one shared file: reback collapses
    // the 4096 opens onto a single share (measure-neutral; fds uncharged).
    overlay_reback(
        &mut pins,
        &std::sync::Arc::new(std::fs::File::open(&shared_path).expect("the shared pin file")),
    );
    // 4096 scanned modules: 2 tables x 1 entry with distinct entry
    // offsets, and 16 exports each.
    let scanned: Vec<ScannedModule> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut module = overlay_module(*key);
            module.view = ProcessViewId::for_test(index as u32);
            module.path.clone_from(&shared_path_text);
            module.exports = (0..16)
                .map(|slot| format!("export-{index}-{slot}"))
                .collect();
            module.tables[0].entries[0]
                .object_path
                .clone_from(&shared_path_text);
            module.tables[0].entries[0].file_offset = 0x1000;
            let mut second = module.tables[0].clone();
            second.address += 0x1000;
            second.entries[0].file_offset = 0x1800;
            module.tables.push(second);
            module
        })
        .collect();
    let (reconciled, _collapsed, lost) = reconcile_scanned_modules(&scanned, &mut pins);
    assert!(lost.is_empty(), "every sizing row must reconcile");
    assert_eq!(reconciled.len(), VIEWS as usize);
    // Product shape: every view kept its scan-time ownership row through
    // reconcile — one scan row plus the module and entry rows (two tables
    // x one entry); without the scan row the per-view tree bounds would
    // undercharge the product.
    for index in 0..VIEWS {
        let claims = pins
            .view_claims(ProcessViewId::for_test(index))
            .expect("scan ownership survives reconcile for every view");
        assert_eq!(
            claims.pins.len(),
            4,
            "one scan row plus module and entry rows per sizing view"
        );
    }
    // Engine assembly: the Inventory policy admits the full 8192-endpoint
    // union (4096 views x 2 tables) with one binding/claim/table per view.
    // The Detailed 512 ceiling never models system scale.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned = pins;
    engine.publish.modules = reconciled;
    engine.publish.plan = plan::build_from_sources_for_policy(
        &engine.publish.modules,
        &[],
        &engine.publish.pinned,
        plan::AdmissionPolicy::Inventory(
            crate::capacity::inventory_endpoint_budget(Some(8192)).unwrap(),
        ),
    );
    assert_eq!(engine.publish.plan.slots.len(), 8192);
    assert!(
        matches!(
            engine.publish.plan.admission_policy(),
            plan::AdmissionPolicy::Inventory(_)
        ),
        "the sizing plan carries the Inventory policy"
    );
    engine.bind_plan_module_ids_for_test();
    insert_sizing_selection_rows(&mut engine, VIEWS);
    engine.view_table.ids.set_next(VIEWS);
    // A non-blocking native carrier over all slots.
    let mut session = ScriptedSession::default();
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    // The dedicated graph pool pays both graphs; no held lease. The
    // baseline is the pool's own scratch charge.
    engine
        .graph.collected_test_pool
        .reference_set_limit(COLLECTED_GRAPH_POOL_BYTES);
    let baseline = engine.graph.collected_test_pool.snapshot().charged_bytes;
    // Graph 1 retires 512 pre-Q views (cause None: Consume needs no
    // ProcessView). The modules name the views, so the collected branch
    // requests the graph.
    engine
        .retire.pending_retirements
        .extend((0..512u32).map(ProcessViewId::for_test));
    let start = std::time::Instant::now();
    let mut credits = 0u64;
    // Hang-guard cap per graph: graph 1 needs ~390k service calls at
    // system scale (a ~140k-credit native preflight over the 8192-slot
    // registry at one step per credit, plus worker-timing poll variance),
    // so the inherited 200k cap cannot host completion. 1M keeps hang
    // detection at seconds while covering loaded-host variance.
    const CREDITS_PER_GRAPH: u64 = 1_000_000;
    for _ in 0..CREDITS_PER_GRAPH {
        credits += 1;
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        if !outcome.pending {
            break;
        }
    }
    assert!(
        engine.retire.pending_retirements.is_empty(),
        "graph 1 retires its views"
    );
    // Graph 2 retires 512 more while graph 1's installed backing is
    // still charged.
    engine
        .retire.pending_retirements
        .extend((512..1024u32).map(ProcessViewId::for_test));
    for _ in 0..CREDITS_PER_GRAPH {
        credits += 1;
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        if !outcome.pending {
            break;
        }
    }
    assert!(
        engine.retire.pending_retirements.is_empty(),
        "graph 2 retires its views"
    );
    assert_eq!(engine.graph.collected_graphs_created, 2);
    assert!(
        engine.collected_graph_refused().is_none(),
        "no graph refuses at system scale"
    );
    assert_eq!(engine.graph.collected_graph_reclaim_forgotten, 0);
    let elapsed = start.elapsed();
    let peak = engine.graph.collected_test_pool.snapshot().peak_charged_bytes;
    eprintln!(
        "sizing: peak={peak} above_baseline={} credits={credits} elapsed={elapsed:?} slots={}",
        peak - baseline,
        engine.publish.plan.slots.len()
    );
    assert!(
        peak <= COLLECTED_GRAPH_POOL_BYTES * 3 / 4,
        "peak graph charge {peak} exceeds 75% of the graph pool"
    );
    // R-40: normal stop time is a declared, measured, disclosed number,
    // not a hard gate. This line reports the model; only a release-build
    // live stop over the 60 s normal-stop figure makes the speed-up
    // required.
    let modeled_s = credits as f64 * 50_000.0 / 1_000_000_000.0;
    let elapsed_s = elapsed.as_secs_f64();
    eprintln!(
        "SIZING_TIME credits={credits} modeled_s={modeled_s:.3} elapsed_s={elapsed_s:.3} model_limit_s=15"
    );
    // Exact release: the installed backing and every retired-file handoff
    // are Engine-owned live graph state; dropping both returns the pool to
    // its baseline (§1.6 Done chains each handoff with a live lease, so
    // the backing alone cannot release).
    drop(engine.graph.graph_backing.take());
    drop(engine.graph.retired_files.take());
    assert_eq!(
        engine.graph.collected_test_pool.snapshot().charged_bytes,
        baseline,
        "the graphs release to baseline"
    );
}

#[test]
fn collected_graph_charge_covers_requested_heap() {
    // Positive control: the tightened bounds still cover the real heap a
    // graph allocates. 32 views / 64 endpoints retire in one graph; the
    // heap probe tracks this thread's allocations across the same run the
    // pool peak charges.
    const VIEWS: u32 = 32;
    let shared_file = tempfile::NamedTempFile::new().expect("a shared pin file");
    std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 8192]).expect("pin bytes");
    let shared_path = shared_file.path().to_path_buf();
    let shared_path_text = shared_path.to_str().expect("a utf-8 pin path").to_string();
    let keys: Vec<ObjectKey> = (0..VIEWS)
        .map(|index| ObjectKey {
            device: Device {
                major: 8,
                minor: u64::from(index),
            },
            inode: 1000 + u64::from(index),
        })
        .collect();
    let mut pins = PinnedObjects::empty();
    for (index, key) in keys.iter().enumerate() {
        let absorbed = pins.absorb(overlay_real_scan_pin(
            &shared_path,
            Some(*key),
            index as u64,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ));
        assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        record_scan_ownership(
            &mut pins,
            ProcessViewId::for_test(index as u32),
            *key,
            &shared_path_text,
        );
    }
    overlay_reback(
        &mut pins,
        &std::sync::Arc::new(std::fs::File::open(&shared_path).expect("the shared pin file")),
    );
    let scanned: Vec<ScannedModule> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut module = overlay_module(*key);
            module.view = ProcessViewId::for_test(index as u32);
            module.path.clone_from(&shared_path_text);
            module.exports = (0..16)
                .map(|slot| format!("export-{index}-{slot}"))
                .collect();
            module.tables[0].entries[0]
                .object_path
                .clone_from(&shared_path_text);
            module.tables[0].entries[0].file_offset = 0x1000;
            let mut second = module.tables[0].clone();
            second.address += 0x1000;
            second.entries[0].file_offset = 0x1800;
            module.tables.push(second);
            module
        })
        .collect();
    let (reconciled, _collapsed, lost) = reconcile_scanned_modules(&scanned, &mut pins);
    assert!(lost.is_empty(), "every twin row must reconcile");
    assert_eq!(reconciled.len(), VIEWS as usize);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned = pins;
    engine.publish.modules = reconciled;
    engine.publish.plan = plan::build_from_sources_for_policy(
        &engine.publish.modules,
        &[],
        &engine.publish.pinned,
        plan::AdmissionPolicy::Inventory(
            crate::capacity::inventory_endpoint_budget(Some(64)).unwrap(),
        ),
    );
    assert_eq!(engine.publish.plan.slots.len(), 64);
    engine.bind_plan_module_ids_for_test();
    insert_sizing_selection_rows(&mut engine, VIEWS);
    engine.view_table.ids.set_next(VIEWS);
    let mut session = ScriptedSession::default();
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    engine
        .graph.collected_test_pool
        .reference_set_limit(COLLECTED_GRAPH_POOL_BYTES);
    let baseline = engine.graph.collected_test_pool.snapshot().charged_bytes;
    engine
        .retire.pending_retirements
        .extend((0..VIEWS).map(ProcessViewId::for_test));
    // The drive waits on the async worker close instead of racing it
    // with a fixed count; every assertion below is unchanged.
    let (_, heap) = crate::test_alloc::requested_peak_during(|| {
        drive_graph_until(&mut engine, &mut session, |_, _, outcome| !outcome.pending);
    });
    assert!(engine.retire.pending_retirements.is_empty());
    assert_eq!(engine.graph.collected_graphs_created, 1);
    assert!(engine.collected_graph_refused().is_none());
    assert_eq!(engine.graph.collected_graph_reclaim_forgotten, 0);
    assert!(!heap.incomplete, "the heap probe stayed complete");
    assert_eq!(heap.failed_requests, 0);
    assert!(
        heap.peak_bytes >= 64 * 1024,
        "the probe saw a real graph heap ({} bytes)",
        heap.peak_bytes
    );
    let charged_peak = engine.graph.collected_test_pool.snapshot().peak_charged_bytes;
    eprintln!(
        "heap-cover: pool_peak_above_baseline={} heap_peak={} heap_blocks={}",
        charged_peak - baseline,
        heap.peak_bytes,
        heap.live_blocks
    );
    assert!(
        charged_peak - baseline >= heap.peak_bytes,
        "pool charge {} covers the requested heap {}",
        charged_peak - baseline,
        heap.peak_bytes
    );
}

#[test]
fn terminal_rebind_authority_credit_stays_bounded_over_many_live_views() {
    // 65 live views plus 3 carried rows ride one terminal graph that
    // retires a single view: every credit visits at most one stride of
    // authority items, and Install keeps every surviving live view's
    // exact claims while the carried views own nothing.
    const VIEWS: u32 = 65;
    const CARRIED: u32 = 3;
    const RETIRED: u32 = 64;
    const CARRIED_BASE: u32 = 1000;
    let shared_file = tempfile::NamedTempFile::new().expect("a shared pin file");
    std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 8192]).expect("pin bytes");
    let shared_path = shared_file.path().to_path_buf();
    let shared_path_text = shared_path.to_str().expect("a utf-8 pin path").to_string();
    let keys: Vec<ObjectKey> = (0..VIEWS + CARRIED)
        .map(|index| ObjectKey {
            device: Device {
                major: 8,
                minor: u64::from(index),
            },
            inode: 1000 + u64::from(index),
        })
        .collect();
    let mut pins = PinnedObjects::empty();
    for (index, key) in keys.iter().enumerate() {
        let absorbed = pins.absorb(overlay_real_scan_pin(
            &shared_path,
            Some(*key),
            index as u64,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ));
        assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        if index < VIEWS as usize {
            record_scan_ownership(
                &mut pins,
                ProcessViewId::for_test(index as u32),
                *key,
                &shared_path_text,
            );
        }
    }
    overlay_reback(
        &mut pins,
        &std::sync::Arc::new(std::fs::File::open(&shared_path).expect("the shared pin file")),
    );
    let scanned: Vec<ScannedModule> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let view = if index < VIEWS as usize {
                ProcessViewId::for_test(index as u32)
            } else {
                ProcessViewId::for_test(CARRIED_BASE + index as u32 - VIEWS)
            };
            let mut module = overlay_module(*key);
            module.view = view;
            module.path.clone_from(&shared_path_text);
            module.exports = (0..16)
                .map(|slot| format!("export-{index}-{slot}"))
                .collect();
            module.tables[0].entries[0]
                .object_path
                .clone_from(&shared_path_text);
            module.tables[0].entries[0].file_offset = 0x1000;
            let mut second = module.tables[0].clone();
            second.address += 0x1000;
            second.entries[0].file_offset = 0x1800;
            module.tables.push(second);
            module
        })
        .collect();
    let (reconciled, _collapsed, lost) = reconcile_scanned_modules(&scanned, &mut pins);
    assert!(lost.is_empty(), "every twin row must reconcile");
    assert_eq!(reconciled.len(), (VIEWS + CARRIED) as usize);
    // The pre-existing ownership layer is the scan layer only: the
    // installed claims below are then exactly one fresh grant over it,
    // and the carried views hold no entry at all.
    pins.reset_derived_claims();
    pins.reset_scan_pin_claims();
    for carried in 0..CARRIED {
        pins.drop_view_claims(ProcessViewId::for_test(CARRIED_BASE + carried));
    }
    for carried in 0..CARRIED {
        assert!(
            pins.view_claims(ProcessViewId::for_test(CARRIED_BASE + carried))
                .is_none(),
            "the fixture starts with carried view {} claimless",
            CARRIED_BASE + carried
        );
    }
    let mut scan_pins: BTreeMap<ProcessViewId, Vec<PinnedObjectId>> = BTreeMap::new();
    for index in 0..VIEWS {
        let view = ProcessViewId::for_test(index);
        scan_pins.insert(
            view,
            pins.view_claims(view)
                .expect("every live view keeps its scan pin")
                .pins
                .clone(),
        );
    }
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned = pins;
    engine.publish.modules = reconciled;
    engine.publish.plan = plan::build_from_sources_for_policy(
        &engine.publish.modules,
        &[],
        &engine.publish.pinned,
        plan::AdmissionPolicy::Inventory(
            crate::capacity::inventory_endpoint_budget(Some(2 * u64::from(VIEWS + CARRIED)))
                .unwrap(),
        ),
    );
    assert_eq!(engine.publish.plan.slots.len(), 2 * (VIEWS + CARRIED) as usize);
    engine.bind_plan_module_ids_for_test();
    for index in 0..VIEWS {
        engine.view_table.views.push(
            ProcessView::open(ProcessViewId::for_test(index), std::process::id())
                .expect("every live view opens"),
        );
    }
    insert_sizing_selection_rows(&mut engine, VIEWS);
    engine.view_table.ids.set_next(VIEWS);
    let mut session = ScriptedSession::default();
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    engine
        .graph.collected_test_pool
        .reference_set_limit(COLLECTED_GRAPH_POOL_BYTES);
    engine.retire.pending_retirements.insert(ProcessViewId::for_test(RETIRED));
    // One credit at a time with the authority counter reset between
    // credits: no single credit may visit more than one stride.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut credits = 0u64;
    let mut saw_auth = false;
    let mut saw_rebind = false;
    let mut checked_sealed = false;
    loop {
        let phase_before = engine.graph.collected_graph.as_ref().map(|graph| graph.phase);
        engine.graph.graph_authority_visits = 0;
        let outcome = engine
            .service_collected_finish_records(&mut session, Vec::new(), 0, 1)
            .unwrap();
        credits += 1;
        assert!(
            engine.graph.graph_authority_visits <= GRAPH_STRIDE,
            "one graph credit visits at most one stride of authority items \
             (credit {credits}: {} visits)",
            engine.graph.graph_authority_visits
        );
        if phase_before == Some(GraphPhase::Rebind) {
            assert_eq!(
                engine.graph.graph_authority_visits, 0,
                "rebind credits reuse the sealed set with no scan (credit {credits})"
            );
        }
        if let Some(graph) = engine.graph.collected_graph.as_ref() {
            saw_auth |= graph.phase == GraphPhase::RebindAuth;
            saw_rebind |= graph.phase == GraphPhase::Rebind;
            if !checked_sealed && graph.phase == GraphPhase::Rebind {
                checked_sealed = true;
                let Some(ClaimAuthority::Views(sealed)) = graph.rebind_authority.as_ref() else {
                    panic!("the first rebind credit carries the sealed authority");
                };
                assert!(
                    !sealed.contains(&ProcessViewId::for_test(RETIRED)),
                    "the still-listed retiring view is absent from the sealed authority"
                );
                let expected: BTreeSet<ProcessViewId> = (0..VIEWS)
                    .filter(|index| *index != RETIRED)
                    .map(ProcessViewId::for_test)
                    .collect();
                assert_eq!(
                    *sealed, expected,
                    "the sealed authority is exactly the 64 survivors"
                );
            }
        }
        if !outcome.pending {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the graph did not settle within 60 s ({credits} credits)"
        );
        let worker_settling = engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::NativePoll || graph.native_cancel_owed);
        if worker_settling {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    assert!(
        saw_auth,
        "the drive built the sealed authority before rebinding"
    );
    assert!(saw_rebind, "the drive ran terminal rebind credits");
    assert!(
        checked_sealed,
        "the drive checked the sealed authority on a rebind credit"
    );
    assert!(engine.retire.pending_retirements.is_empty());
    assert_eq!(engine.graph.collected_graphs_created, 1);
    assert!(engine.collected_graph_refused().is_none());
    for index in 0..VIEWS {
        if index == RETIRED {
            continue;
        }
        let view = ProcessViewId::for_test(index);
        let module = engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == view)
            .unwrap_or_else(|| panic!("the live row still binds: {view:?}"));
        let claims = engine
            .publish.pinned
            .view_claims(view)
            .unwrap_or_else(|| panic!("the live view installed its claims: {view:?}"));
        assert_eq!(
            claims.tables,
            vec![module.object; module.scanned.tables.len()],
            "the live view's installed tables name its object: {view:?}"
        );
        let expected_targets: Vec<(PinnedObjectId, u64)> = module
            .scanned
            .tables
            .iter()
            .zip(&module.entry_objects)
            .flat_map(|(table, ids)| {
                table
                    .entries
                    .iter()
                    .zip(ids)
                    .map(|(entry, id)| (*id, entry.file_offset))
            })
            .collect();
        assert_eq!(
            claims.targets, expected_targets,
            "the live view's installed targets are its bound entries: {view:?}"
        );
        let mut expected_pins = scan_pins.get(&view).cloned().unwrap_or_default();
        expected_pins.push(module.object);
        expected_pins.extend(module.entry_objects.iter().flatten().copied());
        assert_eq!(
            claims.pins, expected_pins,
            "the live view's installed pins are its scan pin plus its grant: {view:?}"
        );
    }
    for carried in 0..CARRIED {
        let view = ProcessViewId::for_test(CARRIED_BASE + carried);
        assert!(
            engine.publish.pinned.view_claims(view).is_none(),
            "the carried view owns no installed claims: {view:?}"
        );
        let module = engine
            .publish.modules
            .iter()
            .find(|module| module.scanned.view == view)
            .unwrap_or_else(|| panic!("the carried row still binds: {view:?}"));
        assert!(
            engine.publish.pinned.summary(module.object).is_some(),
            "the carried pin stays resolvable: {view:?}"
        );
        assert!(
            engine
                .publish.plan
                .slots
                .iter()
                .any(|slot| engine.publish.plan.is_active(slot.index) && slot.object == module.object),
            "the carried slot stays attached: {view:?}"
        );
    }
    assert!(
        engine
            .publish.modules
            .iter()
            .all(|module| module.scanned.view != ProcessViewId::for_test(RETIRED)),
        "the retired row leaves the installed modules"
    );
    assert!(
        engine.publish.pinned.view_claims(ProcessViewId::for_test(RETIRED)).is_none(),
        "the retired view owns no installed claims"
    );
}

#[test]
fn collected_graph_installed_facts_stay_charged_while_canonical() {
    // The installed Facts maps stay charged while their backing is
    // canonical: graph 1's live-map leases survive its Done, move to the
    // retired handoff when graph 2 installs, and release at its reclaim.
    const VIEWS: u32 = 32;
    let shared_file = tempfile::NamedTempFile::new().expect("a shared pin file");
    std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 8192]).expect("pin bytes");
    let shared_path = shared_file.path().to_path_buf();
    let shared_path_text = shared_path.to_str().expect("a utf-8 pin path").to_string();
    let keys: Vec<ObjectKey> = (0..VIEWS)
        .map(|index| ObjectKey {
            device: Device {
                major: 8,
                minor: u64::from(index),
            },
            inode: 1000 + u64::from(index),
        })
        .collect();
    let mut pins = PinnedObjects::empty();
    for (index, key) in keys.iter().enumerate() {
        let absorbed = pins.absorb(overlay_real_scan_pin(
            &shared_path,
            Some(*key),
            index as u64,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ));
        assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        record_scan_ownership(
            &mut pins,
            ProcessViewId::for_test(index as u32),
            *key,
            &shared_path_text,
        );
    }
    overlay_reback(
        &mut pins,
        &std::sync::Arc::new(std::fs::File::open(&shared_path).expect("the shared pin file")),
    );
    let scanned: Vec<ScannedModule> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let mut module = overlay_module(*key);
            module.view = ProcessViewId::for_test(index as u32);
            module.path.clone_from(&shared_path_text);
            module.exports = (0..16)
                .map(|slot| format!("export-{index}-{slot}"))
                .collect();
            module.tables[0].entries[0]
                .object_path
                .clone_from(&shared_path_text);
            module.tables[0].entries[0].file_offset = 0x1000;
            let mut second = module.tables[0].clone();
            second.address += 0x1000;
            second.entries[0].file_offset = 0x1800;
            module.tables.push(second);
            module
        })
        .collect();
    let (reconciled, _collapsed, lost) = reconcile_scanned_modules(&scanned, &mut pins);
    assert!(lost.is_empty(), "every twin row must reconcile");
    assert_eq!(reconciled.len(), VIEWS as usize);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned = pins;
    engine.publish.modules = reconciled;
    engine.publish.plan = plan::build_from_sources_for_policy(
        &engine.publish.modules,
        &[],
        &engine.publish.pinned,
        plan::AdmissionPolicy::Inventory(
            crate::capacity::inventory_endpoint_budget(Some(64)).unwrap(),
        ),
    );
    assert_eq!(engine.publish.plan.slots.len(), 64);
    engine.bind_plan_module_ids_for_test();
    insert_sizing_selection_rows(&mut engine, VIEWS);
    engine.view_table.ids.set_next(VIEWS);
    let mut session = ScriptedSession::default();
    let (_entered, _returned) = attach_nonblocking_native_carrier(&engine, &mut session);
    engine
        .graph.collected_test_pool
        .reference_set_limit(COLLECTED_GRAPH_POOL_BYTES);
    let baseline = engine.graph.collected_test_pool.snapshot().charged_bytes;
    // Graph 1 retires the first half.
    engine
        .retire.pending_retirements
        .extend((0..16u32).map(ProcessViewId::for_test));
    // The five graph-private index leases (one per split Facts row:
    // ObjectSkips, Corroboration, Fallbacks, Claims, Tables; Lowering
    // is all-live) stay graph-local through Install into Reclaim,
    // while the six live leases moved to the backing at Install step 4.
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Reclaim)
    });
    let graph = engine.graph.collected_graph.as_ref().expect("graph 1 boxed");
    assert_eq!(
        graph.facts.storage.len(),
        5,
        "graph 1 holds its private index leases into Reclaim"
    );
    assert!(
        graph.facts.live_storage.is_empty(),
        "graph 1 moved its live leases to the backing at Install"
    );
    drive_graph_until(&mut engine, &mut session, |_, _, outcome| !outcome.pending);
    assert!(engine.retire.pending_retirements.is_empty());
    assert!(
        engine.graph.collected_graph.is_none(),
        "graph 1 drops at Done, releasing its private leases"
    );
    assert_eq!(engine.graph.collected_graphs_created, 1);
    assert!(engine.collected_graph_refused().is_none());
    assert_eq!(engine.graph.collected_graph_reclaim_forgotten, 0);
    // Six live-map leases (one per Facts row) stay with the installed
    // backing past graph 1's Done.
    let backing = engine.graph.graph_backing.as_ref().expect("graph 1 installed");
    assert_eq!(
        backing.facts.len(),
        6,
        "the installed backing holds the live-map leases"
    );
    // Graph 2 retires the second half; at its reclaim the graph-1 backing
    // (with its facts leases) sits in the retired handoff.
    engine
        .retire.pending_retirements
        .extend((16..32u32).map(ProcessViewId::for_test));
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Reclaim)
    });
    let graph = engine.graph.collected_graph.as_ref().expect("graph 2 boxed");
    assert_eq!(
        graph
            .retired_backing
            .as_ref()
            .expect("graph 1 handed off at install")
            .facts
            .len(),
        6,
        "graph 2's install moves graph 1's facts leases to the handoff"
    );
    assert_eq!(
        graph.facts.storage.len(),
        5,
        "graph 2 holds its private index leases into Reclaim"
    );
    assert!(
        graph.facts.live_storage.is_empty(),
        "graph 2 moved its live leases to the backing at Install"
    );
    // The private hold lasts through the Reclaim drain (the index sets
    // stride off across steps 9-17); it releases with the graph at Done.
    drive_graph_until(&mut engine, &mut session, |engine, _, _| {
        engine
            .graph.collected_graph
            .as_ref()
            .is_some_and(|graph| graph.phase == GraphPhase::Reclaim && graph.reclaim_step >= 17)
    });
    let graph = engine.graph.collected_graph.as_ref().expect("graph 2 boxed");
    assert_eq!(
        graph.facts.storage.len(),
        5,
        "graph 2 holds its private index leases through its Reclaim drain"
    );
    drive_graph_until(&mut engine, &mut session, |_, _, outcome| !outcome.pending);
    assert!(
        engine.graph.collected_graph.is_none(),
        "graph 2 drops at Done, releasing its private leases"
    );
    assert_eq!(engine.graph.collected_graphs_created, 2);
    assert!(engine.collected_graph_refused().is_none());
    assert_eq!(engine.graph.collected_graph_reclaim_forgotten, 0);
    // The pool holds graph 2's installed facts leases: dropping them
    // shrinks the charge.
    let held = engine.graph.collected_test_pool.snapshot().charged_bytes;
    assert!(held > baseline);
    let live = std::mem::take(
        &mut engine
            .graph.graph_backing
            .as_mut()
            .expect("graph 2 installed")
            .facts,
    );
    assert_eq!(live.len(), 6);
    drop(live);
    assert!(
        engine.graph.collected_test_pool.snapshot().charged_bytes < held,
        "the installed facts leases stay charged while canonical"
    );
    // The handoff's reclaim released graph 1's facts leases: dropping the
    // remaining live backing returns the pool to baseline.
    drop(engine.graph.graph_backing.take());
    drop(engine.graph.retired_files.take());
    assert_eq!(
        engine.graph.collected_test_pool.snapshot().charged_bytes,
        baseline,
        "both graphs release to baseline"
    );
}

/// T5 helper: reuse the same settled (exe, libc) pair as the accepted-provider
/// factory, rather than racing a fresh unguarded libc snapshot.
fn facts_provider_pair(view: &ProcessView) -> Vec<ScannedModule> {
    snapshot_two_provider_modules(view)
}

/// T5 helper: two accepted providers on one live view (slots 0 and 1).
/// The second provider is what pair 1 rejects while the first survives.
fn facts_two_provider_engine() -> (SystemScopeChildGuard, Engine, Vec<ScannedModule>) {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let guard = SystemScopeChildGuard::new(child.into_inner());
    engine.inputs.scope = Scope::System;
    let modules = facts_provider_pair(&engine.view_table.views[0]);
    let candidate = peer_candidate(&mut engine, &modules);
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(outcome.accepted(), "the peer provider is accepted whole");
    assert_eq!(engine.publish.plan.slots.len(), 2);
    (guard, engine, modules)
}

/// T5 helper: admit the injected selection rows into the plan before Q,
/// so the replay's re-admission is the idempotent fixpoint it is in
/// production (claims are always older than the last tick there).
fn facts_admit_selection_rows(engine: &mut Engine) {
    let pins = engine.publish.pinned.clone();
    let raw = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = engine.live_candidate(pins, raw, Vec::new()).unwrap();
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    assert!(outcome.accepted(), "the selection rows admit cleanly");
}

/// T5 helper: the collected native carrier bundle returned by
/// [`facts_attach_collected_carrier`].
type FactsCollectedCarrier = (
    ScriptedSession,
    std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Receiver<()>,
);
