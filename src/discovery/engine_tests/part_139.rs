

/// Withdrawing an owed scan's absence rows: only the verified-absence
/// rows for modules the retry revisits (zero tables, hook exports) are
/// removed, matched exactly on subject and marker. Rows for decoded or
/// exportless modules, sibling subjects, non-marker reasons, and rows
/// from other scans (outside the passed tail) all ride.
#[test]
fn owed_table_gap_retracts_only_its_own_absence_rows() {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let table = || ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: key,
            object_path: "/opt/p.so".into(),
            file_offset: 0x1000,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    let module = |path: &str, tables: Vec<ScannedTable>, exports: Vec<String>| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view: ProcessViewId::for_test(9),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: path.into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports,
        tables,
        interfaces: vec![],
    };
    let row = |subject: &str| Skipped {
        subject: subject.into(),
        reason: crate::discovery::scan::no_table_found_reason(subject, false),
    };
    let modules = vec![
        module("/opt/p.so", vec![], vec!["C_GetFunctionList".to_string()]),
        module(
            "/opt/q.so",
            vec![table()],
            vec!["C_GetFunctionList".to_string()],
        ),
    ];
    let mut tail = vec![
        row("/opt/p.so"),
        row("/opt/q.so"),
        Skipped {
            subject: "/opt/p.so".into(),
            reason: "a mapping stopped short while it was being read".into(),
        },
        row("/opt/other.so"),
    ];
    Engine::retract_owed_table_gap_rows(&mut tail, &modules);
    assert_eq!(
        tail,
        vec![
            row("/opt/q.so"),
            Skipped {
                subject: "/opt/p.so".into(),
                reason: "a mapping stopped short while it was being read".into(),
            },
            row("/opt/other.so"),
        ],
        "only the owed module's own absence row withdraws"
    );
}

/// A table gap owes a bounded rescan even when the scan completed
/// with modules found; past the shared bound the partial result stands.
/// The older incomplete ground is unchanged beside it.
#[test]
fn table_gap_owes_a_bounded_rescan() {
    assert_eq!(
        OWNED_INCOMPLETE_SCAN_RETRIES, 3,
        "the table gap shares the existing bound; the bound itself never rises for it"
    );
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        assert!(
            engine.owe_incomplete_owned_rescan(view, true, true, true, false),
            "tick {tick}: a complete scan with a table gap still owes its rescan"
        );
    }
    engine.tick.inventory_tick_serial = u64::from(OWNED_INCOMPLETE_SCAN_RETRIES);
    assert!(
        !engine.owe_incomplete_owned_rescan(view, true, true, true, false),
        "past the shared bound the partial result stands"
    );
    let fresh = ProcessViewId::for_test(10);
    assert!(
        !engine.owe_incomplete_owned_rescan(fresh, true, true, false, false),
        "without the gap a complete scan with modules owes nothing"
    );
    assert!(
        engine.owe_incomplete_owned_rescan(fresh, false, false, false, false),
        "the older incomplete ground still owes"
    );
}

/// A row about an unread table waits for the owed rescan. Only a scan that
/// sees the file again settles it: when the process ends first, runs another
/// program or drops the file, the row is filed, and so it is at the end of the
/// capture. A table of the same file in another process does not unmake it.
#[test]
fn a_waiting_table_gap_is_named_unless_the_file_was_read_again() {
    let gap = |path: &str| Skipped {
        subject: path.into(),
        reason: unfinished_tables_reason(),
    };
    let open = half_loaded_children::module_without_tables("/opt/p.so");
    let other = half_loaded_children::module_without_tables("/opt/q.so");
    let read = half_loaded_children::module_with_a_table("/opt/p.so");
    let none: &[ScannedModule] = &[];
    // (what comes first, the rescan if any, whether it was complete, rows)
    let cases: [(&str, Option<&[ScannedModule]>, bool, usize); 9] = [
        ("exit", None, false, 1),
        ("capture end", None, false, 1),
        ("exec", None, false, 1),
        ("dropped newcomer", None, false, 0),
        ("exit", Some(none), false, 1),
        ("exit", Some(std::slice::from_ref(&other)), false, 1),
        ("the file is gone", Some(none), true, 1),
        ("the file was read", Some(std::slice::from_ref(&read)), true, 0),
        ("a record's scan read it", None, true, 0),
    ];
    for (first, rescan, complete, rows) in cases {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(false);
        engine.inputs.scope = Scope::System;
        let view = ProcessViewId::for_test(9);
        let mut own = vec![gap("/opt/p.so")];
        assert!(engine.owe_table_rescan(
            view,
            std::slice::from_ref(&open),
            false,
            &mut own,
            0
        ));
        assert!(own.is_empty(), "it waits");
        if let Some(modules) = rescan {
            engine.owe_table_rescan(view, modules, complete, &mut own, 0);
        }
        match first {
            "capture end" => engine.file_owed_table_gaps(),
            "exec" => engine.file_table_gaps_before(view, u64::MAX),
            "dropped newcomer" => {
                let living = ProcessView::open(view, std::process::id()).unwrap();
                engine.release_unadmitted_views(vec![(living, vec![], PinnedObjects::empty())]);
            }
            "a record's scan read it" => {
                let living = ProcessView::open(view, std::process::id()).unwrap();
                engine.note_scan_observed(
                    view,
                    living.view_admission(),
                    std::slice::from_ref(&read),
                );
            }
            _ => {}
        }
        engine.release_view_id(view);
        let filed: Vec<_> = (own.iter().chain(&engine.publish.counters.object_skips))
            .filter(|row| names_unknown_tables(&row.reason))
            .collect();
        assert_eq!(filed.len(), rows, "{first}, {complete}: {filed:?}");
        for row in filed {
            assert_eq!(row.subject, "/opt/p.so");
            assert_eq!(row.reason, unread_tables_reason());
            assert!(!row.reason.contains(NO_TABLE_FOUND_MARKER));
        }
    }
    // An exec that is reported late: the scan saw the new program already.
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    let mut own = vec![gap("/opt/p.so")];
    assert!(engine.owe_table_rescan(view, std::slice::from_ref(&open), false, &mut own, 0));
    engine.file_table_gaps_before(view, 1);
    assert!(engine.publish.counters.object_skips.is_empty());
    engine.file_table_gaps_before(view, u64::MAX);
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    // Past the last rescan the scan's own row stays, once.
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let mut own = Vec::new();
    for tick in 0..=u64::from(UNFINISHED_TABLES_RETRIES) {
        engine.tick.inventory_tick_serial = tick;
        own = vec![gap("/opt/p.so")];
        engine.owe_table_rescan(
            ProcessViewId::for_test(9),
            std::slice::from_ref(&open),
            false,
            &mut own,
            0,
        );
    }
    assert_eq!(own, [gap("/opt/p.so")]);
    engine.release_view_id(ProcessViewId::for_test(9));
    assert!(engine.publish.counters.object_skips.is_empty());
}

/// Hooks are per file. When another process brought them before this one was
/// scanned, its calls are counted, and the row must not stay. When they came
/// later, or not all tables of the file are known, calls may be missing.
#[test]
fn a_waiting_table_gap_goes_only_when_the_file_was_hooked_before() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let open = half_loaded_children::module_without_tables("/opt/p.so");
    let file = tempfile::NamedTempFile::new().unwrap();
    let pins = real_scan_pin(file.path(), Some(open.key), 1, "sha-p");
    let object = pins.pinned().next().unwrap().id;
    for (before, whole) in [(true, true), (false, true), (true, false)] {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
        let mut known = half_loaded_children::module_with_a_table("/opt/p.so");
        known.view = ProcessViewId::for_test(3);
        known.tables_scan_finished = whole;
        let hook = |engine: &mut Engine| {
            engine.publish.pinned = pins.clone();
            engine.publish.modules = vec![ReconciledModule {
                object,
                exports: Default::default(),
                getter_present: false,
                witness_fault: false,
                entry_objects: vec![vec![]],
                forward_verified: vec![vec![]],
                scanned: known.clone(),
            }];
        };
        if before {
            hook(&mut engine);
        }
        for tick in 0..2 {
            engine.tick.inventory_tick_serial = tick;
            let mut own = vec![Skipped {
                subject: "/opt/p.so".into(),
                reason: unfinished_tables_reason(),
            }];
            let open = std::slice::from_ref(&open);
            assert!(engine.owe_table_rescan(ProcessViewId::for_test(9), open, false, &mut own, 0));
            hook(&mut engine);
        }
        engine.release_view_id(ProcessViewId::for_test(9));
        let rows = &engine.publish.counters.object_skips;
        let reason = match before && whole {
            true => unfinished_tables_reason(),
            false => unread_tables_reason(),
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].reason, reason, "before {before}, whole {whole}");
    }
}

/// A file refused for its relocations is refused every time.
#[test]
fn a_refused_file_owes_no_rescan() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let refused = Skipped {
        subject: "/opt/p.so".into(),
        reason: refused_tables_reason(),
    };
    let module = half_loaded_children::module_without_tables("/opt/p.so");
    let mut own = vec![refused.clone()];
    assert!(!engine.owe_table_rescan(ProcessViewId::for_test(9), &[module], true, &mut own, 0));
    assert_eq!(own, [refused]);
}

/// The program loader ends its work in every scope alike, so a table it has
/// not finished is read again also where the capture owns no process, for a
/// bounded number of ticks.
#[test]
fn an_unfinished_table_is_read_again_in_every_scope() {
    for owned in [true, false] {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(owned);
        if !owned {
            engine.inputs.scope = Scope::System;
        }
        let view = ProcessViewId::for_test(9);
        let owed = (0..100u64)
            .take_while(|tick| {
                engine.tick.inventory_tick_serial = *tick;
                engine.owe_incomplete_owned_rescan(view, false, true, true, true)
            })
            .count();
        assert_eq!(owed, UNFINISHED_TABLES_RETRIES as usize);
        engine.owe_incomplete_owned_rescan(view, true, true, false, false);
        assert!(
            engine.owe_incomplete_owned_rescan(view, false, true, true, true),
            "a finished scan starts the count again"
        );
    }
}

/// A complete table-gap scan of a retained view that an earlier tick
/// already saw empty still owes its rescan on the next pass: a new
/// module can map the provider in the same image, so proven emptiness
/// never skips the bounded gap retry. Driven through the production
/// retained-view scan path (`scan_inventory_views`, the caller that
/// hands the rescan decision its mapping evidence) against a real
/// provider that exports its getters but publishes no table.
#[test]
fn proven_empty_table_gap_still_owes_its_next_rescan() {
    let (fixture, view, scanned, _pins) = loaded_seed_provider_with_seed_table(false, false);
    let pid = view.pid();
    let id = view.id();
    let provider = scanned.path.clone();
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(false);
    engine.owned_run.owned_run_pid = Some(pid);
    engine.view_table.views.push(view);
    for tick in 0..=OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        let (scans, failed, deferred, skipped) =
            engine.scan_inventory_views(&BTreeSet::from([id]), "table gap rescan", &mut || Some(0));
        assert_eq!(
            scans.len(),
            1,
            "tick {tick}: the retained view scanned: {failed:?}"
        );
        let (_, modules, _) = &scans[0];
        let gap = modules
            .iter()
            .find(|module| module.path == provider)
            .unwrap_or_else(|| panic!("tick {tick}: the provider scanned: {modules:?}"));
        assert!(
            gap.tables.is_empty() && !gap.exports.is_empty(),
            "tick {tick}: the gap is real: no decoded table for a hook-bearing module"
        );
        assert!(
            skipped
                .iter()
                .all(|skip| !crate::discovery::scan::scan_skip_truncates(&skip.reason)),
            "tick {tick}: the gap scan is complete: {skipped:?}"
        );
        assert!(
            engine.owned_watch.owned_table_gap_scans.contains_key(&id),
            "tick {tick}: the scan took the table-gap ground"
        );
        assert_eq!(
            deferred.contains(&pid),
            tick < OWNED_INCOMPLETE_SCAN_RETRIES,
            "tick {tick}: a repeat sight of the same empty decode still owes its rescan \
             through the bound"
        );
    }
    drop(fixture);
}

/// Table-gap rescans never spend the incomplete-scan budget: three
/// ticks of gap retries leave a later incomplete scan (a racing
/// newcomer mapping its provider mid-scan) its own prompt retry.
/// v0.7.1 removed the counter on every complete scan, so a later
/// incomplete scan always got a fresh bound.
#[test]
fn table_gap_retries_leave_the_incomplete_scan_budget_untouched() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        assert!(
            engine.owe_incomplete_owned_rescan(view, true, true, true, false),
            "tick {tick}: the gap retry is owed"
        );
    }
    engine.tick.inventory_tick_serial = u64::from(OWNED_INCOMPLETE_SCAN_RETRIES);
    assert!(
        engine.owe_incomplete_owned_rescan(view, false, false, false, false),
        "after exhausting the gap retries an incomplete scan still owes its own retry"
    );
}

/// The reverse: incomplete-scan retries never spend the table-gap
/// budget. Three ticks of incomplete rescans leave a later complete
/// scan with an unproven empty decode its own bounded gap rescan.
#[test]
fn incomplete_scan_retries_leave_the_table_gap_budget_untouched() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        assert!(
            engine.owe_incomplete_owned_rescan(view, false, false, false, false),
            "tick {tick}: the incomplete retry is owed"
        );
    }
    engine.tick.inventory_tick_serial = u64::from(OWNED_INCOMPLETE_SCAN_RETRIES);
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true, false),
        "after exhausting the incomplete retries a table gap still owes its own rescan"
    );
}

/// A gap episode forgets the incomplete count: after exhausting the
/// incomplete budget, one gap-only scan resets it, so the next
/// incomplete scan owes a fresh retry instead of a fourth spent one.
#[test]
fn gap_episode_forgets_the_incomplete_count() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        assert!(
            engine.owe_incomplete_owned_rescan(view, false, false, false, false),
            "tick {tick}: the incomplete retry is owed"
        );
    }
    engine.tick.inventory_tick_serial = u64::from(OWNED_INCOMPLETE_SCAN_RETRIES);
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true, false),
        "the gap-only scan owes its own retry"
    );
    engine.tick.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(view, false, false, false, false),
        "the gap episode forgot the exhausted incomplete count"
    );
    assert_eq!(
        engine
            .owned_watch.owned_incomplete_scans
            .get(&view)
            .map(|entry| entry.0),
        Some(1),
        "the incomplete count restarted: {incomplete:?}",
        incomplete = engine.owned_watch.owned_incomplete_scans.get(&view),
    );
}

/// An incomplete episode forgets the gap count: after exhausting the
/// gap budget, one incomplete-only scan resets it, so the next
/// gap-only scan owes a fresh retry instead of a fourth spent one.
#[test]
fn incomplete_episode_forgets_the_gap_count() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        assert!(
            engine.owe_incomplete_owned_rescan(view, true, true, true, false),
            "tick {tick}: the gap retry is owed"
        );
    }
    engine.tick.inventory_tick_serial = u64::from(OWNED_INCOMPLETE_SCAN_RETRIES);
    assert!(
        engine.owe_incomplete_owned_rescan(view, false, false, false, false),
        "the incomplete-only scan owes its own retry"
    );
    engine.tick.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true, false),
        "the incomplete episode forgot the exhausted gap count"
    );
    assert_eq!(
        engine.owned_watch.owned_table_gap_scans.get(&view).map(|entry| entry.0),
        Some(1),
        "the gap count restarted: {gap:?}",
        gap = engine.owned_watch.owned_table_gap_scans.get(&view),
    );
}

/// A clean scan (complete, modules found, no gap) forgets the gap
/// count: after exhausting the gap budget, one clean scan resets it,
/// so a later gap episode retries from one.
#[test]
fn clean_scan_forgets_the_gap_count() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        assert!(
            engine.owe_incomplete_owned_rescan(view, true, true, true, false),
            "tick {tick}: the gap retry is owed"
        );
    }
    engine.tick.inventory_tick_serial = u64::from(OWNED_INCOMPLETE_SCAN_RETRIES);
    assert!(
        !engine.owe_incomplete_owned_rescan(view, true, true, false, false),
        "a clean scan owes nothing"
    );
    assert!(
        !engine.owned_watch.owned_table_gap_scans.contains_key(&view),
        "the clean scan forgot the gap count"
    );
    engine.tick.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true, false),
        "after the clean scan a new gap episode retries from one"
    );
}

/// Either ground owes through the other's exhausted budget: with the
/// gap budget exhausted, a later incomplete-only scan still owes via
/// the incomplete ground — and symmetrically for a later gap-only
/// scan beside an exhausted incomplete one. Sequential scans, one
/// ground each: production never meets both in one scan (a gap always
/// found its modules).
#[test]
fn either_ground_owes_through_the_other_exhausted_budget() {
    for (first, second) in [
        ((true, true, true), (false, false, false)),
        ((false, false, false), (true, true, true)),
    ] {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
        let view = ProcessViewId::for_test(9);
        for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
            engine.tick.inventory_tick_serial = u64::from(tick);
            assert!(
                engine.owe_incomplete_owned_rescan(view, first.0, first.1, first.2, false),
                "tick {tick}: the first ground is owed"
            );
        }
        engine.tick.inventory_tick_serial = u64::from(OWNED_INCOMPLETE_SCAN_RETRIES);
        assert!(
            engine.owe_incomplete_owned_rescan(view, second.0, second.1, second.2, false),
            "first {first:?}: the fresh ground still owes through the exhausted one"
        );
    }
}

/// A gap retry is one tick: the tick's second gap scan of the same
/// view must not spend a second retry, or the bound buys fewer ticks.
#[test]
fn table_gap_rescans_spend_one_retry_per_tick() {
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let view = ProcessViewId::for_test(9);
    engine.tick.inventory_tick_serial = 0;
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true, false),
        "tick 0 spends retry 1"
    );
    assert!(
        engine.owe_incomplete_owned_rescan(view, true, true, true, false),
        "the same tick's second gap scan still owes retry 1"
    );
    for (tick, owed) in [(1u64, true), (2, true), (3, false)] {
        engine.tick.inventory_tick_serial = tick;
        assert_eq!(
            engine.owe_incomplete_owned_rescan(view, true, true, true, false),
            owed,
            "tick {tick}"
        );
    }
}

/// A released view's gap count never passes to the next view that
/// reuses its ID: releasing forgets both retry counts alike.
#[test]
fn released_view_id_starts_a_fresh_gap_budget() {
    let me = std::process::id();
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    let max_scan_pids = engine.turnover.max_scan_pids;
    INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
    let (new_views, _, _) = engine.admit_inventory_new_views(
        vec![me],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut || Some(0),
    );
    INJECT_SCAN_SKIPS.with(|inject| inject.borrow_mut().clear());
    let (view, _, _) = new_views
        .into_iter()
        .find(|(view, _, _)| view.pid() == me)
        .expect("the admission staged the member");
    let id = view.id();
    engine.view_table.views.push(view);
    for tick in 0..OWNED_INCOMPLETE_SCAN_RETRIES {
        engine.tick.inventory_tick_serial = u64::from(tick);
        assert!(
            engine.owe_incomplete_owned_rescan(id, true, true, true, false),
            "tick {tick}: the gap retry is owed"
        );
    }
    engine.release_view_id(id);
    assert!(
        !engine.owned_watch.owned_table_gap_scans.contains_key(&id),
        "releasing the view forgot its gap count"
    );
    engine.tick.inventory_tick_serial += 1;
    assert!(
        engine.owe_incomplete_owned_rescan(id, true, true, true, false),
        "the reused ID retries from one"
    );
}
