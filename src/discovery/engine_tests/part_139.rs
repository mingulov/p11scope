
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
        view: ProcessViewId(9),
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
    let view = ProcessViewId(9);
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
    let fresh = ProcessViewId(10);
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
        let view = ProcessViewId(9);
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
    let view = ProcessViewId(9);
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
            ProcessViewId(9),
            std::slice::from_ref(&open),
            false,
            &mut own,
            0,
        );
    }
    assert_eq!(own, [gap("/opt/p.so")]);
    engine.release_view_id(ProcessViewId(9));
    assert!(engine.publish.counters.object_skips.is_empty());
}

/// Hooks are per file. When another process brought them before this one was
/// scanned, its calls are counted, and the row must not stay. When they came
/// later, or not all tables of the file are known, calls may be missing.
#[test]
fn a_waiting_table_gap_goes_only_when_the_file_was_hooked_before() {
    let open = half_loaded_children::module_without_tables("/opt/p.so");
    for (before, whole) in [(true, true), (false, true), (true, false)] {
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
        let mut known = half_loaded_children::module_with_a_table("/opt/p.so");
        known.view = ProcessViewId(3);
        known.tables_scan_finished = whole;
        let hook = |engine: &mut Engine| {
            engine.publish.modules = vec![ReconciledModule {
                object: PinnedObjectId(1),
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
            assert!(engine.owe_table_rescan(ProcessViewId(9), open, false, &mut own, 0));
            hook(&mut engine);
        }
        engine.release_view_id(ProcessViewId(9));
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
    assert!(!engine.owe_table_rescan(ProcessViewId(9), &[module], true, &mut own, 0));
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
        let view = ProcessViewId(9);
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
    let view = ProcessViewId(9);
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
    let view = ProcessViewId(9);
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
    let view = ProcessViewId(9);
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
    let view = ProcessViewId(9);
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
    let view = ProcessViewId(9);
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
        let view = ProcessViewId(9);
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
    let view = ProcessViewId(9);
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

/// An owned-run engine holding one reconciled module shaped by the
/// flags, for the table-gap backstop twins (here and at the evidence
/// boundary in `run.rs`). `attempted` stages whether the scan
/// attempted a table decode for the module.
pub(crate) fn table_gap_backstop_engine(
    attempted: bool,
    with_tables: bool,
    with_exports: bool,
    hinted: bool,
    rows: Vec<Skipped>,
) -> (tempfile::TempDir, Engine) {
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let tables = with_tables.then(|| ScannedTable {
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
    });
    let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
    engine.publish.modules = vec![ReconciledModule {
        scanned: ScannedModule {
            table_decode_attempted: attempted,
            key_is_identity: false,
            module_hint: hinted.then(|| PathBuf::from("/opt/p.so")),
            mapped_identity: None,
            view: ProcessViewId(9),
            mount_namespace: crate::process::MountNamespaceId {
                device: 1,
                inode: 2,
            },
            key,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            path: "/opt/p.so".into(),
            tables_scan_finished: true,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: if with_exports {
                vec!["C_GetFunctionList".to_string()]
            } else {
                Vec::new()
            },
            tables: tables.into_iter().collect(),
            interfaces: vec![],
        },
        object: crate::discovery::identity::PinnedObjectId(7),
        entry_objects: vec![],
        forward_verified: vec![],
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    }];
    engine.publish.plan.skipped = rows;
    (_dir, engine)
}

/// Table-gap backstop: a reconciled module whose scan attempted a table
/// decode but decoded zero tables from an object that exports hook entry
/// points, and which carries no verified-absence row, is owed the scan's
/// own no-table row at render. Modules with tables, without exports,
/// already carrying the row, or never decoded at all are untouched; the
/// match is exact on subject and marker, hint-aware, and the row projects
/// to the finite table-unavailable reason.
#[test]
fn table_gap_backstop_names_rowless_empty_decodes() {
    let backstop =
        |attempted: bool, tables: bool, exports: bool, hinted: bool, rows: Vec<Skipped>| {
            let (_dir, engine) =
                table_gap_backstop_engine(attempted, tables, exports, hinted, rows);
            engine.table_gap_backstop_skips()
        };
    let expected = |hinted: bool| Skipped {
        subject: "/opt/p.so".into(),
        reason: crate::discovery::scan::no_table_found_reason("/opt/p.so", hinted),
    };
    let rows = backstop(true, false, true, false, vec![]);
    assert_eq!(
        rows,
        vec![expected(false)],
        "a rowless empty decode is owed exactly the scan's own row"
    );
    assert_eq!(
        render::capture_skipped_out(&rows[0]).reason,
        "function table unavailable in file-backed data",
        "the backstop row projects to the finite table reason"
    );
    assert_eq!(
        backstop(true, false, true, true, vec![]),
        vec![expected(true)],
        "a hinted module is owed the hinted row"
    );
    assert!(
        backstop(true, false, true, false, vec![expected(false)]).is_empty(),
        "an existing row is never duplicated"
    );
    assert!(
        backstop(true, true, true, false, vec![]).is_empty(),
        "decoded tables owe no row"
    );
    assert!(
        backstop(true, false, false, false, vec![]).is_empty(),
        "an exportless module owes no row"
    );
    assert!(
        backstop(false, false, true, false, vec![]).is_empty(),
        "a module that was never decoded is owed no row"
    );
    assert_eq!(
        backstop(
            true,
            false,
            true,
            false,
            vec![Skipped {
                subject: "/opt/other.so".into(),
                reason: crate::discovery::scan::no_table_found_reason("/opt/other.so", false),
            }],
        ),
        vec![expected(false)],
        "a sibling module's row does not cover this module"
    );
    assert_eq!(
        backstop(
            true,
            false,
            true,
            false,
            vec![Skipped {
                subject: "/opt/p.so".into(),
                reason: "a mapping stopped short while it was being read".into(),
            }],
        ),
        vec![expected(false)],
        "a non-marker row for the module does not cover the table gap"
    );
}

/// Table-gap backstop repeats the scan's exclusions: a module whose
/// scan stopped, exhausted its I/O, read short or refused the decode
/// keeps its stop row only — no 'table unavailable' row beside it.
#[test]
fn table_gap_backstop_skips_stopped_or_refused_decodes() {
    let (_dir, mut engine) = table_gap_backstop_engine(true, false, true, false, vec![]);
    engine.publish.modules[0].scanned.tables_decode_stopped = true;
    assert!(
        engine.table_gap_backstop_skips().is_empty(),
        "a stopped or refused decode keeps its stop row only"
    );
}

/// Table-gap backstop still names unproven decodes: a module whose
/// scan finished its decode without tables — held, or carrying a
/// re-prove debt — is owed the backstop row.
#[test]
fn table_gap_backstop_names_unproven_unstopped_decodes() {
    let (_dir, engine) = table_gap_backstop_engine(true, false, true, false, vec![]);
    assert!(
        !engine.publish.modules[0].scanned.tables_decode_stopped,
        "the helper models an unstopped scan"
    );
    assert_eq!(
        engine.table_gap_backstop_skips().len(),
        1,
        "an unproven unstopped decode is owed the backstop row"
    );
}

/// Deferred memory scan end to end over a real child provider with
/// hook exports and no table: the metadata-only scan claims no
/// attempt and renders no gap; the deferred memory scan attempts,
/// finds nothing, and the render names the gap.
#[test]
fn deferred_memory_scan_files_the_gap_only_after_attempting() {
    let (fixture, view, _, _) = loaded_seed_provider_with_seed_table(false, false);
    let library = fixture._dir.path().join("seed-provider.so");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(fixture.child.id());
    engine.view_table.ids.set_next(1);
    engine.inputs.module_hints = vec![library];
    engine.view_table.views.push(view);
    let reconcile = |scanned: ScannedModule| ReconciledModule {
        scanned,
        object: crate::discovery::identity::PinnedObjectId(7),
        entry_objects: vec![],
        forward_verified: vec![],
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    };
    let (scan_result, _) = Engine::scan_retained_view_without_memory(
        &engine.view_table.views[0],
        &engine.inputs.module_hints,
        &engine.inputs.hooks,
        &mut engine.budget,
        false,
        &mut engine.stage_timings,
        &mut TeardownDeferralBudget::new(),
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let (found, _, complete) = scan_result.expect("the metadata scan runs");
    assert!(complete, "the metadata scan is complete");
    assert_eq!(found.len(), 1, "the provider is inventoried");
    assert!(
        found[0].tables.is_empty(),
        "no memory read decodes no tables"
    );
    assert!(!found[0].exports.is_empty(), "hook exports are inventoried");
    assert!(
        !found[0].table_decode_attempted,
        "metadata-only inventory claims no table decode attempt"
    );
    engine.publish.modules = vec![reconcile(found[0].clone())];
    engine.publish.plan.skipped = vec![];
    assert!(
        engine.table_gap_backstop_skips().is_empty(),
        "no gap is owed before any decode"
    );
    let (scan_result, _) = Engine::scan_retained_view(
        &engine.view_table.views[0],
        &engine.inputs.module_hints,
        &engine.inputs.hooks,
        &mut engine.budget,
        false,
        &mut engine.stage_timings,
        &mut TeardownDeferralBudget::new(),
        None,
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let (found, _, complete) = scan_result.expect("the memory scan runs");
    assert!(complete, "the memory scan is complete");
    assert_eq!(found.len(), 1);
    assert!(
        found[0].tables.is_empty(),
        "the seed provider holds no table"
    );
    assert!(
        found[0].table_decode_attempted,
        "the memory scan attempts the table decode"
    );
    engine.publish.modules = vec![reconcile(found[0].clone())];
    let skips = engine.table_gap_backstop_skips();
    assert_eq!(skips.len(), 1, "the attempted empty decode is owed its row");
    let state = semantics::State::new(engine.plan());
    let ev = crate::run::evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        crate::metrics::KernelEvidence::default(),
        crate::process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        render::SchedulingEvidence::default(),
        None,
        None,
        0,
    );
    assert!(
        ev.skipped
            .iter()
            .any(|skip| skip.reason == "function table unavailable in file-backed data"),
        "the render names the attempted gap: {:?}",
        ev.skipped
    );
}

/// Metadata-only replacement carries decode-attempt provenance: a
/// matched retained module's attempt bit survives into its fresh
/// shell with its tables; newly observed modules stay unattempted.
#[test]
fn metadata_restoration_carries_decode_attempt_provenance() {
    let scanned = |attempted: bool, path: &str| ScannedModule {
        table_decode_attempted: attempted,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view: ProcessViewId(9),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: path.into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec!["C_GetFunctionList".to_string()],
        tables: vec![],
        interfaces: vec![],
    };
    let retained = ReconciledModule {
        scanned: scanned(true, "/opt/p.so"),
        object: crate::discovery::identity::PinnedObjectId(7),
        entry_objects: vec![],
        forward_verified: vec![],
        exports: std::sync::Arc::from([]),
        getter_present: false,
        witness_fault: false,
    };
    let mut found = vec![scanned(false, "/opt/p.so")];
    Engine::restore_retained_decode_state(&mut found, std::slice::from_ref(&retained));
    assert!(
        found[0].table_decode_attempted,
        "replacement keeps a retained genuine attempt"
    );
    let mut fresh = vec![scanned(false, "/opt/new.so")];
    Engine::restore_retained_decode_state(&mut fresh, std::slice::from_ref(&retained));
    assert!(
        !fresh[0].table_decode_attempted,
        "newly observed modules keep unattempted shells"
    );
}

/// A metadata-only replacement keeps the table-gap backstop verdict: a
/// clean decode (zero tables, hook exports, unstopped) whose absence
/// row the owed gap retry retracts, replaced by a metadata shell
/// before the deferred memory scan lands, is still owed the backstop
/// row at capture end — while a stopped decode stays withheld. The
/// stopped arm kills a restoration that drops the verdict (the shell
/// defaults clear).
#[test]
fn metadata_only_replacement_keeps_the_table_gap_backstop_row() {
    let scanned = |attempted: bool, finished: bool, stopped: bool, path: &str| ScannedModule {
        table_decode_attempted: attempted,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view: ProcessViewId(9),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 2,
        },
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: path.into(),
        tables_scan_finished: finished,
        tables_decode_stopped: stopped,
        decoder_abi: None,
        exports: vec!["C_GetFunctionList".to_string()],
        tables: vec![],
        interfaces: vec![],
    };
    // Tick 1: the memory scan decodes P with zero tables and hook
    // exports; the gap retry is owed, so the scan's no-table row is
    // retracted.
    let decoded = scanned(true, true, false, "/opt/p.so");
    assert!(
        Engine::table_gap_rescan_owed(std::slice::from_ref(&decoded)),
        "a rowless empty decode owes its gap rescan"
    );
    let mut tail = vec![Skipped {
        subject: "/opt/p.so".into(),
        reason: crate::discovery::scan::no_table_found_reason("/opt/p.so", false),
    }];
    Engine::retract_owed_table_gap_rows(&mut tail, std::slice::from_ref(&decoded));
    assert!(tail.is_empty(), "the owed retry retracts the scan's row");
    for stopped in [false, true] {
        // Before the owed rescan, a loader announce triggers a
        // metadata-only scan: P's module is replaced by a shell.
        let retained = ReconciledModule {
            scanned: scanned(true, true, stopped, "/opt/p.so"),
            object: crate::discovery::identity::PinnedObjectId(7),
            entry_objects: vec![],
            forward_verified: vec![],
            exports: std::sync::Arc::from([]),
            getter_present: false,
            witness_fault: false,
        };
        let mut found = vec![scanned(false, false, false, "/opt/p.so")];
        Engine::restore_retained_decode_state(&mut found, std::slice::from_ref(&retained));
        assert!(
            found[0].table_decode_attempted,
            "stopped={stopped}: replacement keeps a retained genuine attempt"
        );
        assert_eq!(
            found[0].tables_decode_stopped, stopped,
            "stopped={stopped}: the restored shell keeps the retained stop verdict"
        );
        // The tool exits before the deferred memory scan runs: capture
        // end owes the backstop row for the run-time-built table unless
        // the retained decode stopped.
        let (_dir, mut engine) = owned_run_incomplete_scan_engine(true);
        engine.publish.modules = vec![ReconciledModule {
            scanned: found[0].clone(),
            object: crate::discovery::identity::PinnedObjectId(7),
            entry_objects: vec![],
            forward_verified: vec![],
            exports: std::sync::Arc::from([]),
            getter_present: false,
            witness_fault: false,
        }];
        engine.publish.plan.skipped = vec![];
        let rows = engine.table_gap_backstop_skips();
        assert_eq!(
            rows.len(),
            usize::from(!stopped),
            "stopped={stopped}: capture end keeps the replaced verdict: {rows:?}"
        );
        if !stopped {
            assert!(
                rows[0].reason.contains("run p11scope-discover --module"),
                "the backstop row names the discover action: {:?}",
                rows[0].reason
            );
        }
    }
}

/// Production reconciliation passes decode-attempt provenance
/// through untouched: an unattempted hook-export module stays
/// unattempted (no backstop row), an attempted one stays
/// attempted (row owed). Reconstructing the module in the
/// binder instead of moving it fails this twin.
#[test]
fn reconciliation_pass_through_preserves_decode_attempt_provenance() {
    for attempted in [false, true] {
        let mut module = overlay_module(overlay_key(41));
        module.exports = vec!["C_GetFunctionList".to_string()];
        module.tables = vec![];
        module.interfaces = vec![];
        module.table_decode_attempted = attempted;
        // This twin is about attempt provenance, not stops: the scan
        // models an unstopped decode, so the backstop stop verdict
        // stays clear.
        module.tables_decode_stopped = false;
        let mut pins = overlay_pins(&[(module.key, OVERLAY_SHA, 1)]);
        own_all_raws(&mut pins);
        pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
        let (modules, _) = bind_scanned_modules(std::slice::from_ref(&module), &mut pins);
        assert_eq!(modules.len(), 1, "attempted={attempted}: the module binds");
        assert_eq!(
            modules[0].scanned.table_decode_attempted, attempted,
            "attempted={attempted}: reconciliation moves the bit untouched"
        );
        let mut engine = Engine::empty();
        engine.publish.plan = plan::build_from_reconciled_modules(&modules);
        engine.publish.plan.skipped = vec![];
        engine.publish.pinned = pins;
        engine.publish.modules = modules;
        assert_eq!(
            engine.table_gap_backstop_skips().len(),
            usize::from(attempted),
            "attempted={attempted}: the evidence shows the carried bit"
        );
    }
}
