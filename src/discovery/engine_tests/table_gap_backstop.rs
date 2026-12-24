// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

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
