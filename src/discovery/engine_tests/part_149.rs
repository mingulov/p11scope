
/// Reserved-owner aliases stop at the second 32-entry budget: a proof
/// naming 33 distinct dependency files aliases 32 raws, refuses the
/// tail loudly through the counted diagnostic, and still persists
/// and binds its tables through the committed identities. A re-proof
/// grows the reserved set no further.
#[test]
fn run_learned_reserved_aliases_stop_at_thirty_two() {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    const DEPS: usize = 33;
    let dir = tempfile::tempdir().expect("alias backing dir");
    let mut incoming = PinnedObjects::empty();
    let mut keys = Vec::with_capacity(DEPS);
    let mut paths = Vec::with_capacity(DEPS);
    for index in 0..DEPS {
        let backing = dir.path().join(format!("libdep{index}.so"));
        std::fs::write(&backing, format!("p11scope-fixture:alias-dep-{index}"))
            .expect("write backing");
        let digest = format!("{:064x}", index + 1);
        let set = real_scan_pin(&backing, None, 400, &digest);
        let pin = set.pinned().next().expect("one pin");
        keys.push(pin.key);
        paths.push(backing.to_string_lossy().into_owned());
        let skipped = incoming.absorb(set);
        assert!(
            skipped.is_empty(),
            "distinct files absorb cleanly: {skipped:?}"
        );
    }
    let mut module = fixture_module(keys[0]);
    module.view = ProcessViewId::for_test(9);
    module.path = paths[0].clone();
    module.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: keys
            .iter()
            .zip(&paths)
            .enumerate()
            .map(|(index, (key, path))| ScannedEntry {
                name: Box::leak(format!("C_AliasDep{index}").into_boxed_str()),
                object: *key,
                object_path: path.clone(),
                file_offset: 0x1000 + index as u64 * 0x10,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    module.interfaces = vec![];
    incoming.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let object = incoming
        .id_for_scanned(&module, keys[0], &paths[0])
        .expect("the own file resolves in the incoming pins");
    let proof = || OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: paths[0].clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: module.clone(),
    };
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(8);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    engine.learn_owned_proofs(&mut incoming.clone(), &[proof()]);
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "the module persists despite the alias refusal"
    );
    assert_eq!(
        engine
            .publish.pinned
            .owned_raw_count_under(Engine::RUN_LEARNED_VIEW_ID),
        crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP,
        "reserved aliases stop at the 32-entry budget"
    );
    assert_eq!(
        engine.run_learned_alias_refused(),
        1,
        "the over-budget tail refuses loudly"
    );
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the tables still bind through the committed identities"
    );
    engine.learn_owned_proofs(&mut incoming.clone(), &[proof()]);
    assert_eq!(
        engine
            .publish.pinned
            .owned_raw_count_under(Engine::RUN_LEARNED_VIEW_ID),
        crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP,
        "a re-proof grows the reserved set no further"
    );
    // The cap refusal is load-bearing only past retirement: while the
    // proving view's pins stay, the refused tail still resolves
    // through them. Phase separation first: earlier binds filed
    // their own rows, so the retire step below must file its own.
    engine.publish.counters.object_skips.clear();
    let learned = engine.learn.run_learned_modules.clone();
    engine.publish.pinned.prove_scanned_entries_for_test(&learned);
    let baseline = engine
        .live_candidate_with_pending(
            engine.publish.pinned.clone(),
            Vec::new(),
            Vec::new(),
            None,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
        )
        .expect("a live candidate builds before retirement");
    assert_eq!(
        baseline.modules[0].scanned.tables[0].entries.len(),
        DEPS,
        "baseline: every entry binds before retirement"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.reason != crate::render::LEARNED_TABLE_UNBOUND_REASON),
        "baseline: no unbound row before retirement: {:?}",
        engine.publish.counters.object_skips,
    );
    for (key, path) in keys.iter().zip(&paths) {
        record_scan_ownership(&mut engine.publish.pinned, ProcessViewId::for_test(9), *key, path);
    }
    assert!(
        engine
            .publish.pinned
            .retire_view_only_if_proven_gone(ProcessViewId::for_test(9), RetirementProof::OperatorRemoval)
            .is_some(),
        "the proving view owned pins to retire"
    );
    let candidate = engine
        .live_candidate_with_pending(
            engine.publish.pinned.clone(),
            Vec::new(),
            Vec::new(),
            None,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
        )
        .expect("a live candidate builds after retirement");
    assert_eq!(
        candidate.modules.len(),
        1,
        "the module re-binds through its reserved aliases"
    );
    assert_eq!(
        candidate.modules[0].scanned.tables[0].entries.len(),
        DEPS - 1,
        "exactly the refused tail unbinds"
    );
    assert!(
        candidate.modules[0].scanned.tables[0]
            .unpinned
            .iter()
            .any(|skip| skip.subject == "C_AliasDep32"),
        "the table keeps the refused entry's detail: {:?}",
        candidate.modules[0].scanned.tables[0].unpinned,
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_TABLE_UNBOUND_REASON),
        "the retired tail names the learned input: {:?}",
        engine.publish.counters.object_skips,
    );
}

/// Harvesting a proof debits the capture work budget: with one unit
/// of room left, a harvest trips the ceiling, while the same room
/// without a harvest still admits one unit.
#[test]
fn run_learned_harvest_charges_the_work_budget() {
    use crate::discovery::identity::test_fixture::module as fixture_module;
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    let key = overlay_key(97);
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(9);
    module.path = "/usr/lib/chargedprov.so".into();
    module.tables = vec![ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: key,
            object_path: module.path.clone(),
            file_offset: 0x1000,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    module.interfaces = vec![];
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: module.path.clone(),
        object: PinnedObjectId(4242),
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    let mut engine = Engine::empty();
    let mut pins = PinnedObjects::empty();
    assert!(engine.budget_charge_for_test(WORK_CEILING - 1));
    engine.harvest_run_learned_tables(&mut pins, &proof);
    assert!(
        !engine.budget_charge_for_test(1),
        "the harvest debited the capture work budget"
    );
    let row = crate::discovery::scan::Skipped {
        subject: "learned provider file".into(),
        reason:
            "a learned provider's tables lost their pinned identity; its calls were not observed"
                .into(),
    };
    assert!(
        !engine.publish.counters.object_skips.contains(&row),
        "a clean harvest files no unbound row: {:?}",
        engine.publish.counters.object_skips,
    );
    let mut control = Engine::empty();
    assert!(control.budget_charge_for_test(WORK_CEILING - 1));
    assert!(
        control.budget_charge_for_test(1),
        "one unit of room admits one unit without a harvest"
    );
}

/// A proceeding harvest debits exactly its decoded size: one unit
/// per table, entry and interface plus one for the call. Both sides
/// of the boundary pin the formula, so a flat charge(1) — or any
/// miscount of the components — fails.
#[test]
fn run_learned_harvest_charges_exactly_its_decoded_size() {
    use crate::discovery::identity::test_fixture::module as fixture_module;
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    // Two tables (three entries plus one), two interfaces: one for
    // the call plus four entries plus two tables plus two interfaces.
    const UNITS: u64 = 1 + 4 + 2 + 2;
    let key = overlay_key(97);
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(9);
    module.path = "/usr/lib/sizedprov.so".into();
    let table = |names: &[&'static str]| ScannedTable {
        version: (3, 0),
        walk: "full",
        entries: names
            .iter()
            .enumerate()
            .map(|(index, &name)| ScannedEntry {
                name,
                object: key,
                object_path: module.path.clone(),
                file_offset: 0x1000 + index as u64 * 0x10,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    module.tables = vec![
        table(&["C_Initialize", "C_GetSlotList", "C_OpenSession"]),
        table(&["C_Login"]),
    ];
    module.interfaces = vec![
        ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(0),
        },
        ScannedInterface {
            index: 1,
            name_class: "exact_standard",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: Some(1),
        },
    ];
    let proof = OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: module.path.clone(),
        object: PinnedObjectId(4242),
        loader_exe: None,
        loader_unknown_reason: None,
        module,
    };
    let mut engine = Engine::empty();
    let mut pins = PinnedObjects::empty();
    assert!(engine.budget_charge_for_test(WORK_CEILING - UNITS - 1));
    engine.harvest_run_learned_tables(&mut pins, &proof);
    assert!(
        engine.budget_charge_for_test(1),
        "the harvest debited at most its decoded size of {UNITS}"
    );
    assert!(
        !engine.budget_charge_for_test(1),
        "the harvest debited at least its decoded size of {UNITS}"
    );
}

/// A harvest that refuses loudly burns no capture work budget: only
/// a harvest that reaches the absorb and union pays for them. Each
/// no-op exit below — a replaced file generation, heap-only tables,
/// the table cap, and an empty proof — debits nothing.
#[test]
fn run_learned_refused_harvests_burn_no_work_budget() {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    // A replaced file generation: the incoming proof's digest
    // disagrees with the committed pin, so the tables refuse loudly.
    {
        let dir = tempfile::tempdir().expect("replaced backing dir");
        let committed_path = dir.path().join("libcommitted.so");
        std::fs::write(
            &committed_path,
            "p11scope-fixture:committed-generation-bytes",
        )
        .expect("write committed");
        let mut committed = real_scan_pin(&committed_path, None, 400, &"ef".repeat(32));
        let pin = committed.pinned().next().expect("one pin");
        let (key, path) = (pin.key, pin.path.to_string());
        record_scan_ownership(&mut committed, ProcessViewId::for_test(9), key, &path);
        let mut engine = Engine::empty();
        let skipped = engine.publish.pinned.absorb(committed);
        assert!(skipped.is_empty(), "the committed pin absorbs: {skipped:?}");
        let incoming_path = dir.path().join("libincoming.so");
        std::fs::write(&incoming_path, "p11scope-fixture:incoming-generation-bytes")
            .expect("write incoming");
        let mut incoming = real_scan_pin(&incoming_path, None, 400, &"cd".repeat(32));
        let object = incoming.pinned().next().expect("one pin").id;
        let mut module = fixture_module(key);
        module.view = ProcessViewId::for_test(9);
        module.path = path.clone();
        module.tables = vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Initialize",
                object: key,
                object_path: path.clone(),
                file_offset: 0x1000,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }];
        module.interfaces = vec![];
        let proof = OwnedLearnProof {
            view: ProcessViewId::for_test(9),
            path: path.clone(),
            object,
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        };
        assert!(engine.budget_charge_for_test(WORK_CEILING - 1));
        engine.harvest_run_learned_tables(&mut incoming, &proof);
        assert!(
            engine.budget_charge_for_test(1),
            "a generation-refused harvest burned no budget"
        );
        assert!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == crate::render::LEARNED_REPLACED_DELETED_REASON),
            "the generation refusal files its row: {:?}",
            engine.publish.counters.object_skips,
        );
    }
    // Heap-only tables: no file offset, so nothing persists and the
    // proof refuses through the finite unbound row.
    {
        let key = overlay_key(97);
        let mut module = fixture_module(key);
        module.view = ProcessViewId::for_test(9);
        module.path = "/usr/lib/heaponly.so".into();
        module.tables = vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Initialize",
                object: key,
                object_path: module.path.clone(),
                file_offset: 0x1000,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: None,
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }];
        module.interfaces = vec![];
        let proof = OwnedLearnProof {
            view: ProcessViewId::for_test(9),
            path: module.path.clone(),
            object: PinnedObjectId(4242),
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        };
        let mut engine = Engine::empty();
        let mut pins = PinnedObjects::empty();
        assert!(engine.budget_charge_for_test(WORK_CEILING - 1));
        engine.harvest_run_learned_tables(&mut pins, &proof);
        assert!(
            engine.budget_charge_for_test(1),
            "a heap-refused harvest burned no budget"
        );
        assert!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == crate::render::LEARNED_TABLE_UNBOUND_REASON),
            "the heap refusal files its row: {:?}",
            engine.publish.counters.object_skips,
        );
    }
    // Past the table cap: the store already holds 32 modules, so a
    // new file's tables refuse loudly.
    {
        let key = overlay_key(97);
        let mut module = fixture_module(key);
        module.view = ProcessViewId::for_test(9);
        module.path = "/usr/lib/overcap.so".into();
        module.tables = vec![ScannedTable {
            version: (2, 40),
            walk: "full",
            entries: vec![ScannedEntry {
                name: "C_Initialize",
                object: key,
                object_path: module.path.clone(),
                file_offset: 0x1000,
            }],
            null_entries: vec![],
            unpinned: vec![],
            address: 0x7000,
            file_offset: Some(0),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }];
        module.interfaces = vec![];
        let proof = OwnedLearnProof {
            view: ProcessViewId::for_test(9),
            path: module.path.clone(),
            object: PinnedObjectId(4242),
            loader_exe: None,
            loader_unknown_reason: None,
            module: module.clone(),
        };
        let mut engine = Engine::empty();
        for index in 0..crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            let mut stored = module.clone();
            stored.key = overlay_key(100 + index as u64);
            engine.learn.run_learned_modules.push(stored);
        }
        let mut pins = PinnedObjects::empty();
        assert!(engine.budget_charge_for_test(WORK_CEILING - 1));
        engine.harvest_run_learned_tables(&mut pins, &proof);
        assert!(
            engine.budget_charge_for_test(1),
            "a cap-refused harvest burned no budget"
        );
        assert!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == crate::render::LEARNED_TABLE_CAP_REASON),
            "the cap refusal files its row: {:?}",
            engine.publish.counters.object_skips,
        );
    }
    // An empty proof harvests nothing and debits nothing.
    {
        let key = overlay_key(97);
        let mut module = fixture_module(key);
        module.view = ProcessViewId::for_test(9);
        module.path = "/usr/lib/emptyproof.so".into();
        module.tables = vec![];
        module.interfaces = vec![];
        let proof = OwnedLearnProof {
            view: ProcessViewId::for_test(9),
            path: module.path.clone(),
            object: PinnedObjectId(4242),
            loader_exe: None,
            loader_unknown_reason: None,
            module,
        };
        let mut engine = Engine::empty();
        let mut pins = PinnedObjects::empty();
        assert!(engine.budget_charge_for_test(WORK_CEILING - 1));
        engine.harvest_run_learned_tables(&mut pins, &proof);
        assert!(
            engine.budget_charge_for_test(1),
            "an empty harvest burned no budget"
        );
    }
}

/// A rejected forwarded dependency must not discard its whole learned
/// module: the binder keeps valid entries and files a per-entry skip
/// for the unusable one, so the pre-bind whole-module filter must not
/// drop every valid endpoint before the binder sees them.
#[test]
fn run_learned_rejected_dependency_keeps_valid_entries() {
    let (_dir, sleeper, mut engine, key, _path) = learned_tables_engine_with(None);
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "baseline: the learned module binds"
    );
    let badkey = overlay_key(99);
    assert_ne!(key, badkey, "the forwarded dependency names another file");
    engine.learn.run_learned_modules[0].tables[0]
        .entries
        .push(ScannedEntry {
            name: "C_Login",
            object: badkey,
            object_path: "/usr/lib/otherprov.so".into(),
            file_offset: 0x2000,
        });
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the binder keeps valid entries past an unresolvable dependency"
    );
    engine
        .publish.pinned
        .reapply_rejected_keys(&BTreeSet::from([badkey]));
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "a rejected dependency keeps the module's valid entries"
    );
    sleeper.close();
}

/// One learned staging requests no refresh past a full queue: every
/// retained view is attempted even when the bounded pending queue
/// provably cannot accept another request, so each excess attempt
/// pays the refusal path (a view-list scan plus /proc probes per
/// queued entry) with no work-budget charge.
#[test]
fn learned_staging_stops_requesting_refreshes_once_the_queue_is_full() {
    let dir = tempfile::tempdir().expect("learned backing dir");
    let c = dir.path().join("prompt.c");
    let so = dir.path().join("libprompt.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .expect("write prompt source");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .expect("run gcc")
            .success(),
        "the prompt fixture must compile"
    );
    let me = std::process::id();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 7,
        path: "/".into(),
        dir: Arc::new(File::open("/").expect("open root dir")),
    };
    engine.owned_run.owned_run_pid = Some(me);
    engine.view_table.ids.set_next(8);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), me).expect("own view opens"));
    // The queue is full of owned requests, so no fair-queue victim can
    // relieve it: every further request refuses.
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(
            engine.request_refresh_consumed_for_view(
                FAKE_PID_FLOOR + offset,
                None,
                ProcessViewId::for_test(0),
            ),
            "the queue fills without refusal"
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    let mut sleepers = Vec::new();
    for id in 0..10u32 {
        let sleeper = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
        engine.view_table.views.push(
            ProcessView::open(ProcessViewId::for_test(100 + id), sleeper.pid()).expect("retained view opens"),
        );
        sleepers.push(sleeper);
    }
    let file = std::fs::File::open(&so).expect("open prompt fixture");
    let stamp = crate::fanotify::file_generation(&file).expect("fixture identity");
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        stamp,
        display_path: so.to_string_lossy().into_owned(),
        changed_copy: false,
        brought_by: None,
        loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
        loader_unknown_reason: None,
        run_learned: true,
        proving_retained: false,
        loader_pid: None,
    });
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the candidate staged (the prompt path runs)"
    );
    assert!(
        engine.retire.retirement_intents.is_empty(),
        "no refresh is attempted past a full queue: {} owed intents",
        engine.retire.retirement_intents.len(),
    );
    for sleeper in sleepers {
        sleeper.close();
    }
}

/// Refresh refusals past a full queue burn no capture work budget:
/// one hundred thousand refusals (past the 65k trip point of a
/// len+1 charge) leave one unit of room untouched, so a busy host's
/// churn never trips the capture into a permanent discovery stop.
/// Refusals are scheduler bookkeeping, not scan work; the bounded
/// queue itself is the structural bound on the relief scan.
#[test]
fn refresh_refusals_past_a_full_queue_burn_no_work_budget() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    const REFUSALS: u32 = 100_000;
    let mut engine = Engine::empty();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        assert!(
            engine.request_refresh_consumed_for_view(
                FAKE_PID_FLOOR + offset,
                None,
                ProcessViewId::for_test(0),
            ),
            "the queue fills without refusal"
        );
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    assert!(engine.budget_charge_for_test(WORK_CEILING - 1));
    for index in 0..REFUSALS {
        assert!(
            !engine.request_refresh_consumed_for_view(
                FAKE_PID_FLOOR + 1_000_000 + index,
                None,
                ProcessViewId::for_test(0),
            ),
            "refusal {index} past a full queue refuses"
        );
    }
    assert_eq!(
        engine.refresh_queue.len(),
        MAX_PENDING_REFRESH,
        "the overload refuses without growing the queue"
    );
    assert!(
        engine.budget_charge_for_test(1),
        "one hundred thousand refusals burned no budget: discovery still admits work"
    );
}

/// S1: two retired views with unreadable interface names stay distinct
/// through the carrier into the selection inventory. The names cannot
/// tell the rows apart (both unknown), so only the carried file keys
/// keep them distinct: same-file rows would legitimately merge into
/// one carrier surface, but different files must ride as two rows
/// with two different selection identities and both admitted.
#[test]
fn s1_two_retired_views_with_unreadable_names_stay_distinct() {
    let mut older = overlay_module(overlay_key(89));
    older.view = ProcessViewId::for_test(1);
    older.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "unreadable",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    let mut newer = overlay_module(overlay_key(90));
    newer.view = ProcessViewId::for_test(2);
    newer.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "unreadable",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    let mut pins = overlay_pins(&[
        (overlay_key(89), OVERLAY_SHA, 1),
        (overlay_key(90), OVERLAY_SHA, 1),
    ]);
    record_scan_ownership(&mut pins, ProcessViewId::for_test(1), overlay_key(89), OVERLAY_PATH);
    record_scan_ownership(&mut pins, ProcessViewId::for_test(2), overlay_key(90), OVERLAY_PATH);
    // Retire both views: the carrier re-views and merges by file key,
    // so the two files must ride as two rows.
    let mut raws = vec![older, newer];
    let removed: BTreeSet<ProcessViewId> = BTreeSet::from([ProcessViewId::for_test(1), ProcessViewId::for_test(2)]);
    let live: BTreeSet<ProcessViewId> = BTreeSet::new();
    normalize_carried_modules(&mut raws, &pins, &removed, &live, false);
    assert_eq!(raws.len(), 2, "both files ride the carrier");
    assert!(
        raws.iter().all(|row| row.view == Engine::CARRIED_VIEW_ID),
        "both rows are carried"
    );
    // Selection identities stay distinct: the unreadable names cannot
    // conflate the two files' evidence.
    let mut facts = CaptureFacts::default();
    facts.begin_stage().unwrap();
    let bases: Vec<InventorySurfaceBase> = raws
        .iter()
        .map(|row| {
            let id = pins
                .id_for_scanned(row, row.key, &row.path)
                .expect("each carried row binds through its own custody");
            let provider = pins
                .owned_timing_key(id)
                .expect("the bound pin has a timing key");
            let interface = &row.interfaces[0];
            assert!(
                matches!(
                    private_selection_name(interface, row.view),
                    PrivateSelectionName::Unreadable(_, _)
                ),
                "the hard case: names unknown"
            );
            InventorySurfaceBase {
                provider,
                table_file_offset: row.tables[0].file_offset.unwrap(),
                kind: InventorySurfaceKind::Interface,
                name: private_selection_name(interface, row.view),
                version: SelectionVersionClass::of(row.tables[0].version.0, row.tables[0].version.1),
                flags: interface.flags,
                manifest_identity: None,
            }
        })
        .collect();
    let keys = canonical_inventory_keys(bases);
    assert_eq!(keys.len(), 2, "two selection keys built");
    assert_ne!(
        keys[0], keys[1],
        "the two retired views' identities stay distinct"
    );
    let admitted = admit_inventory_keys(facts.visible_history_mut(), keys);
    assert_eq!(
        admitted.len(),
        2,
        "both views' identities are distinct inventory evidence"
    );
}

// --- Transient pin-omission settlement twins (lane v072-ambient-churn fix1) ---
//
// A planned row a merge omits while pinless files its fail-closed skip AND
// records an omission window; capture end settles the window to a note
// only with the typed proof (same identity regained, no per-module loss
// moved), else the skip stands. Typed-record asserts only.

/// Drives the S4 filing path and lands the gap in plan.skipped: the
/// committed generation holds the victim's pin (the S4 baseline), one
/// live candidate omits the pinless row, the degraded candidate applies
/// and the tail publishes.
fn omitted_victim_engine() -> (Engine, plan::ModuleSummary) {
    let (mut engine, victim, _healthy, _) = committed_two_provider_engine_with_pin_loss();
    let victim_row_pre = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == victim)
        .cloned()
        .expect("victim stays planned");
    // Committed WITH the pin (the baseline); only the degraded
    // candidate below is pinless for the victim.
    heal_victim_pin(&mut engine, &victim_row_pre);
    let victim_row = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.id == victim_row_pre.id)
        .cloned()
        .expect("victim stays planned");
    let raw_b = overlay_module(overlay_key(87));
    let mut candidate_pins = engine.publish.pinned.clone();
    candidate_pins.remove_pin_for_test(victim_row.object);
    let candidate = engine
        .live_candidate(candidate_pins, vec![raw_b], Vec::new())
        .expect("construction admits the degraded candidate");
    let mut session = ScriptedSession::default();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .expect("the degraded candidate applies");
    engine.publish_batch_tail(false).unwrap();
    assert!(
        matches!(
            engine.publish.capture_facts.pin_omission_windows.as_slice(),
            [window] if matches!(window.baseline, OmissionBaseline::Identity(_))
        ),
        "S4 files one window with the committed-pin baseline"
    );
    (engine, victim_row)
}

fn victim_history_gaps(engine: &Engine, path: &str) -> Vec<(String, String)> {
    engine
        .publish.capture_facts
        .history
        .losses
        .values()
        .filter(|loss| {
            loss.reason.contains(path) && loss.reason.contains("lost its comparable pin")
        })
        .map(|loss| (loss.subject.clone(), loss.reason.clone()))
        .collect()
}

fn victim_plan_skips(engine: &Engine, path: &str) -> usize {
    engine
        .publish.plan
        .skipped
        .iter()
        .filter(|skip| {
            skip.reason.contains(path) && skip.reason.contains("lost its comparable pin")
        })
        .count()
}

fn victim_dropped_slot_gaps(engine: &Engine, path: &str) -> Vec<(String, String)> {
    engine
        .publish.capture_facts
        .history
        .losses
        .values()
        .filter(|loss| {
            loss.reason.contains(path)
                && loss.reason.contains("dropped with its unrenderable module")
        })
        .map(|loss| (loss.subject.clone(), loss.reason.clone()))
        .collect()
}
