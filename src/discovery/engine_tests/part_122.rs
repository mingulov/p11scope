
/// A resolved-but-unprojected note still publishes with the unjoined
/// gap: the planned row never rendered, so the record is
/// representation.
#[test]
fn terminal_rowless_resolved_note_publishes_with_its_gap() {
    let (mut engine, _, fd_key, _) = split_terminal_state();
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = Vec::new();
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "an unrepresented file keeps its record"
    );
    let ghost = &engine.publish.discovery.modules[0];
    assert!(
        ghost.skipped.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_UNJOINED_REASON
        }),
        "the record names its unjoined gap: {:?}",
        ghost.skipped
    );
}

/// Exact-key duplicate: a loader note under the adopted key staged
/// after the final projection folds onto the planned row (gaining
/// first_loaded_by) instead of vanishing in the planned-key skip.
#[test]
fn terminal_exact_duplicate_note_folds_onto_planned_row() {
    let (mut engine, _, _, maps_key) = split_merged_terminal_state();
    engine.learn.learned_notes.insert(maps_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one adopted file stays one row"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the planned row gains the duplicate note"
    );
    assert!(
        engine.publish.plan.skipped.is_empty(),
        "the fold files no gap: {:?}",
        engine.publish.plan.skipped
    );
}

/// Exact-key duplicate without a projected row: the adopted key's
/// note still publishes as its own detailed record with the unjoined
/// gap instead of vanishing.
#[test]
fn terminal_exact_duplicate_note_without_row_publishes_representation() {
    use crate::discovery::identity::test_fixture::PATH;
    let (mut engine, _, _, maps_key) = split_merged_terminal_state();
    engine.learn.learned_notes.insert(maps_key, split_note());
    engine.publish.discovery.modules = Vec::new();
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "the adopted note keeps its record"
    );
    let ghost = &engine.publish.discovery.modules[0];
    assert!(
        ghost.first_loaded_by.is_some(),
        "the record carries the note"
    );
    assert_eq!(ghost.path, PATH, "the adopted file is named");
    assert!(
        ghost.skipped.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_UNJOINED_REASON
        }),
        "the record names its unjoined gap: {:?}",
        ghost.skipped
    );
}

/// Exact-key note with an already-noted row: the row keeps its note
/// and no second row or gap appears — the fold never duplicates.
#[test]
fn terminal_exact_note_with_noted_row_stays_single() {
    let (mut engine, _, _, maps_key) = split_merged_terminal_state();
    engine.learn.learned_notes.insert(maps_key, split_note());
    let mut row = split_live_row(maps_key);
    row.first_loaded_by = Some(split_note());
    engine.publish.discovery.modules = vec![row];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "the noted row stays single"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the row keeps its note"
    );
    assert!(
        engine.publish.plan.skipped.is_empty(),
        "no gap files for an attached note: {:?}",
        engine.publish.plan.skipped
    );
}

/// Same-file second spelling at the terminal: the merged object plus
/// a late same-file pin under a symlinked spelling fold the fd note
/// onto the one planned row — one identity, one row, note attached.
#[test]
fn terminal_same_file_second_spelling_note_folds_onto_planned_row() {
    use crate::discovery::identity::test_fixture::{
        PATH, SHA, backing_file, overlay, reback, repath_single_pin, split_prearm_pin,
        split_scan_pin,
    };
    let fd_key = overlay(41);
    let maps_key = overlay(21);
    let dir = tempfile::tempdir().unwrap();
    let file = backing_file(&dir, "provider.so");
    let mut pins = split_prearm_pin(fd_key, maps_key, SHA, 1);
    reback(&mut pins, &file);
    let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
    reback(&mut scan, &file);
    assert!(pins.absorb(scan).is_empty());
    let merged_id = pins.pinned().next().expect("the merged object").id;
    let mut late = split_prearm_pin(fd_key, maps_key, SHA, 1);
    reback(&mut late, &file);
    repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
    assert!(pins.absorb(late).is_empty());
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    let mut plan = plan_with(0, 0);
    plan.modules[0].object = merged_id;
    plan.modules[0].key = maps_key;
    plan.modules[0].path = PATH.to_string();
    engine.publish.plan = plan;
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one identity stays one row: {:?}",
        engine
            .publish.discovery
            .modules
            .iter()
            .map(|row| &row.path)
            .collect::<Vec<_>>()
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the planned row gains the note"
    );
}

/// Exact-key note for an unproven scan object: scan pins never
/// carry the pin-time proof, yet the adopted key joins its planned
/// row — the exact arm needs no split to cross.
#[test]
fn terminal_exact_note_for_unproven_scan_object_folds_onto_planned_row() {
    let (mut engine, _, _, maps_key) = split_terminal_state();
    engine.learn.learned_notes.insert(maps_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one adopted file stays one row"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the planned row gains the duplicate note"
    );
    assert!(
        engine.publish.plan.skipped.is_empty(),
        "the fold files no gap: {:?}",
        engine.publish.plan.skipped
    );
}

/// Exact-key note with a stale noted row: a rendering under a
/// retired module id that already carries the file's note ends the
/// matter — no second row, no gap, no duplicate note.
#[test]
fn terminal_exact_note_with_stale_noted_row_stays_single() {
    let (mut engine, _, _, maps_key) = split_merged_terminal_state();
    engine.learn.learned_notes.insert(maps_key, split_note());
    let mut row = split_live_row(maps_key);
    row.id = plan::ModuleId(99);
    row.first_loaded_by = Some(split_note());
    engine.publish.discovery.modules = vec![row];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "the stale noted row stays single"
    );
    assert!(
        engine.publish.plan.skipped.is_empty(),
        "no gap files for an attached note: {:?}",
        engine.publish.plan.skipped
    );
}

/// Terminal-flush duplicate through real staging: the operator
/// pre-arms the file (no learned note), the plan adopts it and the
/// final projection renders its noteless row, then one shutdown flush
/// re-observes the same file and spelling — the duplicate arm files
/// only the loader note (no fresh object) — and the note still folds
/// onto the planned row instead of vanishing.
#[test]
fn terminal_flush_duplicate_note_folds_onto_planned_row() {
    use crate::discovery::identity::{PrearmPinRequest, pin_prearm_requests_in_views_with_budget};
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("flush.c");
    let so = dir.path().join("libflush.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let prearm = pin_prearm_requests_in_views_with_budget(
        &[PrearmPinRequest::path(so.clone())],
        &[],
        None,
        0,
        0,
        &mut budget,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .expect("the prearm pins");
    assert_eq!(prearm.inputs.len(), 1, "one prearmed input");
    let key = prearm.inputs[0].key;
    let spelling = prearm.inputs[0].path.clone();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.inputs.prearm_input = Some(PrearmInput {
        pins: prearm.pins.clone(),
        inputs: prearm.inputs,
    });
    assert!(engine.publish.pinned.absorb(prearm.pins).is_empty());
    let id = engine
        .publish.pinned
        .pinned()
        .find(|pin| pin.key == key)
        .expect("the adopted pin")
        .id;
    let mut plan = plan_with(0, 0);
    plan.modules[0].object = id;
    plan.modules[0].key = key;
    plan.modules[0].path = spelling.clone();
    engine.publish.plan = plan;
    let empty_learned = std::collections::BTreeMap::new();
    let (evidence, _) = discovery_evidence(
        &engine.publish.plan,
        &engine.publish.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &empty_learned,
    );
    assert_eq!(evidence.modules.len(), 1, "the adopted row projects");
    assert!(
        evidence.modules[0].first_loaded_by.is_none(),
        "the final projection runs before any note stages"
    );
    engine.publish.discovery.modules = evidence.modules;
    let file = std::fs::File::open(&so).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: spelling,
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.shutdown_file_learning();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "the duplicate arm stages no fresh object"
    );
    let note = engine.learn.learned_notes.get(&key).expect("the duplicate note");
    assert_eq!(
        note.exe.as_deref(),
        Some("/usr/bin/pkcs11-tool"),
        "the duplicate arm files the observed loader"
    );
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "the flushed note joins its adopted row"
    );
    let row = &engine.publish.discovery.modules[0];
    assert_eq!(
        row.first_loaded_by
            .as_ref()
            .and_then(|note| note.exe.as_deref()),
        Some("/usr/bin/pkcs11-tool"),
        "the planned row gains the flushed loader"
    );
}

/// Top-level gap dedup: two unjoined notes file one shared gap row,
/// while each keeps its own record row.
#[test]
fn terminal_unjoined_gaps_dedupe_at_top_level() {
    use crate::discovery::identity::test_fixture::{
        INODE, SHA, backing_file, overlay, reback, split_prearm_pin,
    };
    use scopekit_procfs::maps::ObjectKey;
    let (mut engine, _, _, maps_key) = split_terminal_state();
    let dir = tempfile::tempdir().unwrap();
    for (name, delta) in [("other.so", 1), ("third.so", 2)] {
        let other = backing_file(&dir, name);
        let inode = INODE + delta;
        let fd = ObjectKey {
            device: overlay(41).device,
            inode,
        };
        let maps = ObjectKey {
            device: maps_key.device,
            inode,
        };
        let mut foreign = split_prearm_pin(fd, maps, SHA, 1);
        reback(&mut foreign, &other);
        assert!(engine.publish.pinned.absorb(foreign).is_empty());
        engine.learn.learned_notes.insert(fd, split_note());
    }
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        3,
        "each unjoined note keeps its own row"
    );
    let unjoined = engine
        .publish.plan
        .skipped
        .iter()
        .filter(|skip| {
            skip.subject == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_UNJOINED_REASON
        })
        .count();
    assert_eq!(unjoined, 1, "one shared top-level gap row, got {unjoined}");
}

/// Projection fold through a merge: the live row carries the loader
/// note even though no canonical fd pin exists anymore.
#[test]
fn discovery_evidence_folds_a_note_onto_a_merged_row() {
    let (engine, _, fd_key, _) = split_merged_terminal_state();
    let learned = BTreeMap::from([(fd_key, split_note())]);
    let (evidence, _) = discovery_evidence(
        &engine.publish.plan,
        &engine.publish.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &learned,
    );
    assert_eq!(evidence.modules.len(), 1);
    assert!(
        evidence.modules[0].first_loaded_by.is_some(),
        "the merged row carries its split note"
    );
}

/// Projection fold through a refile: the retired fd entry leaves the
/// alias record on the planned object, and the note follows it.
#[test]
fn discovery_evidence_folds_a_note_through_a_refiled_alias() {
    let (engine, _, fd_key, _) = split_refiled_terminal_state();
    let learned = BTreeMap::from([(fd_key, split_note())]);
    let (evidence, _) = discovery_evidence(
        &engine.publish.plan,
        &engine.publish.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &learned,
    );
    assert_eq!(evidence.modules.len(), 1);
    assert!(
        evidence.modules[0].first_loaded_by.is_some(),
        "the refiled row carries its split note"
    );
}

/// The per-capture learned-file cap names its excess once: the 33rd file
/// is refused loudly, the first 32 are unaffected.
#[test]
fn learned_cap_names_the_excess_once() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: library.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    // The drain stays alive for the whole service: dropping `tx` here
    // would model unexpected drain death (tested separately below).
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    for ordinal in 0..crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
        engine.learn.learned_notes.insert(
            ObjectKey {
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: ordinal as u64,
            },
            render::FirstLoadedBy {
                exe: Some("/usr/bin/pkcs11-tool".to_string()),
                exe_unknown_reason: None,
                pre_attach_loads: 1,
            },
        );
    }
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(engine.learned_staged_files_for_test(), 0);
    assert_eq!(engine.learned_cap_skipped_for_test(), 1);
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == "learned provider file"
                && skip.reason
                    == "file learning reached its 32-file per-capture cap; \
                         further provider files were not learned"
        }),
        "the cap names its excess once: {public:?}"
    );
}

/// Learned pins are bounded per tick: nine queued candidates stage eight
/// on the first service and the ninth on the next, so a provider storm
/// cannot stall a tick.
#[test]
fn learned_service_bounds_pins_per_tick() {
    let dir = tempfile::tempdir().unwrap();
    let mut libraries = Vec::new();
    for ordinal in 0..9 {
        let c = dir.path().join(format!("bound{ordinal}.c"));
        let so = dir.path().join(format!("libbound{ordinal}.so"));
        std::fs::write(
            &c,
            "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&so)
                .arg(&c)
                .status()
                .unwrap()
                .success()
        );
        libraries.push(so);
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(16);
    for so in &libraries {
        let file = std::fs::File::open(so).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        tx.send(crate::fanotify::LearnMsg::Candidate(
            crate::fanotify::LearnedCandidate {
                file,
                stamp,
                display_path: so.to_string_lossy().into_owned(),
                changed_copy: false,
                brought_by: None,
                loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
                loader_unknown_reason: None,
                run_learned: false,
                proving_retained: false,
                loader_pid: None,
            },
        ))
        .unwrap();
    }
    // The drain stays alive for the whole service: dropping `tx` here
    // would model unexpected drain death (tested separately below).
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        8,
        "eight pins per tick"
    );
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        9,
        "the ninth stages next tick"
    );
}

/// Capture end flushes pending candidates without the per-tick bound:
/// nothing the drain proved vanishes silently at the boundary.
#[test]
fn learned_capture_end_flushes_pending_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let mut libraries = Vec::new();
    for ordinal in 0..9 {
        let c = dir.path().join(format!("flush{ordinal}.c"));
        let so = dir.path().join(format!("libflush{ordinal}.so"));
        std::fs::write(
            &c,
            "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&so)
                .arg(&c)
                .status()
                .unwrap()
                .success()
        );
        libraries.push(so);
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(16);
    for so in &libraries {
        let file = std::fs::File::open(so).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        tx.send(crate::fanotify::LearnMsg::Candidate(
            crate::fanotify::LearnedCandidate {
                file,
                stamp,
                display_path: so.to_string_lossy().into_owned(),
                changed_copy: false,
                brought_by: None,
                loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
                loader_unknown_reason: None,
                run_learned: false,
                proving_retained: false,
                loader_pid: None,
            },
        ))
        .unwrap();
    }
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        8,
        "eight pins per tick"
    );
    assert_eq!(engine.learn.pending_learned.len(), 1);
    engine.flush_learned_files_at_capture_end();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        9,
        "the flush stages the rest"
    );
    assert!(engine.learn.pending_learned.is_empty());
}

/// Capture-end shutdown stages everything still queued even with no
/// prior tick service: the drain's whole channel flushes once the
/// thread is joined.
#[test]
fn learned_shutdown_stages_unserviced_channel() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("shutdown.c");
    let so = dir.path().join("libshutdown.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&so).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: so.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.shutdown_file_learning();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "shutdown stages the queued candidate"
    );
    // Idempotent: a second shutdown neither restages nor files loss.
    engine.shutdown_file_learning();
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert_eq!(engine.learned_event_loss_for_test(), 0);
}

/// A clean capture-end shutdown is not drain death: production joins
/// the drain thread first, so by flush time its sender is gone. The
/// queued candidate still stages and no loss is filed; a dropped
/// sender during live service (above) stays the death signal.
#[test]
fn learned_clean_shutdown_after_drain_join_files_no_loss() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("cleanstop.c");
    let so = dir.path().join("libcleanstop.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&so).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: so.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    // The joined drain: its sole sender is gone before the flush.
    drop(tx);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.shutdown_file_learning();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the queued candidate stages at shutdown"
    );
    assert_eq!(
        engine.learned_event_loss_for_test(),
        0,
        "an orderly joined shutdown files no event loss"
    );
}

/// A file first serviced at capture end still publishes: finish lists
/// it in the discovery evidence with its path and first loader,
/// explicitly unattached (no objects, no watch), instead of only
/// counting it in `learned_staged_files`.
#[test]
fn learned_terminal_record_publishes_unserviced_file() {
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("terminal.c");
    let so = dir.path().join("libterminal.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let file = std::fs::File::open(&so).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: so.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    drop(tx);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    // No tick service at all: finish alone must stage and publish.
    let session = ScriptedSession::default();
    engine.finish_prearm_capture(
        &session,
        crate::render::PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        None,
        &crate::metrics::KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    assert_eq!(engine.learned_event_loss_for_test(), 0);
    let facts = engine.capture_facts();
    let record = facts
        .discovery
        .modules
        .iter()
        .find(|module| module.path.ends_with("libterminal.so"))
        .expect("the terminally learned file is listed");
    let first = record
        .first_loaded_by
        .as_ref()
        .expect("the terminal record names its first loader");
    assert_eq!(first.exe.as_deref(), Some("/usr/bin/pkcs11-tool"));
    assert!(first.pre_attach_loads >= 1);
    assert!(
        record.objects.is_empty(),
        "terminally learned: listed, never claimed attached"
    );
    assert_eq!(record.sources, vec!["prearm"]);
    assert!(!record.corroborated);
}

/// A candidate the pin worker refuses after the drain proved it
/// settles without staging: no note, no staged count, the refusal is
/// a recorded skip (never silence), and a later load for the same
/// identity is ignored.
#[test]
fn learned_pin_refusal_after_proof_settles_without_staging() {
    let dir = tempfile::tempdir().unwrap();
    let bogus = dir.path().join("libbogus.so");
    std::fs::write(&bogus, b"not an ELF provider at all").unwrap();
    let file = std::fs::File::open(&bogus).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Load {
        stamp,
        pid: 4242,
    })
    .unwrap();
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: bogus.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "a pin-refused candidate never stages"
    );
    assert!(
        engine.learn.learned_notes.is_empty(),
        "no loader note for a refused file"
    );
    assert!(
        !engine.publish.counters.object_skips.is_empty(),
        "the pin refusal is recorded, never silent: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "the refused identity settles"
    );
    assert!(
        !engine.learn.learned_load_tally.contains_key(&stamp.numbers()),
        "the tally drops with the refusal"
    );
}
