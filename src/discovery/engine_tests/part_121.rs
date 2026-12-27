
/// The end-of-capture flush files a file-changed learned pin
/// immediately instead of requeueing: past the boundary there is no
/// later tick, so a retry would vanish silently.
#[test]
fn learned_pin_failure_files_immediately_at_flush() {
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
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.flush_learned_files_at_capture_end();
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "the flush settles a failing pin"
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "the flush requeues nothing"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "the flush files the pin failure: {public:?}"
    );
}

/// A learned pin that meets a used-up allowance is not refused: it waits, and
/// the retry has a budget of its own. The exhaustion is a spent capture window
/// (the production-reachable attempted-I/O ceiling via charged reads), not the
/// zero-limits branch production defaults never reach.
#[test]
fn learned_pin_waits_when_the_capture_allowance_is_used_up() {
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
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    // Spend the whole capture I/O allowance the way production scans do
    // (charged reads), so the mandatory observer mountinfo read refuses
    // with the attempted-I/O ceiling.
    engine.budget.record_io(512 * 1024 * 1024);
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.service_learned_files();
    assert!(
        !engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "a used-up allowance settles nothing"
    );
    assert_eq!(engine.learn.pending_learned.len(), 1, "the file waits");
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "nothing is lost yet: {:?}",
        engine.publish.counters.object_skips
    );
    engine.service_learned_files();
    assert_eq!(engine.learned_staged_files_for_test(), 1);
}

/// Past the retry-map cap a file-changed pin files at once instead of
/// requeueing: the map is bounded like the load tally, so a new identity
/// past the cap cannot take another retry slot.
#[test]
fn learned_pin_failure_files_immediately_past_retry_map_cap() {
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
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    // Fill the retry map with foreign identities up to its cap; the new
    // candidate's identity is not among them.
    for index in 0u64..128 {
        let foreign = (u64::MAX - index, u64::MAX - 1000 - index);
        assert_ne!(foreign, stamp.numbers());
        engine.learn.learned_pin_retries.insert(foreign, 1);
    }
    assert_eq!(engine.learn.learned_pin_retries.len(), 128);
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    crate::discovery::identity::prearm_pin_test::inject_file_change_once();
    engine.service_learned_files();
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "a past-cap pin settles at once"
    );
    assert!(
        engine.learn.pending_learned.is_empty(),
        "a past-cap pin requeues nothing"
    );
    assert!(
        !engine.learn.learned_pin_retries.contains_key(&stamp.numbers()),
        "a past-cap pin takes no retry slot"
    );
    assert_eq!(
        engine.learn.learned_pin_retries.len(),
        128,
        "a past-cap pin evicts nothing"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public
            .iter()
            .any(|skip| skip.reason == "prearm object unavailable"),
        "a past-cap pin files its failure at once: {public:?}"
    );
}

/// A run-learned candidate stages despite scan coverage: the proving
/// mapper is a transient descendant whose scan-owned slots retire with
/// it, so only the persistent piece covers later mappers. Twin of the
/// fanotify control above (which stays unstaged): deleting the
/// `run_learned` bypass must fail this test while the control stays green.
#[test]
fn learned_run_learned_scan_covered_file_still_stages() {
    let (fixture, _view, _module, pins) = loaded_seed_provider();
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
            run_learned: true,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned.absorb(pins);
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the run-learned file stages despite scan coverage"
    );
    assert_eq!(
        engine.learn.learned_notes.len(),
        1,
        "one loader note per staged file"
    );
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
                    == "a provider file was learned after its first use; \
                         its earlier calls were not observed"
        }),
        "staging files the named first-run gap: {public:?}"
    );
}

/// A run-learned proof from a still-retained view over a scan-covered
/// key stages silently: ordinary discovery already observes this
/// long-lived mapper's calls, so a first-use gap row would mislead.
/// The persistent piece still stages (later mappers stay covered).
#[test]
fn learned_run_learned_retained_covered_file_stages_silently() {
    let (fixture, _view, _module, pins) = loaded_seed_provider();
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
            run_learned: true,
            proving_retained: true,
            loader_pid: None,
        },
    ))
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.publish.pinned.absorb(pins);
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        1,
        "the covered file still stages its persistent piece"
    );
    assert_eq!(
        engine.learn.learned_notes.len(),
        1,
        "one loader note per staged file"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        !public.iter().any(|skip| {
            skip.name == "learned provider file"
                && skip.reason
                    == "a provider file was learned after its first use; \
                         its earlier calls were not observed"
        }),
        "no first-use gap for observed calls: {public:?}"
    );
}

/// A run-learned proof of an already-prearmed file dedupes by file
/// identity, never by path spelling: the operator's `--prearm-module`
/// spelling may differ lexically from the scan's display spelling
/// (symlink, `/lib` vs `/usr/lib`), but the same key stages no second
/// input and files no spurious first-use gap — only the loader note.
#[test]
fn learned_run_learned_prearmed_file_dedupes_by_identity_not_spelling() {
    use crate::discovery::identity::{PrearmPinRequest, pin_prearm_requests_in_views_with_budget};
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("dedupe.c");
    let real = dir.path().join("libdedupe-real.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&real)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let link = dir.path().join("libdedupe-link.so");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    // Operator prearm at the real spelling (no learned gap: prearm first).
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let prearm = pin_prearm_requests_in_views_with_budget(
        &[PrearmPinRequest::path(real.clone())],
        &[],
        None,
        0,
        0,
        &mut budget,
        crate::discovery::handle_table::Filing::Untracked,
    )
    .expect("the prearm pins");
    assert_eq!(prearm.inputs.len(), 1, "one prearmed input");
    let prearmed_key = prearm.inputs[0].key;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.inputs.prearm_input = Some(PrearmInput {
        pins: prearm.pins,
        inputs: prearm.inputs,
    });
    // Run-learned proof of the same file under the symlink spelling.
    let file = std::fs::File::open(&real).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(
        crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: link.to_string_lossy().into_owned(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: true,
            proving_retained: false,
            loader_pid: None,
        },
    ))
    .unwrap();
    engine.set_learned_rx_for_test(rx);
    let _drain_alive = &tx;
    engine.service_learned_files();
    assert_eq!(
        engine.learned_staged_files_for_test(),
        0,
        "the same file under another spelling stages nothing new"
    );
    assert!(
        engine.learn.learned_notes.contains_key(&prearmed_key),
        "the duplicate still gains the loader note"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        !public
            .iter()
            .any(|skip| skip.name == "learned provider file"),
        "no spurious first-use gap for an already-prearmed file: {public:?}"
    );
}

/// The runtime post-rekey split shape without merging: the scan pin
/// files first, then the fd-keyed pre-arm pin files beside it. One
/// planned scan module plus its projected row; the learned note under
/// the fd key is the caller's to stage.
fn split_terminal_state() -> (
    Engine,
    PinnedObjectId,
    scopekit_procfs::maps::ObjectKey,
    scopekit_procfs::maps::ObjectKey,
) {
    use crate::discovery::identity::test_fixture::{
        PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
    };
    let fd_key = overlay(41);
    let maps_key = overlay(21);
    let dir = tempfile::tempdir().unwrap();
    let file = backing_file(&dir, "provider.so");
    let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
    reback(&mut scan, &file);
    let mut pins = PinnedObjects::empty();
    assert!(pins.absorb(scan).is_empty());
    let mut prearm = split_prearm_pin(fd_key, maps_key, SHA, 1);
    reback(&mut prearm, &file);
    assert!(pins.absorb(prearm).is_empty());
    assert_eq!(pins.pinned().count(), 2, "the split files two objects");
    let scan_id = pins
        .pinned()
        .find(|pin| pin.key == maps_key)
        .expect("the scan object")
        .id;
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    let mut plan = plan_with(0, 0);
    plan.modules[0].object = scan_id;
    plan.modules[0].key = maps_key;
    plan.modules[0].path = PATH.to_string();
    engine.publish.plan = plan;
    (engine, scan_id, fd_key, maps_key)
}

fn split_live_row(maps_key: scopekit_procfs::maps::ObjectKey) -> render::DiscoveredModule {
    use crate::discovery::identity::test_fixture::PATH;
    render::DiscoveredModule {
        mapped_at_start: false,
        replaced: false,
        used_before_hooks: false,
        id: plan::ModuleId(0),
        admission_class: None,
        dev: (maps_key.device.major, maps_key.device.minor),
        ino: maps_key.inode,
        sha256: None,
        path: PATH.to_string(),
        build_id: None,
        layer: None,
        objects: Vec::new(),
        sources: vec!["scan", "prearm"],
        corroborated: false,
        corroboration: vec!["uncorroborated"],
        tables: Vec::new(),
        interfaces: 0,
        skipped: Vec::new(),
        watch: None,
        attached_at_ns: None,
        unobserved_windows: None,
        coverage_retired_folded: None,
        first_attached_at_ns: None,
        first_attach_points: None,
        first_loaded_by: None,
    }
}

fn split_note() -> render::FirstLoadedBy {
    render::FirstLoadedBy {
        exe: Some("/usr/bin/pkcs11-tool".to_string()),
        exe_unknown_reason: None,
        pre_attach_loads: 1,
    }
}

/// Terminal fold: a learned note under the fd key for the planned
/// same-file scan object folds onto the live row (gaining
/// first_loaded_by) instead of publishing a ghost prearm-only row.
#[test]
fn terminal_learned_note_folds_onto_the_planned_split_object() {
    let (mut engine, _, fd_key, maps_key) = split_terminal_state();
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one file stays one row: {:?}",
        engine
            .publish.discovery
            .modules
            .iter()
            .map(|m| &m.sources)
            .collect::<Vec<_>>()
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the fold keeps the loader note on the live row"
    );
}

/// Terminal fold across a stale rendering: the live row still shows
/// the fd-domain device (projected before the re-key) without the
/// note — the fold lands by identity, not by the rendered numbers.
#[test]
fn terminal_learned_note_folds_onto_a_stale_rendered_row() {
    let (mut engine, _, fd_key, _) = split_terminal_state();
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(fd_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one file stays one row across the stale rendering"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the fold keeps the loader note on the live row"
    );
}

/// No-data-loss twin: a note for a genuinely different file still
/// publishes its own terminal row beside the planned object.
#[test]
fn terminal_learned_note_for_a_distinct_file_keeps_its_row() {
    use crate::discovery::identity::test_fixture::{
        INODE, SHA, backing_file, overlay, reback, split_prearm_pin,
    };
    use scopekit_procfs::maps::ObjectKey;
    let (mut engine, _, _, maps_key) = split_terminal_state();
    let dir = tempfile::tempdir().unwrap();
    let other = backing_file(&dir, "other.so");
    let other_inode = INODE + 1;
    let other_fd_key = ObjectKey {
        device: overlay(41).device,
        inode: other_inode,
    };
    let other_maps_key = ObjectKey {
        device: maps_key.device,
        inode: other_inode,
    };
    let mut foreign = split_prearm_pin(other_fd_key, other_maps_key, SHA, 1);
    reback(&mut foreign, &other);
    assert!(engine.publish.pinned.absorb(foreign).is_empty());
    engine.learn.learned_notes.insert(other_fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        2,
        "a distinct file keeps its own row"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_none(),
        "the live row gains no foreign note"
    );
    assert!(
        engine.publish.discovery.modules[1].first_loaded_by.is_some(),
        "the distinct file's row carries its note"
    );
}

/// Forward-only fold: two notes resolving to one planned object (the
/// same file pre-armed through two overlay spellings) fold once — the
/// first note wins the row, the second never clobbers it.
#[test]
fn terminal_learned_note_fold_never_clobbers_an_attached_note() {
    use crate::discovery::identity::test_fixture::{
        SHA, backing_file, overlay, reback, remap_to_key, split_prearm_pin,
    };
    let (mut engine, _, fd_key, maps_key) = split_terminal_state();
    let dir = tempfile::tempdir().unwrap();
    let file = backing_file(&dir, "provider.so");
    let second_fd_key = overlay(43);
    let mut second = split_prearm_pin(second_fd_key, maps_key, SHA, 1);
    reback(&mut second, &file);
    remap_to_key(&mut second, fd_key);
    assert!(engine.publish.pinned.absorb(second).is_empty());
    let mut first = split_note();
    first.exe = Some("/usr/bin/first-loader".to_string());
    let mut second_note = split_note();
    second_note.exe = Some("/usr/bin/second-loader".to_string());
    engine.learn.learned_notes.insert(fd_key, first);
    engine.learn.learned_notes.insert(second_fd_key, second_note);
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one file stays one row under two notes"
    );
    assert_eq!(
        engine.publish.discovery.modules[0]
            .first_loaded_by
            .as_ref()
            .and_then(|note| note.exe.clone()),
        Some("/usr/bin/first-loader".to_string()),
        "the first note wins; the second never clobbers it"
    );
}

/// Representation twin: a note resolving to a planned-but-unprojected
/// object still publishes — the file is otherwise unnamed, so the
/// record is representation, not duplication.
#[test]
fn terminal_learned_note_for_an_unprojected_object_still_publishes() {
    let (mut engine, _, fd_key, _) = split_terminal_state();
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = Vec::new();
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "an unrepresented file keeps its record"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the record carries the note"
    );
}

/// The merged/re-keyed terminal state: one object files under the maps
/// key and retains the fd key as its pre-arm alias; the plan adopts it
/// and one live row is projected. No canonical fd pin remains.
fn split_merged_terminal_state() -> (
    Engine,
    PinnedObjectId,
    scopekit_procfs::maps::ObjectKey,
    scopekit_procfs::maps::ObjectKey,
) {
    use crate::discovery::identity::test_fixture::{
        PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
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
    assert_eq!(pins.pinned().count(), 1, "the split merges once");
    let merged_id = pins.pinned().next().expect("the merged object").id;
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    let mut plan = plan_with(0, 0);
    plan.modules[0].object = merged_id;
    plan.modules[0].key = maps_key;
    plan.modules[0].path = PATH.to_string();
    engine.publish.plan = plan;
    (engine, merged_id, fd_key, maps_key)
}

/// The refiled terminal state: the live refile moved the fd alias onto
/// the scan object and retired the fd entry; the planned scan object
/// carries the alias.
fn split_refiled_terminal_state() -> (
    Engine,
    PinnedObjectId,
    scopekit_procfs::maps::ObjectKey,
    scopekit_procfs::maps::ObjectKey,
) {
    use crate::discovery::identity::test_fixture::{
        PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
    };
    let fd_key = overlay(41);
    let maps_key = overlay(21);
    let dir = tempfile::tempdir().unwrap();
    let file = backing_file(&dir, "provider.so");
    let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
    reback(&mut scan, &file);
    let mut pins = PinnedObjects::empty();
    assert!(pins.absorb(scan).is_empty());
    let mut prearm = split_prearm_pin(fd_key, maps_key, SHA, 1);
    reback(&mut prearm, &file);
    assert!(pins.absorb(prearm).is_empty());
    pins.refile_split_prearm_alias(PATH);
    assert_eq!(pins.pinned().count(), 1, "the refile joins the split");
    let scan_id = pins.pinned().next().expect("the joined object").id;
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    let mut plan = plan_with(0, 0);
    plan.modules[0].object = scan_id;
    plan.modules[0].key = maps_key;
    plan.modules[0].path = PATH.to_string();
    engine.publish.plan = plan;
    (engine, scan_id, fd_key, maps_key)
}

/// Terminal fold through a merge: a mid-capture learned note under the
/// fd key folds onto the live row of the merged/re-keyed object (which
/// files no canonical fd pin) instead of vanishing.
#[test]
fn terminal_learned_note_folds_onto_a_merged_rekeyed_object() {
    let (mut engine, _, fd_key, maps_key) = split_merged_terminal_state();
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one file stays one row across the merge"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the fold keeps the loader note on the live row"
    );
}

/// Terminal fold through a refile: the fd entry is retired and only
/// the alias record remains on the planned scan object, yet the note
/// still folds onto its row.
#[test]
fn terminal_learned_note_folds_through_a_refiled_alias() {
    let (mut engine, _, fd_key, maps_key) = split_refiled_terminal_state();
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "one file stays one row across the refile"
    );
    assert!(
        engine.publish.discovery.modules[0].first_loaded_by.is_some(),
        "the fold keeps the loader note on the live row"
    );
}

/// Data-always twin: a note that cannot join (genuinely distinct file)
/// still publishes its own row, and the row carries the named unjoined
/// gap mirrored at top level.
#[test]
fn terminal_unjoined_note_publishes_a_named_gap() {
    use crate::discovery::identity::test_fixture::{
        INODE, PATH, SHA, backing_file, overlay, reback, split_prearm_pin,
    };
    use scopekit_procfs::maps::ObjectKey;
    let (mut engine, _, _, maps_key) = split_terminal_state();
    let dir = tempfile::tempdir().unwrap();
    let other = backing_file(&dir, "other.so");
    let other_inode = INODE + 1;
    let other_fd_key = ObjectKey {
        device: overlay(41).device,
        inode: other_inode,
    };
    let other_maps_key = ObjectKey {
        device: maps_key.device,
        inode: other_inode,
    };
    let mut foreign = split_prearm_pin(other_fd_key, other_maps_key, SHA, 1);
    reback(&mut foreign, &other);
    assert!(engine.publish.pinned.absorb(foreign).is_empty());
    engine.learn.learned_notes.insert(other_fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        2,
        "a distinct file keeps its own row"
    );
    let ghost = &engine.publish.discovery.modules[1];
    assert!(ghost.first_loaded_by.is_some(), "the row carries the note");
    assert_eq!(
        ghost.path, PATH,
        "the unjoined row names the live pin's file"
    );
    assert_eq!(
        ghost.sha256.as_deref(),
        Some(SHA),
        "the unjoined row shows the live pin's digest"
    );
    assert!(
        ghost.skipped.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_UNJOINED_REASON
        }),
        "the row names its unjoined gap: {:?}",
        ghost.skipped
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_UNJOINED_REASON
        }),
        "the gap mirrors at top level"
    );
}

/// Data-always twin for ambiguity: witness-divergent twins under one
/// note key publish a minimal row (no digest shown for either file)
/// with the ambiguity gap mirrored at top level.
#[test]
fn terminal_ambiguous_note_publishes_a_minimal_row() {
    use crate::discovery::identity::test_fixture::{
        backing_file, mark_pre_copy_up, reback, split_prearm_pin,
    };
    let (mut engine, _, fd_key, maps_key) = split_terminal_state();
    let dir = tempfile::tempdir().unwrap();
    let other = backing_file(&dir, "other.so");
    let mut twin = split_prearm_pin(fd_key, maps_key, "deadbeef", 1);
    reback(&mut twin, &other);
    mark_pre_copy_up(&mut twin);
    assert!(engine.publish.pinned.absorb(twin).is_empty());
    assert_eq!(
        engine.publish.pinned.pinned().count(),
        3,
        "the divergent twin pair-files beside the plain pin"
    );
    engine.learn.learned_notes.insert(fd_key, split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        2,
        "an ambiguous note keeps its own row"
    );
    let ghost = &engine.publish.discovery.modules[1];
    assert!(
        ghost.first_loaded_by.is_some(),
        "the minimal row carries the note"
    );
    assert_eq!(
        ghost.path,
        crate::render::UNKNOWN_MODULE_PATH,
        "no file details render for an ambiguous key"
    );
    assert!(
        ghost.sha256.is_none(),
        "no digest renders for an ambiguous key"
    );
    assert!(
        ghost.skipped.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_NOTE_AMBIGUOUS_REASON
        }),
        "the row names its ambiguity gap: {:?}",
        ghost.skipped
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_NOTE_AMBIGUOUS_REASON
        }),
        "the gap mirrors at top level"
    );
}

/// Data-always twin for pinlessness: a note whose key no live pin
/// files still publishes a minimal row with the unpinned gap mirrored
/// at top level. It never vanishes.
#[test]
fn terminal_unpinned_note_publishes_a_minimal_row() {
    use crate::discovery::identity::test_fixture::overlay;
    let maps_key = overlay(21);
    let (mut engine, _, _, _) = split_terminal_state();
    engine.learn.learned_notes.insert(overlay(99), split_note());
    engine.publish.discovery.modules = vec![split_live_row(maps_key)];
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        2,
        "an unpinned note keeps its own row"
    );
    let ghost = &engine.publish.discovery.modules[1];
    assert!(
        ghost.first_loaded_by.is_some(),
        "the minimal row carries the note"
    );
    assert_eq!(
        ghost.path,
        crate::render::UNKNOWN_MODULE_PATH,
        "no path renders without a live pin"
    );
    assert!(
        ghost.skipped.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_NOTE_UNPINNED_REASON
        }),
        "the row names its unpinned gap: {:?}",
        ghost.skipped
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_NOTE_UNPINNED_REASON
        }),
        "the gap mirrors at top level"
    );
}
