
/// E1 table harvest: a transient descendant's scan that decoded
/// tables (a getter-only provider: three exports, hidden table
/// functions, the kryoptic/haskoki shape that default `run` leaves
/// blind) must persist those tables as run-persistent scan inputs,
/// so the next live candidate attaches the table functions without
/// waiting for frame admission. Today the proof carries the file
/// only and the decoded tables are dropped: the candidate has no
/// table module at all.
#[test]
fn learn_owned_proofs_persists_decoded_tables_for_live_candidates() {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    let dir = tempfile::tempdir().expect("learned backing dir");
    let backing = dir.path().join("libgetteronly.so");
    std::fs::write(&backing, "p11scope-fixture:getter-only-provider-bytes").expect("write backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"ef".repeat(32));
    own_all_raws(&mut pins);
    let pin = pins.pinned().next().expect("one pin");
    let key = pin.key;
    let object = pin.id;
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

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
    // The prover is never admitted (no retained view): the
    // short-lived-worker shape whose tables must persist anyway.
    let path = backing.to_string_lossy().into_owned();
    let mut module = fixture_module(key);
    module.path = path.clone();
    module.exports = vec![
        "C_GetFunctionList".into(),
        "C_GetInterface".into(),
        "C_GetInterfaceList".into(),
    ];
    module.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: ["C_Initialize", "C_GetSlotList", "C_OpenSession"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| ScannedEntry {
                name,
                object: key,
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
    module.interfaces = vec![ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    }];
    // Synthetic entries use fake offsets; prove them so the strict live bind
    // accepts the learned tables.
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the scan-proven file still stages"
    );
    // A second prover maps the same tables at another address
    // (ASLR): the union must dedup by file identity, not stack a
    // copy per prover.
    let mut relocated = proofs[0].module.clone();
    for table in &mut relocated.tables {
        table.address = 0x8000;
    }
    let second = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(11),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module: relocated,
    }];
    engine.learn_owned_proofs(&mut pins, &second);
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
        .expect("a live candidate builds over the learned tables");
    assert_eq!(
        candidate.modules.len(),
        1,
        "the transient scan's tables persist as a run-persistent scan input"
    );
    let harvested = &candidate.modules[0];
    assert_eq!(
        harvested.scanned.tables.len(),
        1,
        "the harvested table survives the bind"
    );
    assert_eq!(
        harvested.scanned.tables[0]
            .entries
            .iter()
            .map(|entry| entry.name)
            .collect::<Vec<_>>(),
        vec!["C_Initialize", "C_GetSlotList", "C_OpenSession"],
        "every in-object entry binds"
    );
    assert_eq!(
        harvested.scanned.interfaces.len(),
        1,
        "the harvested interface survives the bind"
    );
    assert!(
        !candidate.plan.slots.is_empty(),
        "the live plan attaches the harvested table functions"
    );
    sleeper.close();
}

/// Fix-round-1 twin helper: an owned-run engine whose E1 watch scan
/// (proving view 9, never admitted) decoded kryoptic-shaped tables
/// and staged them as run-persistent learned inputs. Unlike the
/// first twin's pins, the proof pins carry production per-view pin
/// ownership (scan pins always file their proving view's ownership
/// rows); without them view retirement is a no-op and the pin
/// lifetime below is untestable. Returns the backing dir (kept
/// alive), the sleeper (a custody guard, closed or dropped by the
/// caller), the engine, the proof's key and the provider path.
fn learned_tables_engine_with(
    decoder_abi: Option<scopekit_elf::ElfAbi>,
) -> (tempfile::TempDir, ParkedSleep, Engine, ObjectKey, String) {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    let dir = tempfile::tempdir().expect("learned backing dir");
    let backing = dir.path().join("libgetteronly.so");
    std::fs::write(&backing, "p11scope-fixture:getter-only-provider-bytes").expect("write backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"ef".repeat(32));
    let pin = pins.pinned().next().expect("one pin");
    let key = pin.key;
    let object = pin.id;
    let path = backing.to_string_lossy().into_owned();
    record_scan_ownership(&mut pins, ProcessViewId::for_test(9), key, &path);
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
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
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(9);
    module.decoder_abi = decoder_abi;
    module.path = path.clone();
    module.exports = vec![
        "C_GetFunctionList".into(),
        "C_GetInterface".into(),
        "C_GetInterfaceList".into(),
    ];
    module.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: ["C_Initialize", "C_GetSlotList", "C_OpenSession"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| ScannedEntry {
                name,
                object: key,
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
    module.interfaces = vec![ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    }];
    // Synthetic entries use fake offsets; prove them so the strict live bind
    // accepts the learned tables.
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&module));
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the scan-proven file still stages"
    );
    (dir, sleeper, engine, key, path)
}

/// Builds one live candidate over `engine`'s committed pins and
/// learned store and returns its bound module count.
fn learned_candidate_module_count(engine: &mut Engine) -> usize {
    engine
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
        .expect("a live candidate builds over the learned tables")
        .modules
        .len()
}

/// A run-persistent learned module keeps its own bindable pins after
/// its transient proving view retires: the harvested pins must not
/// be owned by the proving view id.
#[test]
fn learned_tables_survive_proving_view_retirement() {
    let (_dir, sleeper, mut engine, _key, _path) =
        learned_tables_engine_with(Some(scopekit_elf::ElfAbi::Lp64));
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "baseline: the learned module binds before retirement"
    );
    assert!(
        engine
            .publish.pinned
            .retire_view_only_if_proven_gone(ProcessViewId::for_test(9), RetirementProof::Exited)
            .is_some(),
        "the proving view owned pins to retire"
    );
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the learned module re-binds after its proving view retires"
    );
    sleeper.close();
}

/// A candidate commit must not drop run-persistent learned-table pins
/// harvested after the candidate cloned committed pins: the apply path
/// harvests into committed pins while the candidate predates the
/// harvest, so a plain overwrite unbinds the run-learned modules on
/// the next gap tick and retires every slot.
#[test]
fn run_learned_harvest_aliases_survive_candidate_commit() {
    let (_dir, sleeper, mut engine, key, path) = learned_tables_engine_with(None);
    // Post-clobber steady state: the store kept its module while an
    // earlier commit dropped the reserved aliases.
    assert!(
        engine
            .publish.pinned
            .retire_view_only_if_proven_gone(Engine::RUN_LEARNED_VIEW_ID, RetirementProof::Exited)
            .is_some(),
        "the fixture harvest filed reserved aliases to strip"
    );
    // Tick assembly clones committed pins before the new harvest.
    let mut candidate_pins = engine.publish.pinned.clone();
    // A later prover re-proves the same file (same identity; the
    // generation-local addresses normalize away at harvest).
    let mut module = engine.learn.run_learned_modules[0].clone();
    module.view = ProcessViewId::for_test(9);
    let object = candidate_pins
        .id_for_scanned(&module, key, &path)
        .expect("the proving view still owns the file pre-gap");
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    // Production apply harvests with the candidate pins
    // (apply_candidate_inner passes &mut candidate.pinned).
    engine.learn_owned_proofs(&mut candidate_pins, &proofs);
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the re-harvest binds pre-commit"
    );
    // Production finalize installs the pre-harvest candidate clone.
    engine.publish.pinned = candidate_pins;
    // Churn gap: the proving view retires with no successor.
    assert!(
        engine
            .publish.pinned
            .retire_view_only_if_proven_gone(ProcessViewId::for_test(9), RetirementProof::Exited)
            .is_some(),
        "the proving view owned pins to retire"
    );
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the harvested aliases survive the commit and still bind with no live owner"
    );
    sleeper.close();
}

/// The recycled-id shape: the released proving view id is reused by
/// an unrelated file's scan pins and then retired. The learned
/// module's pins must not retire with the reused id.
#[test]
fn learned_tables_survive_proving_view_reuse_and_retirement() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let (dir, sleeper, mut engine, _key, _path) =
        learned_tables_engine_with(Some(scopekit_elf::ElfAbi::Lp64));
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "baseline: the learned module binds before reuse"
    );
    let other = dir.path().join("libunrelated.so");
    std::fs::write(&other, "p11scope-fixture:unrelated-provider-bytes").expect("write other");
    let mut pins = real_scan_pin(&other, None, 400, &"cd".repeat(32));
    let other_key = pins.pinned().next().expect("one pin").key;
    let other_path = other.to_string_lossy().into_owned();
    record_scan_ownership(&mut pins, ProcessViewId::for_test(9), other_key, &other_path);
    let _ = engine.publish.pinned.absorb(pins);
    assert!(
        engine
            .publish.pinned
            .retire_view_only_if_proven_gone(ProcessViewId::for_test(9), RetirementProof::Exited)
            .is_some(),
        "the reused view owned pins to retire"
    );
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the learned module re-binds after its proving view id is reused and retired"
    );
    sleeper.close();
}

/// The refresh shape: the proving view id is reused and its pins
/// replaced by a scan that maps nothing of the learned file. The
/// learned module must still re-bind.
#[test]
fn learned_tables_survive_proving_view_refresh() {
    let (_dir, sleeper, mut engine, _key, _path) =
        learned_tables_engine_with(Some(scopekit_elf::ElfAbi::Lp64));
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "baseline: the learned module binds before the refresh"
    );
    let _ = engine.publish.pinned.replace_view_pins_proven(
        ProcessViewId::for_test(9),
        PinnedObjects::empty(),
        &[],
        RetirementProof::IdentityChanged,
    );
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the learned module re-binds after its proving view refreshes without it"
    );
    sleeper.close();
}

/// A learned module that cannot bind files the dedicated finite
/// learned-tables row (named, counted, surviving projection), not a
/// path-carrying skip that collapses to the generic discovery row.
#[test]
fn learned_table_bind_loss_files_the_dedicated_counted_row() {
    let (_dir, sleeper, mut engine, _key, _path) =
        learned_tables_engine_with(Some(scopekit_elf::ElfAbi::Lp64));
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "baseline: the learned module binds before identity loss"
    );
    // Catastrophic identity loss: every committed pin is gone, so the
    // learned module cannot bind whatever the pin lifetime does.
    engine.publish.pinned = PinnedObjects::empty();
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
        .expect("a live candidate builds over the unbound learned tables");
    assert!(
        candidate.modules.is_empty(),
        "the pin-less learned module binds nothing"
    );
    let row = crate::discovery::scan::Skipped {
        subject: "learned provider file".into(),
        reason:
            "a learned provider's tables lost their pinned identity; its calls were not observed"
                .into(),
    };
    assert!(
        engine.publish.counters.object_skips.contains(&row),
        "the bind loss is counted: {:?}",
        engine.publish.counters.object_skips,
    );
    assert!(
        candidate.plan.skipped.contains(&row),
        "the bind loss publishes into the candidate plan: {:?}",
        candidate.plan.skipped,
    );
    let projected = crate::render::capture_skipped_out(&row);
    assert_eq!(projected.name, "learned provider file");
    assert_eq!(
        projected.reason,
        "a learned provider's tables lost their pinned identity; its calls were not observed"
    );
    sleeper.close();
}

/// A learned module whose scan-time decoder ABI disagrees with its
/// retained pinned identity files the same dedicated counted row as
/// total identity loss: its tables bind nothing either, and a
/// path-carrying skip would collapse to the generic discovery row.
#[test]
fn learned_table_abi_mismatch_files_the_dedicated_counted_row() {
    let (_dir, sleeper, mut engine, _key, _path) =
        learned_tables_engine_with(Some(scopekit_elf::ElfAbi::Lp64));
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "baseline: the learned module binds before the ABI disagrees"
    );
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "the store holds the one learned module to disagree"
    );
    // The retained pins stay Lp64; only the module's scan-time
    // decoder ABI flips, as after a re-pinned or replaced object.
    engine.learn.run_learned_modules[0].decoder_abi = Some(scopekit_elf::ElfAbi::Ilp32);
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
        .expect("a live candidate builds over the ABI-mismatched learned tables");
    assert!(
        candidate.modules.is_empty(),
        "the ABI-mismatched learned module binds nothing"
    );
    let row = crate::discovery::scan::Skipped {
        subject: "learned provider file".into(),
        reason:
            "a learned provider's tables lost their pinned identity; its calls were not observed"
                .into(),
    };
    assert!(
        engine.publish.counters.object_skips.contains(&row),
        "the ABI bind loss is counted: {:?}",
        engine.publish.counters.object_skips,
    );
    assert!(
        candidate.plan.skipped.contains(&row),
        "the ABI bind loss publishes into the candidate plan: {:?}",
        candidate.plan.skipped,
    );
    let projected = crate::render::capture_skipped_out(&row);
    assert_eq!(projected.name, "learned provider file");
    assert_eq!(
        projected.reason,
        "a learned provider's tables lost their pinned identity; its calls were not observed"
    );
    sleeper.close();
}

/// The table-harvest cap refuses loudly: past 32 learned table
/// modules the refusal counts in `learned_cap_skipped` and names the
/// table cap, not the file cap. The store fills directly so the file
/// queue stays short: the file path must not refuse (and must still
/// stage) while the tables refuse.
#[test]
fn run_learned_table_harvest_cap_refusal_is_counted_and_named() {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    let (dir, sleeper, mut engine, _key, _path) =
        learned_tables_engine_with(Some(scopekit_elf::ElfAbi::Lp64));
    assert_eq!(engine.learn.run_learned_modules.len(), 1);
    let cap = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP;
    for index in 1..cap {
        let mut filler = fixture_module(engine.learn.run_learned_modules[0].key);
        filler.key.inode += index as u64;
        filler.path = format!("/tmp/cap-fill-{index}.so");
        filler.view = Engine::RUN_LEARNED_VIEW_ID;
        engine.learn.run_learned_modules.push(filler);
    }
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        cap,
        "the store fills to its cap"
    );
    assert_eq!(
        engine.learned_cap_skipped_for_test(),
        0,
        "no refusal below the cap"
    );
    let backing = dir.path().join("libcapover.so");
    std::fs::write(&backing, "p11scope-fixture:cap-over").expect("write over-cap backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"12".repeat(32));
    let pin = pins.pinned().next().expect("one pin");
    let key = pin.key;
    let object = pin.id;
    let path = backing.to_string_lossy().into_owned();
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(99);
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
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(99),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        cap,
        "the over-cap tables do not grow the store"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        2,
        "the refused tables do not block the file: it still stages"
    );
    assert_eq!(
        engine.learned_cap_skipped_for_test(),
        1,
        "the table-cap refusal counts like the file cap"
    );
    let row = crate::discovery::scan::Skipped {
        subject: "learned provider file".into(),
        reason: "table learning reached its 32-module per-capture cap; further provider tables were not learned"
            .into(),
    };
    assert!(
        engine.publish.counters.object_skips.contains(&row),
        "the refusal names the table cap, not the file cap: {:?}",
        engine.publish.counters.object_skips,
    );
    sleeper.close();
}

/// Outside `--pid` a learned-entry misfire is host-wide: only
/// `--pid` links name the target pid (`select_session_backend`;
/// cgroup and system links name pid 0). This pins the last gate
/// before those links: an unproven learned entry is refused at the
/// live bind — under the owned-run cgroup flow that harvests it
/// and under a system-scope bind of the same store — while its
/// proven sibling binds into a slot in the same candidate.
#[test]
fn live_candidate_refuses_unproven_learned_entries_before_attach_in_host_wide_scopes() {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    let dir = tempfile::tempdir().expect("learned backing dir");
    let backing = dir.path().join("libgetteronly.so");
    std::fs::write(&backing, "p11scope-fixture:getter-only-provider-bytes").expect("write backing");
    let mut pins = real_scan_pin(&backing, None, 400, &"ef".repeat(32));
    own_all_raws(&mut pins);
    let pin = pins.pinned().next().expect("one pin");
    let key = pin.key;
    let object = pin.id;
    let me = std::process::id();
    let sleeper = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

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
    let path = backing.to_string_lossy().into_owned();
    let mut module = fixture_module(key);
    module.path = path.clone();
    module.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: ["C_Initialize", "C_GetSlotList", "C_OpenSession"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| ScannedEntry {
                name,
                object: key,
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
    // Only the first offset proves: the control that must bind.
    let mut proven_only = module.clone();
    proven_only.tables[0].entries.truncate(1);
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&proven_only));
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(9),
        path: path.clone(),
        object,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "the learned tables really flow into the store"
    );
    for (label, scope) in [("cgroup", None), ("system", Some(Scope::System))] {
        // A production --system engine never harvests
        // (`learn_owned_proofs` no-ops outside owned runs); the
        // flip simulates learned tables reaching a system-scope
        // bind and pins that the bind refuses identically there.
        if let Some(scope) = scope {
            engine.inputs.scope = scope;
        }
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
            .expect("a live candidate builds over the learned tables");
        assert_eq!(
            candidate.modules.len(),
            1,
            "the {label} candidate keeps the learned module shell"
        );
        let entries = &candidate.modules[0].scanned.tables[0].entries;
        assert_eq!(
            entries.iter().map(|entry| entry.name).collect::<Vec<_>>(),
            vec!["C_Initialize"],
            "only the proven learned entry binds in {label} scope: {entries:?}"
        );
        let skips = &engine.publish.counters.object_skips;
        assert!(
            skips
                .iter()
                .any(|skip| skip.subject == crate::render::LEARNED_SKIP_SUBJECT
                    && skip.reason == crate::render::LEARNED_TABLE_UNBOUND_REASON),
            "the unproven learned entries name the learned input in {label} scope: {skips:?}"
        );
        let unpinned = &candidate.modules[0].scanned.tables[0].unpinned;
        for name in ["C_GetSlotList", "C_OpenSession"] {
            assert!(
                unpinned
                    .iter()
                    .any(|skip| skip.subject == name && skip.reason.contains("not attached")),
                "the unproven learned {name} keeps its entry row in {label} scope: {unpinned:?}"
            );
        }
        assert!(
            candidate
                .plan
                .slots
                .iter()
                .any(|slot| slot.file_offset == 0x1000),
            "the proven entry keeps its {label} attach slot: {:?}",
            candidate.plan.slots
        );
        assert!(
            !candidate
                .plan
                .slots
                .iter()
                .any(|slot| slot.file_offset == 0x1010 || slot.file_offset == 0x1020),
            "no {label} attach slot for refused learned entries: {:?}",
            candidate.plan.slots
        );
    }
    sleeper.close();
}

/// A learned table is evidence about one generation of its file:
/// the harvest union key carries no digest, so a proof from a NEW
/// generation (same key after an in-place rewrite or inode reuse)
/// must not union into the older generation's stored module. It
/// refuses loudly with the finite replaced-file reason (no schema
/// change), the stored module stays intact, and the old
/// generation keeps binding against its own pins.
#[test]
fn run_learned_harvest_refuses_tables_from_a_new_file_generation() {
    use crate::discovery::identity::test_fixture::{module as fixture_module, real_scan_pin};
    let (dir, sleeper, mut engine, key, path) =
        learned_tables_engine_with(Some(scopekit_elf::ElfAbi::Lp64));
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "baseline: the old generation binds"
    );
    // The new generation: the same key (the same file), a new
    // digest, and new tables that must never join the old module.
    let backing = dir.path().join("libgetteronly.so");
    let mut pins = real_scan_pin(&backing, None, 400, &"ab".repeat(32));
    // The new generation's scan owns its raw under the proving view.
    own_all_raws_under(&mut pins, ProcessViewId::for_test(11));
    let pin = pins.pinned().next().expect("one pin");
    assert_eq!(pin.key, key, "the generations share the union key");
    let mut module = fixture_module(key);
    module.view = ProcessViewId::for_test(11);
    module.path = path.clone();
    module.decoder_abi = Some(scopekit_elf::ElfAbi::Lp64);
    module.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_NewGeneration",
            object: key,
            object_path: path.clone(),
            file_offset: 0x2000,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    let proofs = vec![OwnedLearnProof {
        view: ProcessViewId::for_test(11),
        path: path.clone(),
        object: pin.id,
        loader_exe: None,
        loader_unknown_reason: Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON),
        module,
    }];
    engine.learn_owned_proofs(&mut pins, &proofs);
    assert_eq!(
        engine.learn.run_learned_modules.len(),
        1,
        "the new generation files no module beside the old one"
    );
    let stored = &engine.learn.run_learned_modules[0];
    assert!(
        !stored
            .tables
            .iter()
            .flat_map(|table| &table.entries)
            .any(|entry| entry.name == "C_NewGeneration"),
        "the new generation's tables never union into the old module: {:?}",
        stored.tables
    );
    assert_eq!(
        stored
            .tables
            .iter()
            .flat_map(|table| &table.entries)
            .map(|entry| entry.name)
            .collect::<Vec<_>>(),
        vec!["C_Initialize", "C_GetSlotList", "C_OpenSession"],
        "the old generation's tables stay intact"
    );
    let row = crate::discovery::scan::Skipped {
        subject: "learned provider file".into(),
        reason: "a provider file was replaced or deleted before staging; it was not learned".into(),
    };
    assert!(
        engine.publish.counters.object_skips.contains(&row),
        "the generation refusal is loud and counted: {:?}",
        engine.publish.counters.object_skips,
    );
    let projected = crate::render::capture_skipped_out(&row);
    assert_eq!(projected.name, "learned provider file");
    assert_eq!(
        projected.reason,
        "a provider file was replaced or deleted before staging; it was not learned",
        "the refusal keeps the closed learned vocabulary (no schema change)"
    );
    assert_eq!(
        engine.learned_cap_skipped_for_test(),
        0,
        "a generation refusal is not a cap refusal"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the refused tables do not duplicate the staged file"
    );
    assert_eq!(
        learned_candidate_module_count(&mut engine),
        1,
        "the old generation still binds against its own pins"
    );
    sleeper.close();
}
