
#[test]
fn reconciliation_commit_keeps_a_newer_requested_refresh_pending() {
    let mut fixture = DiscoveryLifecycleFixture::start();
    let pid = fixture.pid();
    let mut engine = pid_scoped_engine(pid);
    let mut guard = ScriptedImage(ImageCheck::Exact);
    let owner = open_pid_owner(&mut engine, pid, &mut guard);

    // Epoch 1: prepared before the provider is mapped.
    engine
        .request_inventory_refresh(owner, RefreshCause::Periodic)
        .unwrap();
    let lease_one = engine.acquire_inventory_scan(owner).unwrap();
    let window_one = engine
        .budget
        .begin_window(WindowId::new(0), u64::MAX)
        .unwrap();
    let checkpoint_one = engine.budget.checkpoint(window_one.clone()).unwrap();
    let first_receipt = engine.scan_inventory_owner(&lease_one, &mut guard).unwrap();
    engine.budget.finish_scan(checkpoint_one).unwrap();
    engine.budget.finish_window(window_one).unwrap();
    let first_complete = receipt_is_complete(&first_receipt, "epoch-1");
    assert!(
        first_complete,
        "epoch-1 receipt must be Complete; an AdditionsOnly receipt here requires test redesign"
    );
    let first_prepared = engine
        .prepare_inventory_reconciliation(first_receipt, &mut guard)
        .unwrap();
    assert!(
        first_prepared.candidate().modules.is_empty(),
        "the epoch-1 reconciliation must stage no provider facts"
    );
    engine.release_inventory_scan(&lease_one).unwrap();

    // The provider really loads; epoch 2 is requested but not serviced yet.
    fixture.load();
    engine
        .request_inventory_refresh(owner, RefreshCause::LoaderHint)
        .unwrap();

    // Committing epoch 1 with a newer request outstanding succeeds and
    // keeps the newer refresh pending with its dirty causes.
    let first_commit = engine
        .commit_inventory_reconciliation(first_prepared, &mut guard)
        .unwrap();
    assert_eq!(first_commit.owner, owner);
    assert_eq!(first_commit.complete, first_complete);
    assert_eq!(first_commit.serviced_epoch, 1);
    assert!(first_commit.refresh_pending);
    let pending_epochs = engine.inventory_owner_epochs(owner).unwrap();
    assert_eq!(pending_epochs.requested, 2);
    assert_eq!(pending_epochs.serviced, 1);
    assert_eq!(
        pending_epochs.dirty, 3,
        "Periodic and LoaderHint causes stay dirty"
    );
    assert_eq!(
        engine.inventory_last_complete(owner).unwrap(),
        if first_complete { Some(0) } else { None }
    );

    // The later epoch-2 scan really runs and commits: same-epoch success
    // retains the new provider facts and clears only serviced work.
    let lease_two = engine.acquire_inventory_scan(owner).unwrap();
    let window_two = engine
        .budget
        .begin_window(WindowId::new(1), u64::MAX)
        .unwrap();
    let checkpoint_two = engine.budget.checkpoint(window_two.clone()).unwrap();
    let second_receipt = engine.scan_inventory_owner(&lease_two, &mut guard).unwrap();
    engine.budget.finish_scan(checkpoint_two).unwrap();
    engine.budget.finish_window(window_two).unwrap();
    let second_complete = receipt_is_complete(&second_receipt, "epoch-2");
    assert!(
        second_complete,
        "epoch-2 receipt must be Complete; an AdditionsOnly receipt here requires test redesign"
    );
    let second_prepared = engine
        .prepare_inventory_reconciliation(second_receipt, &mut guard)
        .unwrap();
    let second_commit = engine
        .commit_inventory_reconciliation(second_prepared, &mut guard)
        .unwrap();
    engine.release_inventory_scan(&lease_two).unwrap();

    assert_eq!(second_commit.owner, owner);
    assert_eq!(second_commit.complete, second_complete);
    assert_eq!(second_commit.serviced_epoch, 2);
    assert!(!second_commit.refresh_pending);
    assert_actual_provider_facts(
        &engine.publish.modules,
        fixture.provider_path(),
        "epoch-2 committed",
    );
    let settled_epochs = engine.inventory_owner_epochs(owner).unwrap();
    assert_eq!(settled_epochs.requested, 2);
    assert_eq!(settled_epochs.serviced, 2);
    assert_eq!(settled_epochs.dirty, 0);
    assert_eq!(
        engine.inventory_last_complete(owner).unwrap(),
        if first_complete || second_complete {
            Some(0)
        } else {
            None
        }
    );
}

/// Owner-scan invariant twin (extends the mixed-capture `len <= cap`
/// invariant to the inventory owner site, which needs an Inventory
/// engine): a six-module owner scan against a cap-6 table prefilled
/// with four live rows admits exactly the two rows of headroom, then
/// refuses through the acquiring funnel — the table holds the cap, the
/// receipt stays partial with its named budget gap, and the stop
/// counts. Never a silent over-cap adoption.
#[test]
fn handle_table_owner_scan_holds_len_within_cap() {
    use std::os::unix::fs::MetadataExt as _;
    const CAP: usize = 6;
    const PREFILL: usize = 4;
    const MODULES: usize = 6;
    let mut engine = engine(2, 1);
    engine.set_table_cap_for_test(CAP);
    // Prefill the shared table with live rows over fresh tempfiles,
    // leaving two rows of headroom. Dropping the shares frees them.
    let dir = tempfile::tempdir().unwrap();
    let mut live = Vec::new();
    for n in 0..PREFILL {
        let path = dir.path().join(format!("fill{n:02}.so"));
        std::fs::write(&path, format!("fill-{n}")).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let maps = scopekit_procfs::maps::ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = crate::discovery::identity::ProvedEntry::for_test(
            std::fs::File::open(&path).unwrap(),
            maps,
            &format!("fill-{n:02}"),
            None,
        );
        let crate::discovery::identity::ProvedEntry { file, meta } = proved;
        match engine.handle_table_mut().acquire(
            file,
            &meta,
            crate::discovery::handle_table::DeferredReason::Live,
        ) {
            crate::discovery::handle_table::AcquireOutcome::Held(held) => {
                assert!(held.inserted);
                live.push(held);
            }
            crate::discovery::handle_table::AcquireOutcome::Deferred(reason) => {
                panic!("prefill must admit below the cap: {reason:?}")
            }
        }
    }
    let owner = open(&mut engine);
    // Six pinnable scan modules: copies of fixed bytes under distinct
    // paths, each keyed by the production maps-comparable resolution,
    // so the pin path's own identity guard passes and the twin
    // exercises only the table funnel.
    let modules = {
        let view = engine
            .view_table.views
            .iter()
            .find(|view| view.id() == owner)
            .expect("the opened owner retains its view");
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut mounts = crate::process::MountTableCache::default();
        // Fixture key resolution spends a throwaway budget, never the
        // engine's: the scan under test must meet a fresh budget.
        let mut fixture_budget = crate::discovery::scan::CaptureWorkBudget::default();
        let mut modules = Vec::new();
        for n in 0..MODULES {
            let path = dir.path().join(format!("lib{n:02}.so"));
            std::fs::write(&path, &bytes).unwrap();
            let (_file, key) = crate::discovery::identity::open_view_object_cached(
                view,
                &path,
                &mut mounts,
                &mut fixture_budget,
            )
            .unwrap();
            let mut module = crate::discovery::identity::test_fixture::module(key);
            module.view = view.id();
            module.mount_namespace = view.mount_namespace();
            module.key = key;
            module.path = path.to_str().unwrap().to_string();
            module.tables = Vec::new();
            modules.push(module);
        }
        modules
    };
    let mut guard = ScriptedImage(ImageCheck::Exact);
    let lease = engine.acquire_inventory_scan(owner).unwrap();
    let window = engine
        .budget
        .begin_window(WindowId::new(0), u64::MAX)
        .unwrap();
    let checkpoint = engine.budget.checkpoint(window.clone()).unwrap();
    let receipt = engine
        .scan_inventory_owner_with(&lease, &mut guard, |_, _, _| {
            Ok(ScanOutcome::Scanned {
                modules,
                skipped: Vec::new(),
                scan_ms: 0,
            })
        })
        .unwrap();
    engine.budget.finish_scan(checkpoint).unwrap();
    engine.budget.finish_window(window).unwrap();
    assert!(
        engine.handles.handle_table.len() <= CAP,
        "the owner scan holds the cap: {} rows over cap {CAP}",
        engine.handles.handle_table.len()
    );
    let ScanReceipt::AdditionsOnly(facts) = receipt else {
        panic!("a deferred owner scan stays partial, never complete");
    };
    assert_eq!(
        facts.modules.len(),
        MODULES,
        "all six modules reach the pin loop"
    );
    assert_eq!(
        facts.pins.pinned().count(),
        CAP - PREFILL,
        "exactly the headroom pins before the stop"
    );
    assert_eq!(
        engine.handles.handle_table.stats().admits,
        (PREFILL + CAP - PREFILL) as u64,
        "prefill plus headroom admit, nothing more"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
                && skip
                    .reason
                    .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
        }),
        "the stop files its named budget gap: {:?}",
        engine.publish.counters.object_skips
    );
    // Downstream: the partial receipt prepares and commits as
    // incomplete, preserving prior claims instead of certifying
    // absence.
    let prepared = engine
        .prepare_inventory_reconciliation(ScanReceipt::AdditionsOnly(facts), &mut guard)
        .unwrap();
    let commit = engine
        .commit_inventory_reconciliation(prepared, &mut guard)
        .unwrap();
    engine.release_inventory_scan(&lease).unwrap();
    assert!(!commit.complete, "the deferred commit stays incomplete");
    drop(live);
}

/// Owner-scan budget-only twin: the same stopped owner scan as the
/// invariant twin above, but the scan also reports a non-budget skip
/// (an unmatched `--module` hint, the production shape). The budget
/// stop still files its named gap; the non-budget skip stays where
/// it always was — dropped, never newly published.
#[test]
fn handle_table_owner_scan_files_only_budget_stop_rows() {
    use std::os::unix::fs::MetadataExt as _;
    const CAP: usize = 6;
    const PREFILL: usize = 4;
    const MODULES: usize = 6;
    let mut engine = engine(2, 1);
    engine.set_table_cap_for_test(CAP);
    let dir = tempfile::tempdir().unwrap();
    let mut live = Vec::new();
    for n in 0..PREFILL {
        let path = dir.path().join(format!("fill{n:02}.so"));
        std::fs::write(&path, format!("fill-{n}")).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let maps = scopekit_procfs::maps::ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = crate::discovery::identity::ProvedEntry::for_test(
            std::fs::File::open(&path).unwrap(),
            maps,
            &format!("fill-{n:02}"),
            None,
        );
        let crate::discovery::identity::ProvedEntry { file, meta } = proved;
        match engine.handle_table_mut().acquire(
            file,
            &meta,
            crate::discovery::handle_table::DeferredReason::Live,
        ) {
            crate::discovery::handle_table::AcquireOutcome::Held(held) => {
                assert!(held.inserted);
                live.push(held);
            }
            crate::discovery::handle_table::AcquireOutcome::Deferred(reason) => {
                panic!("prefill must admit below the cap: {reason:?}")
            }
        }
    }
    let owner = open(&mut engine);
    let modules = {
        let view = engine
            .view_table.views
            .iter()
            .find(|view| view.id() == owner)
            .expect("the opened owner retains its view");
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut mounts = crate::process::MountTableCache::default();
        let mut fixture_budget = crate::discovery::scan::CaptureWorkBudget::default();
        let mut modules = Vec::new();
        for n in 0..MODULES {
            let path = dir.path().join(format!("lib{n:02}.so"));
            std::fs::write(&path, &bytes).unwrap();
            let (_file, key) = crate::discovery::identity::open_view_object_cached(
                view,
                &path,
                &mut mounts,
                &mut fixture_budget,
            )
            .unwrap();
            let mut module = crate::discovery::identity::test_fixture::module(key);
            module.view = view.id();
            module.mount_namespace = view.mount_namespace();
            module.key = key;
            module.path = path.to_str().unwrap().to_string();
            module.tables = Vec::new();
            modules.push(module);
        }
        modules
    };
    let mut guard = ScriptedImage(ImageCheck::Exact);
    let lease = engine.acquire_inventory_scan(owner).unwrap();
    let window = engine
        .budget
        .begin_window(WindowId::new(0), u64::MAX)
        .unwrap();
    let checkpoint = engine.budget.checkpoint(window.clone()).unwrap();
    let receipt = engine
        .scan_inventory_owner_with(&lease, &mut guard, |_, _, _| {
            Ok(ScanOutcome::Scanned {
                modules,
                skipped: vec![crate::discovery::scan::Skipped {
                    subject: "/opt/hint-probe.so".into(),
                    reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.into(),
                }],
                scan_ms: 0,
            })
        })
        .unwrap();
    engine.budget.finish_scan(checkpoint).unwrap();
    engine.budget.finish_window(window).unwrap();
    let ScanReceipt::AdditionsOnly(_) = receipt else {
        panic!("a deferred owner scan stays partial, never complete");
    };
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
                && skip
                    .reason
                    .contains(crate::discovery::identity::PIN_BUDGET_STOP_DETAIL)
        }),
        "the stop files its named budget gap: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason == crate::discovery::scan::HINT_NOT_MAPPED_REASON }),
        "the non-budget scan skip is not newly published: {:?}",
        engine.publish.counters.object_skips
    );
    engine.release_inventory_scan(&lease).unwrap();
    drop(live);
}
