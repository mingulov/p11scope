
// Handle-table Task 2 twins: live tails + refresh-rescan through acquire().

/// Fill `engine`'s table with `count` live rows over fresh tempfiles.
/// Dropping the returned shares frees the rows.
fn fill_handle_table_for_test(
    engine: &mut Engine,
    dir: &std::path::Path,
    count: usize,
) -> Vec<crate::discovery::handle_table::Held> {
    let mut live = Vec::new();
    for n in 0..count {
        fill_handle_table_row_for_test(engine, dir, n, &mut live);
    }
    live
}

/// Fill `engine`'s table up to `cap` (setting it first) with live rows
/// over fresh tempfiles. Setup scans may have filed rows already; only
/// the remaining room fills.
fn fill_handle_table_to_cap_for_test(
    engine: &mut Engine,
    dir: &std::path::Path,
    cap: usize,
) -> Vec<crate::discovery::handle_table::Held> {
    engine.set_table_cap_for_test(cap);
    let mut live = Vec::new();
    let mut n = 0;
    while engine.handles.handle_table.len() < cap {
        assert!(
            n < cap + 100,
            "prefill stuck: len {} never reaches cap {cap}",
            engine.handles.handle_table.len()
        );
        fill_handle_table_row_for_test(engine, dir, n, &mut live);
        n += 1;
    }
    live
}

fn fill_handle_table_row_for_test(
    engine: &mut Engine,
    dir: &std::path::Path,
    n: usize,
    live: &mut Vec<crate::discovery::handle_table::Held>,
) {
    let path = dir.join(format!("fill{n:04}.so"));
    std::fs::write(&path, format!("fill-{n}")).unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let maps = ObjectKey {
        device: Device {
            major: u64::from(libc::major(metadata.dev())),
            minor: u64::from(libc::minor(metadata.dev())),
        },
        inode: metadata.ino(),
    };
    let proved = crate::discovery::identity::ProvedEntry::for_test(
        std::fs::File::open(&path).unwrap(),
        maps,
        &format!("fill-{n:04}"),
        None,
    );
    let crate::discovery::identity::ProvedEntry { file, meta } = proved;
    match engine.handles.handle_table.acquire(
        file,
        &meta,
        crate::discovery::handle_table::DeferredReason::Live,
    ) {
        crate::discovery::handle_table::AcquireOutcome::Held(held) => {
            assert!(held.inserted);
            live.push(held);
        }
        crate::discovery::handle_table::AcquireOutcome::Deferred(reason) => {
            panic!("prefill admits: deferred with {reason:?}")
        }
    }
}

/// B1 stop-pass twin: with the table full, a live publication acquires
/// nothing, applies nothing, drops its phase-1 pins and returns the
/// record for restore; after release the retry admits.
#[test]
fn handle_table_live_publication_defers_whole_on_budget_wait() {
    use crate::discovery::identity::open_view_object_cached;
    use crate::process::MountTableCache;
    let mut engine = Engine::empty();
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    engine.view_table.views.push(view);
    // Cap 2, one live row: the first target fits, the second trips.
    engine.set_table_cap_for_test(2);
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_for_test(&mut engine, dir.path(), 1);
    // Two pinnable targets with production-resolved keys.
    let bytes = std::fs::read("/bin/true").unwrap();
    let mut budget = CaptureWorkBudget::default();
    let mut mounts = MountTableCache::default();
    let mut entries = Vec::new();
    for n in 0..2 {
        let path = dir.path().join(format!("target{n}.so"));
        std::fs::write(&path, &bytes).unwrap();
        let (_file, key) =
            open_view_object_cached(&engine.view_table.views[0], &path, &mut mounts, &mut budget).unwrap();
        entries.push(ScannedEntry {
            name: "C_Initialize",
            object: key,
            object_path: path.to_str().unwrap().to_string(),
            file_offset: 0x1000,
        });
    }
    let table = ScannedTable {
        version: (2, 40),
        walk: "full",
        entries,
        null_entries: Vec::new(),
        unpinned: Vec::new(),
        address: 0,
        file_offset: None,
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    };
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    record.pid_tgid = u64::from(std::process::id()) << 32;
    record.hook_ts_ns = 1_000_000;
    let mut session = ScriptedSession::default();
    let modules_before = engine.publish.modules.len();
    let outcome = engine
        .apply_unowned_publication(
            table.clone(),
            true,
            0,
            &record,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            "live export discovery",
        )
        .unwrap();
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::HandlesDeferred),
        "a full table defers the publication whole: {outcome:?}"
    );
    assert_eq!(engine.publish.modules.len(), modules_before, "no target applied");
    // The first target's phase-1 pins were dropped: their row is dead.
    let stats = engine.handles.handle_table.prune(usize::MAX);
    assert_eq!((stats.reaped, stats.pending), (1, 0));
    assert_eq!(engine.handles.handle_table.len(), 1);
    // Retry after release admits.
    engine.set_table_cap_for_test(1000);
    let outcome = engine
        .apply_unowned_publication(
            table,
            true,
            0,
            &record,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            "live export discovery",
        )
        .unwrap();
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::Applied { .. }),
        "the retry admits after release: {outcome:?}"
    );
    assert!(engine.handles.handle_table.len() > 1, "the retry files the targets");
    drop(live);
}

/// B1 restore twin: a deferred record plus the unprocessed rest restore
/// at the head of the pending FIFO in order, with exactly one wait gap.
#[test]
fn handle_table_deferred_record_restores_at_head_with_one_gap() {
    let mut engine = Engine::empty();
    engine.intake.pending_discovery_records =
        vec![queued_record_with_case(10), queued_record_with_case(11)];
    let gaps_before = engine.publish.counters.object_skips.len();
    engine.restore_handles_deferred(
        queued_record_with_case(1),
        vec![queued_record_with_case(2), queued_record_with_case(3)],
    );
    let order: Vec<u8> = engine
        .intake.pending_discovery_records
        .iter()
        .map(|queued| queued.record.case_id)
        .collect();
    assert_eq!(order, vec![1, 2, 3, 10, 11]);
    let gaps = &engine.publish.counters.object_skips[gaps_before..];
    assert_eq!(gaps.len(), 1, "exactly one gap row");
    assert_eq!(gaps[0].subject, "library handles");
    assert!(
        gaps[0].reason.contains("deferred to the next tick"),
        "the gap names the wait: {:?}",
        gaps[0].reason
    );
}

/// B2/F2 core twin: with the table full, a validated loader scan files
/// nothing, commits nothing, drops its pins and defers for its caller
/// to re-park.
#[test]
fn handle_table_loader_scan_defers_whole_on_budget_wait() {
    const TEST: &str =
        "discovery::engine::tests::handle_table_loader_scan_defers_whole_on_budget_wait";
    if !crate::test_support::isolation::enter(TEST, "e07-handle-table-budget") {
        return;
    }
    let provider = E07Provider::dlopen();
    let mut engine = e07_engine();
    engine.inputs.module_hints = vec![provider.path.clone()];
    let view_id = engine.view_table.views[0].id();
    let context = e07_loader_context(&mut engine, view_id);
    engine.set_table_cap_for_test(2);
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_for_test(&mut engine, dir.path(), 1);
    let modules_before = engine.publish.modules.clone();
    let mut session = ScriptedSession::default();
    let mut additions = true;
    let mut pending = PendingViewRetirements::new();
    let outcome = e07_rescan(
        &mut engine,
        &mut session,
        context,
        &mut additions,
        &mut pending,
    );
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::LoaderScanDeferred),
        "a full table defers the loader scan whole: {outcome:?}"
    );
    assert_eq!(engine.publish.modules, modules_before, "nothing committed");
    let _ = engine.handles.handle_table.prune(usize::MAX);
    assert_eq!(
        engine.handles.handle_table.len(),
        1,
        "the dropped pins freed their rows"
    );
    drop(live);
}

/// B2 site-1 twin: a deferred arm catch-up re-parks its key and files
/// one gap; nothing is lost.
#[test]
fn handle_table_loader_arm_catchup_reparks_on_budget_wait() {
    let (_fixture, mut engine, mut session, key) = loader_arm_catchup_route();
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_before = engine.publish.counters.object_skips.len();
    let outcome = service_arm_catchup_only(&mut engine, &mut session, true, false);
    assert!(
        matches!(
            outcome,
            DiscoveryRecordOutcome::Applied {
                changed: false,
                required_complete: false,
            }
        ),
        "the catch-up defers with work outstanding: {outcome:?}"
    );
    assert!(
        engine.loader.pending_loader_arm_scans.contains(&key),
        "the context re-parks for the next service"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        1,
        "exactly one gap row"
    );
    drop(live);
}

/// B2 site-2 twin: a deferred loader-scan catch-up re-parks its key
/// with its stamps untouched, and files one gap.
#[test]
fn handle_table_loader_scan_catchup_reparks_with_stamps_on_budget_wait() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    record.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    let (key, stamps) = engine
        .loader.pending_loader_scans
        .iter()
        .next()
        .map(|(key, stamps)| (*key, *stamps))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_before = engine.publish.counters.object_skips.len();
    let due: BTreeSet<PendingLoaderScanKey> = engine.loader.pending_loader_scans.keys().copied().collect();
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let outcome = engine
        .service_pending_loader_scans(
            due,
            &mut session,
            &mut additions_allowed,
            &mut pending_views,
        )
        .unwrap();
    assert!(
        matches!(
            &outcome,
            DiscoveryRecordOutcome::Applied {
                required_complete: false,
                ..
            }
        ),
        "the catch-up defers with work outstanding: {outcome:?}"
    );
    assert_eq!(
        engine.loader.pending_loader_scans.get(&key),
        Some(&stamps),
        "the context re-parks with its stamps untouched"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        1,
        "exactly one gap row"
    );
    drop(live);
}
