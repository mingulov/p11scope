
/// B2 site-3 twin: an announced scan that defers parks nothing new —
/// the key was already deferred, so no double insert — and files one gap.
#[test]
fn handle_table_announced_loader_scan_keeps_single_park_on_budget_wait() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    record.announced_count = 1;
    let gaps_before = engine.publish.counters.object_skips.len();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(
        engine.loader.pending_loader_scans.len(),
        1,
        "the announced key parks exactly once"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        1,
        "exactly one gap row"
    );
    drop(live);
}

/// B2 site-4 twin (resolving parked): a deferred memory scan re-inserts
/// its resolving stamps and files one gap.
#[test]
fn handle_table_loader_record_reparks_resolving_on_budget_wait() {
    let (_fixture, mut engine, context, mut record, mut session) = armed_seed_route(1);
    let view = engine.view_table.views[0].id();
    let key = PendingLoaderScanKey { view, context };
    engine.loader.pending_loader_scans.insert(key, (12345, 7));
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    record.announced_count = 0;
    let gaps_before = engine.publish.counters.object_skips.len();
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut deferred_mismatches = Vec::new();
    // Producer-counter authority for one direct record (the batch
    // machinery normally reads this from the session).
    engine.publish.counter_snapshot.loader_hits = 1;
    let outcome = engine
        .process_loader_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut additions_allowed,
            &mut pending_views,
            &mut deferred_mismatches,
        )
        .unwrap();
    assert!(
        matches!(outcome, DiscoveryRecordOutcome::LoaderScanDeferred),
        "the record scan defers: {outcome:?}"
    );
    assert_eq!(
        engine.loader.pending_loader_scans.get(&key),
        Some(&(12345, 7)),
        "the resolving stamps re-insert untouched"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        1,
        "exactly one gap row"
    );
    drop(live);
}

/// B3-owned twin: with the table full, the owned loader maps the
/// deferral to Unavailable with the existing partial gap.
#[test]
fn handle_table_owned_loader_unavailable_on_budget_wait() {
    let (fixture, _, _, _) = loaded_seed_provider();
    let child = OwnedChild::spawn(
        fixture._dir.path().join("seed-runner").into_os_string(),
        vec![
            fixture
                ._dir
                .path()
                .join("seed-provider.so")
                .into_os_string(),
        ],
    )
    .unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.pid());
    engine.view_table.ids.set_next(1);
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), child.pid()).unwrap());
    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_before = engine.publish.counters.object_skips.len();
    let outcome = engine
        .arm_owned_loader_before_release(
            &child,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        matches!(outcome, OwnedLoaderPrearmOutcome::Unavailable),
        "a full table leaves the owned loader unavailable: {outcome:?}"
    );
    assert!(
        engine.publish.counters.object_skips[gaps_before..]
            .iter()
            .any(|skip| {
                skip.subject == "owned initial-set discovery"
                    && skip
                        .reason
                        .contains("could not be pinned through the owned child root")
            }),
        "the existing partial gap names the unpinned loader"
    );
    drop(live);
}

/// F1 twin: with the table full, a refresh rescan drops its candidate,
/// keeps its retained pins, pends a refresh and files one gap — never a
/// downgrade to unknown. A provider dlopen'd after setup is unrouted,
/// so the rescan must wait rather than share.
#[test]
fn handle_table_refresh_rescan_defers_on_budget_wait() {
    let (fixture, view, _module, _pins) = loaded_seed_provider();
    let pid = view.pid();
    let mut engine = lifecycle_discovered(vec![view]);
    let views = BTreeSet::from([ProcessViewId::for_test(0)]);
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let entries_before = engine.publish.pinned.pinned().count();
    let gaps_before = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE)
        .count();
    let mut tick_now = crate::attach::monotonic_ns;
    let (scans, _, _, _) = engine.scan_inventory_views(&views, "test refresh", &mut tick_now);
    assert!(scans.is_empty(), "the waited rescan drops its candidate");
    assert_eq!(
        engine.publish.pinned.pinned().count(),
        entries_before,
        "old pins stay"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the refresh pends for the next tick"
    );
    let gaps_after = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE)
        .count();
    assert_eq!(
        gaps_after - gaps_before,
        1,
        "exactly one gap row: {:?}",
        engine.publish.counters.object_skips
    );
    drop(live);
    drop(fixture);
}

/// D1 twin: with the table full, a learned candidate is pushed back
/// to `pending_learned` unsettled with its learned gap filed — never
/// lost; after release the retry stages.
#[test]
fn handle_table_learned_candidate_pushed_back_on_budget_wait() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let candidate = crate::fanotify::LearnedCandidate {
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
    };
    let gaps_before = engine.publish.counters.object_skips.len();
    engine.stage_learned_candidate(candidate);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the candidate is pushed back, not settled"
    );
    assert!(
        !engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "a wait never settles"
    );
    assert!(
        engine.publish.counters.object_skips[gaps_before..]
            .iter()
            .any(|skip| { skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED }),
        "the learned gap is filed"
    );
    engine.set_table_cap_for_test(1000);
    engine.service_learned_files();
    assert!(
        engine.learn.pending_learned.is_empty(),
        "the retry drains the queue"
    );
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "the retry settles"
    );
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    drop(live);
}

/// Live-wait dedupe twin: two consecutive budget-wait deferrals file
/// exactly one counted row, and the mark dirties the publication
/// inputs — a full table over many ticks must not grow the gap list.
#[test]
fn handle_table_live_wait_gap_files_once_across_deferrals() {
    let mut engine = Engine::empty();
    let revision_before = engine.publish.facts_revision;
    engine.file_handles_wait_gap();
    engine.file_handles_wait_gap();
    let waits = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == crate::fd_budget::LIBRARY_HANDLE_BUDGET_SUBJECT
                && skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LIVE
        })
        .count();
    assert_eq!(
        waits, 1,
        "two consecutive deferrals file exactly one row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.facts_revision > revision_before,
        "the wait mark dirties the publication inputs"
    );
}

/// Repeated-deferral twin: only a new row dirties the publication
/// inputs — a repeated wait under a full table files nothing and
/// republishes nothing.
#[test]
fn handle_table_repeated_wait_leaves_facts_revision_unchanged() {
    let mut engine = Engine::empty();
    let before = engine.publish.facts_revision;
    engine.file_handles_wait_gap();
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "the first filing adds exactly one row"
    );
    assert_eq!(
        engine.publish.facts_revision,
        before + 1,
        "the first filing dirties the publication inputs once"
    );
    engine.file_handles_wait_gap();
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "the repeat deferral files no new row"
    );
    assert_eq!(
        engine.publish.facts_revision,
        before + 1,
        "a repeated deferral leaves facts_revision unchanged"
    );
}

/// Learned share-first twin: a retry whose file has since become
/// resident shares it instead of waiting for room. Cap 2: the first
/// staging of one file defers under two fillers; one filler drops
/// and the candidate's own file takes its row (kept alive: the table
/// stays full); the retry must prove and share, not requeue. The
/// resident row carries a scripted identity-filesystem proof — on
/// btrfs/tmpfs real rows never lend, and the retry waits without
/// proving (pinned by the table-level twin and the B2 twin).
#[test]
fn handle_table_learned_retry_shares_a_resident_row() {
    use crate::discovery::identity::ProvedEntry;
    use scopekit_identity::file::keys::StatFileId;
    use scopekit_identity::file::mapped::MappedFile;
    let (fixture, _view, _module, seed_pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let summary = seed_pins.pinned().next().expect("the seed pins one file");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let dir = tempfile::tempdir().unwrap();
    let mut live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 2);
    let held = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&held).unwrap();
    drop(held);
    let stage = |engine: &mut Engine| {
        let file = std::fs::File::open(&library).unwrap();
        engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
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
        });
    };
    stage(&mut engine);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the first staging defers under the full table"
    );
    assert!(
        !engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "a wait never settles"
    );
    // Another path files the candidate's own file: one filler drops
    // and the real key, digest and pin take its row, kept alive. The
    // scripted ext4 proof models an identity filesystem's lender.
    live.pop();
    let maps = summary.key;
    let major = u32::try_from(maps.device.major).unwrap();
    let minor = u32::try_from(maps.device.minor).unwrap();
    let proved = ProvedEntry::for_test(
        std::fs::File::open(&library).unwrap(),
        maps,
        summary.sha256,
        Some(MappedFile {
            identity: StatFileId::from_word(libc::makedev(major, minor), maps.inode),
            fs_magic: Some(0xef53),
        }),
    );
    let ProvedEntry { file, meta } = proved;
    match engine.handles.handle_table.acquire(
        file,
        &meta,
        crate::discovery::handle_table::DeferredReason::Live,
    ) {
        crate::discovery::handle_table::AcquireOutcome::Held(resident) => {
            assert!(resident.inserted);
            live.push(resident);
        }
        crate::discovery::handle_table::AcquireOutcome::Deferred(reason) => {
            panic!("the resident row admits: deferred with {reason:?}")
        }
    }
    assert_eq!(engine.handles.handle_table.len(), 2, "the table is full again");
    let io_before = engine.budget.attempted_io_bytes();
    stage(&mut engine);
    assert_eq!(
        engine.learn.pending_learned.len(),
        1,
        "the retry shares the resident row instead of requeueing"
    );
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "the retry settles"
    );
    assert!(
        engine.budget.attempted_io_bytes() > io_before,
        "the retry proves to share"
    );
    assert_eq!(engine.learned_staged_files_for_test(), 1);
    drop(live);
    drop(fixture);
}

/// Learned retry twin: the first staging of one file under a full
/// table proves once, defers, and files the one wait row; the retry
/// under the still-full table proves nothing — no re-hash, no
/// mountinfo re-read — so the capture-wide I/O ceiling stands still
/// across retries. Both candidates ride the next drain, never
/// settled.
#[test]
fn handle_table_learned_retry_under_full_table_proves_nothing() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_before = engine.publish.counters.object_skips.len();
    let held = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&held).unwrap();
    drop(held);
    let stage = |engine: &mut Engine| {
        let file = std::fs::File::open(&library).unwrap();
        engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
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
        });
    };
    let io_before = engine.budget.attempted_io_bytes();
    stage(&mut engine);
    let io_after_first = engine.budget.attempted_io_bytes();
    assert!(
        io_after_first > io_before,
        "the first staging proves (the wait row comes from the prove path)"
    );
    let window_after_first = engine.budget.remaining_window_io().unwrap();
    stage(&mut engine);
    assert_eq!(
        engine.budget.attempted_io_bytes(),
        io_after_first,
        "the retry re-hashes nothing and re-reads no mountinfo while full"
    );
    assert_eq!(
        engine.budget.remaining_window_io().unwrap(),
        window_after_first,
        "retries consume none of the capture-wide I/O ceiling"
    );
    let new_rows = &engine.publish.counters.object_skips[gaps_before..];
    assert_eq!(
        new_rows.len(),
        1,
        "first deferral plus retry file exactly one row: {new_rows:?}"
    );
    assert_eq!(
        new_rows[0].reason,
        crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED,
        "the one row is the learned wait: {new_rows:?}"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        2,
        "both candidates ride the next drain"
    );
    assert!(
        !engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "a wait never settles"
    );
    drop(live);
}

/// Learned subject-dedupe twin: a replaced file (same display
/// path, new identity) defers under the same wait row as the
/// generation it replaced — the prove path files deduped by exact
/// row, so same-subject deferrals never multiply the gap list.
#[test]
fn handle_table_learned_same_subject_defers_file_once() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let bytes = std::fs::read(&library).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    let gaps_before = engine.publish.counters.object_skips.len();
    // Two generations of one path: the rename-over guarantees a new
    // inode (a remove-plus-create could reuse the old one).
    let path = dir.path().join("twin.so");
    std::fs::write(&path, &bytes).unwrap();
    let display = path.to_string_lossy().into_owned();
    let stage = |engine: &mut Engine| {
        let file = std::fs::File::open(&path).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
            file,
            stamp,
            display_path: display.clone(),
            changed_copy: false,
            brought_by: None,
            loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
            loader_unknown_reason: None,
            run_learned: false,
            proving_retained: false,
            loader_pid: None,
        });
        stamp
    };
    let first = stage(&mut engine);
    let fresh = dir.path().join("twin.so.next");
    std::fs::write(&fresh, &bytes).unwrap();
    std::fs::rename(&fresh, &path).unwrap();
    let second = stage(&mut engine);
    assert_ne!(
        first, second,
        "the test needs two identities under one display path"
    );
    let new_rows = &engine.publish.counters.object_skips[gaps_before..];
    assert_eq!(
        new_rows.len(),
        1,
        "same-subject deferrals file exactly one row: {new_rows:?}"
    );
    assert_eq!(
        new_rows[0].reason,
        crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED,
        "the one row is the learned wait: {new_rows:?}"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        2,
        "both candidates ride the next drain"
    );
    drop(live);
}

/// Push-back bound twin: with the table full and `pending_learned`
/// already at its bound, a deferred candidate refuses loudly through
/// the per-capture cap row — the push-back path holds the same bound
/// as fresh staging instead of growing the fd-holding queue past it.
#[test]
fn handle_table_learned_push_back_holds_the_pending_bound() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let file = std::fs::File::open(&library).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    // Prefill the pending queue to its bound: these entries are never
    // staged here, so plain distinct files do — only their count and
    // their held fds matter.
    let fill = tempfile::tempdir().unwrap();
    for n in 0..crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
        let path = fill.path().join(format!("pending{n:02}.so"));
        std::fs::write(&path, format!("pending-{n}")).unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let pending = crate::fanotify::file_generation(&held).unwrap();
        engine
            .learn.pending_learned
            .push(crate::fanotify::LearnedCandidate {
                file: held,
                stamp: pending,
                display_path: path.to_string_lossy().into_owned(),
                changed_copy: false,
                brought_by: None,
                loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
                loader_unknown_reason: None,
                run_learned: false,
                proving_retained: false,
                loader_pid: None,
            });
    }
    let candidate = crate::fanotify::LearnedCandidate {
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
    };
    engine.stage_learned_candidate(candidate);
    assert_eq!(
        engine.learn.pending_learned.len(),
        crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP,
        "the push-back holds the pending bound instead of growing past it"
    );
    assert!(
        engine.learn.learned_settled.contains_key(&stamp.numbers()),
        "the excess settles so later loads drop"
    );
    assert_eq!(
        engine.learned_cap_skipped_for_test(),
        1,
        "the excess counts"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_CAP_REASON
        }),
        "the excess names itself through the cap row: {public:?}"
    );
    drop(live);
}

/// Flush twin: the end-of-capture flush under a full table files its
/// gaps and holds the pending bound over its two fixed passes — forty
/// candidates over distinct files stage, defer, and settle into a
/// bounded queue plus counted cap excess, never an unbounded queue and
/// never a hang waiting for room.
#[test]
fn handle_table_learned_flush_under_full_table_holds_the_pending_bound() {
    const CANDIDATES: usize = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP + 8;
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let library = fixture._dir.path().join("seed-provider.so");
    let bytes = std::fs::read(&library).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for n in 0..CANDIDATES {
        // Copies of the seed bytes under distinct paths: distinct
        // identities that stage exactly like the seed file, without a
        // compiler in the test.
        let path = dir.path().join(format!("flush{n:02}.so"));
        std::fs::write(&path, &bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let stamp = crate::fanotify::file_generation(&file).unwrap();
        tx.send(crate::fanotify::LearnMsg::Candidate(
            crate::fanotify::LearnedCandidate {
                file,
                stamp,
                display_path: path.to_string_lossy().into_owned(),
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
    // The drain stays alive for the whole flush: dropping `tx` here
    // would model unexpected drain death instead.
    let _drain_alive = &tx;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let fill = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, fill.path(), 1);
    engine.set_learned_rx_for_test(rx);
    engine.flush_learned_files_at_capture_end();
    assert!(
        engine.handles.handle_table.stats().defers > 0,
        "every candidate defers or the bound assertions are vacuous"
    );
    assert_eq!(
        engine.learn.pending_learned.len(),
        crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP,
        "the flush holds the pending bound"
    );
    assert_eq!(
        engine.learned_cap_skipped_for_test(),
        (CANDIDATES - crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP) as u64,
        "the true excess counts"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED }),
        "every deferral files its learned wait gap"
    );
    let public: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .map(render::capture_skipped_out)
        .collect();
    assert!(
        public.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::render::LEARNED_CAP_REASON
        }),
        "the excess names itself through the cap row: {public:?}"
    );
    drop(live);
}

/// G1 pin-contract twin: the probe path builds no entries and files no
/// rows, while the scan still reports its modules. The seed route's
/// live process maps a provider, so a modules assertion is non-vacuous.
#[test]
fn handle_table_probe_pins_file_nothing() {
    let (_fixture, engine, _context, record, _session) = armed_seed_route(1);
    let pid = (record.pid_tgid >> 32) as u32;
    let view = ProcessView::open(ProcessViewId::for_test(9), pid).unwrap();
    // The seed engine holds its own rows; the probe must add none.
    let rows_before = engine.handles.handle_table.len();
    let mut budget = CaptureWorkBudget::default();
    let mut timings = crate::timing::StageTimings::default();
    let (scan, _) = Engine::scan_retained_view(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        false,
        &mut timings,
        &mut TeardownDeferralBudget::new(),
        None,
        None,
        crate::discovery::handle_table::Filing::Scratch,
    );
    let (modules, pins, _) = scan.unwrap();
    assert!(!modules.is_empty(), "the scan reports its modules");
    assert_eq!(pins.pinned().count(), 0, "scratch builds no entries");
    assert_eq!(
        engine.handles.handle_table.len(),
        rows_before,
        "scratch files no rows"
    );
}

/// G1 verdict twin: the probationary probe keeps its provider-freedom
/// verdict while filing no rows.
#[test]
fn handle_table_probationary_probe_keeps_verdict_without_rows() {
    let children = e06_spawn_sleeps(1);
    let pid = children[0].pid();
    let mut engine = Engine::empty();
    let (proven_free, _skipped) = engine.probe_newcomer_provider_free(pid);
    assert!(proven_free, "a sleep scan proves absence");
    assert_eq!(engine.handles.handle_table.len(), 0, "the probe files no rows");
}

/// B2 site-4 twin (no resolving): a deferred memory scan with nothing
/// parked restores its record and files one gap.
#[test]
fn handle_table_loader_record_restores_without_resolving_on_budget_wait() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    let dir = tempfile::tempdir().unwrap();
    let live = fill_handle_table_to_cap_for_test(&mut engine, dir.path(), 1);
    record.announced_count = 0;
    let gaps_before = engine.publish.counters.object_skips.len();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        engine.intake.pending_discovery_records.iter().any(|queued| {
            queued.record.case_id == record.case_id && queued.record.pid_tgid == record.pid_tgid
        }),
        "the record restores for the next pass"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len() - gaps_before,
        1,
        "exactly one gap row"
    );
    drop(live);
}
