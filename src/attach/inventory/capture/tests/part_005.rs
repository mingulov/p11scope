
#[test]
fn a_multi_extend_honours_the_window_and_defers_the_rest_unpublished() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::multi(64, None);
    let window = ExtendWindow::new(3, Instant::now() + Duration::from_secs(30)).unwrap();
    let receipt = harness.extend_with_custody(delta, &fixture.set, window, &mut || Ok(()));
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(delta_ids(&receipt.deferred), [3, 4]);
    let receipt = harness.extend(receipt.deferred, &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4]);
    assert_eq!(
        harness.group_ops(),
        [
            ("p11_usage_entry_lp64", vec![0, 1, 2]),
            ("p11_usage_entry_lp64", vec![3, 4])
        ]
    );
    // The same object's later entries form a second group: the first
    // group's record is neither grown nor reused (groups are immutable).
    let groups: Vec<(u32, Vec<u32>)> = harness
        .book
        .groups
        .iter()
        .map(|group| (group.serial, group.members.iter().map(|id| id.0).collect()))
        .collect();
    assert_eq!(groups, [(0, vec![0, 1, 2]), (1, vec![3, 4])]);
    harness.assert_group_invariants();
}

#[test]
fn the_multi_fd_preflight_needs_the_group_bound_not_n() {
    // Entry links + 2 roots + DISCOVERY + reserve on every build;
    // the optional INFO ring and the info returns stay excluded
    // (their opens/attaches are soft probes).
    for n in [4096, 8192] {
        let singles = n + 3 + ATTACH_PREFLIGHT_FD_RESERVE;
        let multi = MULTI_LINK_BOUND + 3 + ATTACH_PREFLIGHT_FD_RESERVE;
        assert!(fd_preflight(AttachBackend::Singles, n, singles, 0).is_ok());
        assert!(fd_preflight(AttachBackend::Singles, n, singles - 1, 0).is_err());
        assert!(fd_preflight(AttachBackend::Multi, n, singles - 1, 0).is_ok());
        assert!(fd_preflight(AttachBackend::Multi, n, multi, 0).is_ok());
        let refused = fd_preflight(AttachBackend::Multi, n, multi - 1, 0).unwrap_err();
        assert!(refused.detail.contains("attach-group links"), "{refused}");
        assert_eq!(entry_link_bound(AttachBackend::Singles, n), n);
        // The reserve is FREE descriptors: existing descriptors count too.
        for backend in [AttachBackend::Singles, AttachBackend::Multi] {
            let needed = if backend == AttachBackend::Singles {
                singles
            } else {
                multi
            };
            assert!(fd_preflight(backend, n, needed + 10, 10).is_ok());
            assert!(fd_preflight(backend, n, needed + 10, 11).is_err());
        }
        if n == 8192 {
            assert_eq!(
                (singles, multi),
                (8192 + 3 + ATTACH_PREFLIGHT_FD_RESERVE, MULTI_LINK_BOUND + 3 + ATTACH_PREFLIGHT_FD_RESERVE)
            );
        }
    }
    // A small N bounds Multi too.
    assert_eq!(entry_link_bound(AttachBackend::Multi, 16), 16);
}

/// Review R1: the loaded-host mode of the I3a cells asserts through this
/// seam, so it must reflect the consumer: reported ring loss marks
/// lifecycle loss naming the count; no loss marks nothing.
#[test]
fn the_system_book_seam_demotes_exactly_on_reported_ring_loss() {
    let health = |ring_loss| super::super::activation::InventoryHealthSnapshot {
        discovery_counters: Some([ring_loss, 0, 0, 0, 0]),
        ..Default::default()
    };
    let demoted = system_book_lifecycle_loss(health(7), 0, 0).expect("ring loss demotes");
    assert!(demoted.contains("0 -> 7"), "{demoted}");
    assert_eq!(system_book_lifecycle_loss(health(0), 0, 0), None);
    let unread = super::super::activation::InventoryHealthSnapshot::default();
    assert_eq!(system_book_lifecycle_loss(unread, 0, 0), None);
}

/// Review R1: every consumer applies one ring-loss rule.
#[test]
fn ring_loss_rises_only_above_what_was_seen() {
    assert_eq!(ring_loss_rose(0, Some([3, 0, 0, 0, 0])), Some(3));
    assert_eq!(ring_loss_rose(3, Some([3, 9, 9, 9, 9])), None);
    assert_eq!(ring_loss_rose(3, Some([4, 0, 0, 0, 0])), Some(4));
    assert_eq!(ring_loss_rose(0, None), None);
}

// ---- 2-C3: the count-refresh reader ----

/// Witnesses every row in `rows` (all valid: endpoint 0 of object 0), so
/// each seeds its count baseline, and returns the cursor.
fn witnessed(rows: &mut FakeRows, pair_limit: usize) -> CallerUseCursor {
    let mut cursor = CallerUseCursor::new(pair_limit);
    let read = cursor.read_with(
        rows,
        1_000,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert!(read.sweep_completed, "the seeding sweep must complete");
    assert!(read.faults.is_empty(), "the seeding rows must be valid");
    cursor
}

fn set_count(rows: &mut FakeRows, cookie: u64, count: u64) {
    let (_, value) = rows
        .rows
        .get_mut(&super::super::callers::row_key(&key(cookie, 0)))
        .unwrap();
    value.as_mut().unwrap().entry_count = count;
}

fn updates_of(read: &super::super::callers::CallerCountsRead) -> Vec<(u64, u64)> {
    read.updates
        .iter()
        .map(|(key, value, _)| (key.image.task_cookie, value.entry_count))
        .collect()
}

#[test]
fn terminal_refresh_restarts_the_traversal_after_stop() {
    // P1-4: the terminal refresh is a generation begun after the
    // retirement boundary: rows the pre-stop sweep already visited are
    // re-read, so a prefix that advanced before stop reports its rise —
    // while count baselines survive the restart (an unchanged row stays
    // silent, a lowered one is still integrity against its baseline).
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(
        key(3, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = witnessed(&mut rows, 64);
    let window = Instant::now() + Duration::from_secs(5);
    // The pre-stop sweep reads the prefix (row 1), then stops mid-sweep.
    let prefix = cursor.refresh_with(&mut rows, 1, window);
    assert!(!prefix.sweep_completed);
    assert!(prefix.updates.is_empty());
    // Before stop, row 1 advances and row 3 lowers.
    set_count(&mut rows, 1, 9);
    set_count(&mut rows, 3, 2);
    // Stop restarts the traversal (what `begin_stop` does): the next
    // sweep re-reads from the map's beginning, against kept baselines.
    cursor.restart_refresh_traversal();
    let mut updates = Vec::new();
    let mut gaps = Vec::new();
    loop {
        let read = cursor.refresh_with(&mut rows, 100, window);
        updates.extend(updates_of(&read));
        gaps.extend(
            read.gaps
                .iter()
                .map(|(key, _, fault)| (key.image.task_cookie, fault.clone())),
        );
        if read.sweep_completed {
            break;
        }
    }
    assert!(
        updates.contains(&(1, 9)),
        "the terminal sweep re-reads the stopped prefix: {updates:?}"
    );
    assert!(
        !updates.iter().any(|(cookie, _)| *cookie == 2),
        "the unchanged row stays silent: {updates:?}"
    );
    assert_eq!(
        gaps,
        [(
            3,
            CallerRowFault::CountDecrease {
                before: 3,
                after: 2
            }
        )],
        "the lowered row is integrity against its kept baseline: {gaps:?}"
    );
}

#[test]
fn terminal_refresh_restarts_the_per_key_traversal_after_stop() {
    // The per-key twin of the batch restart above: the same prefix
    // re-read against kept baselines through the key cursor.
    let mut rows = FakeRows {
        batch_supported: false,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(
        key(3, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = witnessed(&mut rows, 64);
    let window = Instant::now() + Duration::from_secs(5);
    let prefix = cursor.refresh_with(&mut rows, 1, window);
    assert!(!prefix.sweep_completed);
    assert!(prefix.updates.is_empty());
    set_count(&mut rows, 1, 9);
    set_count(&mut rows, 3, 2);
    cursor.restart_refresh_traversal();
    let mut updates = Vec::new();
    let mut gaps = Vec::new();
    loop {
        let read = cursor.refresh_with(&mut rows, 100, window);
        updates.extend(updates_of(&read));
        gaps.extend(
            read.gaps
                .iter()
                .map(|(key, _, fault)| (key.image.task_cookie, fault.clone())),
        );
        if read.sweep_completed {
            break;
        }
    }
    assert!(
        updates.contains(&(1, 9)),
        "the terminal sweep re-reads the stopped prefix: {updates:?}"
    );
    assert!(
        !updates.iter().any(|(cookie, _)| *cookie == 2),
        "the unchanged row stays silent: {updates:?}"
    );
    assert_eq!(
        gaps,
        [(
            3,
            CallerRowFault::CountDecrease {
                before: 3,
                after: 2
            }
        )],
        "the lowered row is integrity against its kept baseline: {gaps:?}"
    );
}

// The terminal witness restarts its traversal at stop: a key inserted
// behind the pre-stop cursor is enrolled by the post-stop generation.
// Simulates the pre-stop allowance ending after cookie 2, with `late`
// first appearing before retirement and cookie 3 as the known tail.
fn terminal_late_prefix(batch_supported: bool, late: u64) {
    use crate::inventory_capture::{TerminalRefreshStep, terminal_refresh_step};
    let mut rows = FakeRows {
        batch_supported,
        ..Default::default()
    };
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(key(3, 0), Some(value(41, 0)));
    let mut cursor = CallerUseCursor::new(8);
    let deadline = Instant::now() + Duration::from_secs(5);
    let prefix = cursor.read_with(&mut rows, 1, deadline, 8, |_| Some(0), |_, _| None);
    assert!(prefix.row_bound_reached && !prefix.sweep_completed);
    assert_eq!(prefix.rows.len(), 1);
    assert_eq!(prefix.rows[0].0.image.task_cookie, 2);
    assert!(prefix.faults.is_empty() && prefix.read_failures.is_empty());
    let _ = cursor.refresh_with(&mut rows, 1, deadline);
    rows.insert(key(late, 0), Some(value(42, 0)));
    // The cursor operation at begin_stop(), then the read/refresh pair.
    cursor.restart_terminal_traversals();
    let tail = cursor.read_with(&mut rows, 8, deadline, 8, |_| Some(0), |_, _| None);
    let refreshed = cursor.refresh_with(&mut rows, 8, deadline);
    assert!(tail.sweep_completed && tail.read_failures.is_empty() && tail.faults.is_empty());
    assert!(refreshed.read_failures.is_empty() && refreshed.gaps.is_empty());
    assert_eq!(refreshed.visited, 3);
    let tail_cookies: Vec<u64> = tail
        .rows
        .iter()
        .map(|(key, _)| key.image.task_cookie)
        .collect();
    assert!(
        tail_cookies.contains(&late),
        "the restarted witness enrolls the late key {late}: {tail_cookies:?}"
    );
    assert_eq!(
        cursor.occupancy(),
        3,
        "the terminal pass enrolls all three rows"
    );
    let witness_exact = tail.sweep_completed && !tail.sweep_gaps;
    let refresh_exact = refreshed.sweep_completed && !refreshed.sweep_gaps;
    assert!(witness_exact && refresh_exact);
    let step = terminal_refresh_step(witness_exact && refresh_exact, false, false);
    assert_eq!(
        step,
        TerminalRefreshStep::FinishExact,
        "both exact sweeps finish exact"
    );
}

#[test]
fn terminal_witness_enrolls_a_late_suffix_in_both_refresh_modes() {
    terminal_late_prefix(false, 4);
    terminal_late_prefix(true, 4);
}

#[test]
fn terminal_witness_restarts_the_traversal_after_stop_per_key() {
    terminal_late_prefix(false, 1);
}

#[test]
fn terminal_witness_restarts_the_traversal_after_stop_batch() {
    terminal_late_prefix(true, 1);
}

#[test]
fn terminal_witness_restart_clears_prior_gaps() {
    // A pre-stop sweep that hit a lookup failure latches gaps; the
    // restart clears them, so the post-stop generation reports only
    // its own gaps, never the abandoned sweep's.
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.unreadable.insert(1);
    let mut cursor = CallerUseCursor::new(8);
    let deadline = Instant::now() + Duration::from_secs(5);
    let prefix = cursor.read_with(&mut rows, 1, deadline, 8, |_| Some(0), |_, _| None);
    assert!(prefix.row_bound_reached && !prefix.sweep_completed);
    assert!(
        !prefix.read_failures.is_empty(),
        "the prefix hits the unreadable row"
    );
    cursor.restart_witness_traversal();
    rows.unreadable.clear();
    let tail = cursor.read_with(&mut rows, 100, deadline, 8, |_| Some(0), |_, _| None);
    assert!(tail.sweep_completed);
    assert!(
        !tail.sweep_gaps,
        "the restarted sweep reports only its own gaps"
    );
    assert!(tail.read_failures.is_empty());
}

// The production stop entry restarts both traversals: a cursor left
// mid-sweep over scripted rows is wrapped in a real `InventoryCapture`,
// `begin_stop` runs (the restart executes before the state split, so the
// unactivated shape suffices and no BPF loads), a late prefix key and a
// pre-stop count advance land, and the post-stop read through the
// retiring capture's cursor must enroll the late key and re-read the
// prefix. Fails if either restart is removed from `begin_stop`.
fn through_begin_stop_restarts_both_traversals(batch_supported: bool) {
    let mut rows = FakeRows {
        batch_supported,
        ..Default::default()
    };
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(key(3, 0), Some(value(40, 0)));
    let mut book = test_book(8, 8, None);
    let deadline = Instant::now() + Duration::from_secs(5);
    let prefix = book
        .cursor
        .read_with(&mut rows, 1, deadline, 4, |_| Some(0), |_, _| None);
    assert!(prefix.row_bound_reached && !prefix.sweep_completed);
    assert_eq!(prefix.rows.len(), 1);
    let _ = book.cursor.refresh_with(&mut rows, 1, deadline);
    set_count(&mut rows, 2, 9);
    rows.insert(key(1, 0), Some(value(40, 0)));
    let capture = InventoryCapture {
        state: CaptureState::Moving,
        book,
    };
    let mut retiring = capture.begin_stop();
    let tail =
        retiring
            .book
            .cursor
            .read_with(&mut rows, 100, deadline, 4, |_| Some(0), |_, _| None);
    let refreshed = retiring.book.cursor.refresh_with(&mut rows, 100, deadline);
    assert!(tail.sweep_completed, "the terminal witness completes");
    assert!(
        !tail.sweep_gaps,
        "the terminal witness has no gaps: {:?}",
        tail.sweep_gaps
    );
    let tail_cookies: Vec<u64> = tail
        .rows
        .iter()
        .map(|(key, _)| key.image.task_cookie)
        .collect();
    assert!(
        tail_cookies.contains(&1),
        "begin_stop restarts the witness traversal: {tail_cookies:?}"
    );
    assert_eq!(
        retiring.book.cursor.occupancy(),
        3,
        "all three rows enrolled after begin_stop"
    );
    assert!(
        refreshed.sweep_completed && !refreshed.sweep_gaps,
        "the terminal refresh completes gap-free"
    );
    assert_eq!(refreshed.visited, 3);
    assert!(
        updates_of(&refreshed).contains(&(2, 9)),
        "begin_stop restarts the refresh traversal: {:?}",
        updates_of(&refreshed)
    );
}

#[test]
fn begin_stop_restarts_both_traversals_per_key() {
    through_begin_stop_restarts_both_traversals(false);
}

#[test]
fn begin_stop_restarts_both_traversals_batch() {
    through_begin_stop_restarts_both_traversals(true);
}

#[test]
fn count_refresh_re_reads_seen_rows_in_order_across_quanta() {
    let mut rows = FakeRows::default();
    for cookie in 1..=4 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    // A first-sight count above one seeds the baseline: no advance, no report.
    rows.insert(
        key(5, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = witnessed(&mut rows, 64);
    for (cookie, count) in [(1, 10), (2, 20), (3, 30), (4, 40)] {
        set_count(&mut rows, cookie, count);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&first), [(1, 10), (2, 20)]);
    assert!(first.row_bound_reached && !first.sweep_completed);
    assert!(first.gaps.is_empty() && first.read_failures.is_empty());
    let second = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&second), [(3, 30), (4, 40)]);
    assert!(second.row_bound_reached && !second.sweep_completed);
    let third = cursor.refresh_with(&mut rows, 2, window);
    assert!(third.updates.is_empty(), "row 5 never advanced");
    assert!(!third.row_bound_reached);
    assert!(third.sweep_completed && !third.sweep_gaps);
    assert_eq!(cursor.refresh_sweeps_completed(), 1);
    // A quiet sweep reports nothing but still completes.
    let fourth = cursor.refresh_with(&mut rows, 100, window);
    assert!(fourth.updates.is_empty() && fourth.sweep_completed);
    assert_eq!(cursor.refresh_sweeps_completed(), 2);
}

#[test]
fn count_refresh_skips_new_and_faulted_rows() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(
        key(2, 0),
        Some(CallerObjectUse {
            flags: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = CallerUseCursor::new(64);
    let seed = cursor.read_with(
        &mut rows,
        100,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert_eq!(seed.rows.len(), 1);
    assert_eq!(seed.faults.len(), 1);
    // New since the witness sweep: never reported by the refresh.
    rows.insert(key(3, 0), Some(value(40, 0)));
    set_count(&mut rows, 1, 5);
    let read = cursor.refresh_with(&mut rows, 100, Instant::now() + Duration::from_secs(5));
    assert_eq!(updates_of(&read), [(1, 5)]);
    assert!(read.gaps.is_empty());
    assert!(read.sweep_completed);
}

#[test]
fn a_count_decrease_is_integrity_once_and_never_published() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    let window = Instant::now() + Duration::from_secs(5);
    set_count(&mut rows, 1, 9);
    let up = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&up), [(1, 9)]);
    // A decrease is an integrity gap, never an update.
    set_count(&mut rows, 1, 4);
    let down = cursor.refresh_with(&mut rows, 100, window);
    assert!(down.updates.is_empty(), "a decrease is never published");
    assert_eq!(down.gaps.len(), 1);
    let (gap_key, gap_value, fault) = &down.gaps[0];
    assert_eq!(gap_key.image.task_cookie, 1);
    assert_eq!(gap_value.unwrap().entry_count, 4);
    assert_eq!(
        fault,
        &CallerRowFault::CountDecrease {
            before: 9,
            after: 4
        }
    );
    // The gap stands: rereading the same low count reports nothing new...
    let again = cursor.refresh_with(&mut rows, 100, window);
    assert!(again.updates.is_empty() && again.gaps.is_empty());
    // ...and the published count never moved: only a rise past 9 reports.
    set_count(&mut rows, 1, 7);
    let still = cursor.refresh_with(&mut rows, 100, window);
    assert!(still.updates.is_empty() && still.gaps.is_empty());
    set_count(&mut rows, 1, 12);
    let recovered = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&recovered), [(1, 12)]);
    assert!(recovered.gaps.is_empty());
}

#[test]
fn count_refresh_reports_a_vanished_tracked_row_once_as_integrity() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    rows.insert(key(1, 0), None); // vanished between sweeps
    let window = Instant::now() + Duration::from_secs(5);
    let read = cursor.refresh_with(&mut rows, 100, window);
    assert!(read.updates.is_empty());
    assert_eq!(read.gaps.len(), 1);
    assert_eq!(read.gaps[0].0.image.task_cookie, 1);
    assert_eq!(read.gaps[0].1, None);
    assert_eq!(read.gaps[0].2, CallerRowFault::Vanished);
    let again = cursor.refresh_with(&mut rows, 100, window);
    assert!(again.gaps.is_empty(), "a row's gap is reported once");
}

#[test]
fn count_refresh_uses_batch_where_it_works() {
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    for cookie in 1..=3 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = witnessed(&mut rows, 64);
    // The witness sweep is always per-key.
    assert_eq!(rows.batch_calls, 0);
    assert!(rows.syscalls > 0);
    rows.syscalls = 0;
    for (cookie, count) in [(1, 11), (2, 12), (3, 13)] {
        set_count(&mut rows, cookie, count);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&first), [(1, 11), (2, 12)]);
    assert!(first.row_bound_reached && !first.sweep_completed);
    assert_eq!(rows.batch_calls, 1);
    assert_eq!(rows.syscalls, 0, "batch issues no per-key lookup");
    let second = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&second), [(3, 13)]);
    assert!(second.sweep_completed);
    assert_eq!(rows.batch_calls, 2);
    assert_eq!(rows.syscalls, 0);
}

#[test]
fn count_refresh_batch_walks_every_bucket_exactly_once_across_quanta() {
    // P1: the batch continuation is an opaque bucket token, never a key.
    // A >1-quantum traversal over a kernel-faithful bucket map re-reads
    // every tracked row exactly once and completes only past the last
    // bucket — including the final ENOENT-with-rows step.
    let mut rows = FakeRows {
        batch_supported: true,
        nbuckets: 4,
        ..Default::default()
    };
    // Cookies whose low words scatter far past the last bucket: key
    // bytes as a continuation would skip or repeat buckets.
    for cookie in 100..=104 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = witnessed(&mut rows, 64);
    for cookie in 100..=104 {
        set_count(&mut rows, cookie, cookie);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let mut quanta = 0;
    let mut updates = Vec::new();
    let last_carried_rows = loop {
        let read = cursor.refresh_with(&mut rows, 2, window);
        quanta += 1;
        assert!(quanta <= 10, "the sweep never completed");
        assert!(read.read_failures.is_empty(), "{:?}", read.read_failures);
        updates.extend(updates_of(&read));
        if read.sweep_completed {
            assert!(!read.sweep_gaps);
            break !read.updates.is_empty();
        }
    };
    assert!(quanta > 1, "the traversal must span quanta");
    assert_eq!(updates.len(), 5, "every tracked row re-read: {updates:?}");
    for cookie in 100..=104 {
        assert_eq!(
            rows.visits.get(&cookie).copied().unwrap_or(0),
            1,
            "row {cookie} re-read exactly once: {:?}",
            rows.visits
        );
    }
    assert!(
        last_carried_rows,
        "the completing step carries rows (final ENOENT with rows)"
    );
}

#[test]
fn count_refresh_batch_resumes_its_token_after_an_interrupted_sweep() {
    // P1: a transport failure mid-sweep keeps the batch token: the next
    // sweep still covers every row exactly once.
    let mut rows = FakeRows {
        batch_supported: true,
        nbuckets: 4,
        ..Default::default()
    };
    for cookie in 100..=104 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = witnessed(&mut rows, 64);
    for cookie in 100..=104 {
        set_count(&mut rows, cookie, cookie);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 2, window);
    assert!(!first.sweep_completed);
    assert!(!first.updates.is_empty());
    rows.fail_batch = true;
    let failed = cursor.refresh_with(&mut rows, 2, window);
    assert!(!failed.sweep_completed);
    assert_eq!(failed.read_failures.len(), 1);
    rows.fail_batch = false;
    // The visitation history is retained across the failure: the resumed
    // sweep continues from the retained token, so the interrupted +
    // resumed quanta together visit every row exactly once. A
    // restart-from-zero would re-visit the first quantum's buckets.
    let first_visits = rows.visits.clone();
    assert_eq!(
        first_visits.values().sum::<usize>(),
        first.updates.len(),
        "the first quantum visits exactly what it reports: {first_visits:?}"
    );
    // Advance again so every row reports past its new baseline.
    for cookie in 100..=104 {
        set_count(&mut rows, cookie, cookie + 1000);
    }
    let mut quanta = 0;
    let mut updates = Vec::new();
    loop {
        let read = cursor.refresh_with(&mut rows, 2, window);
        quanta += 1;
        assert!(quanta <= 10, "the resumed sweep never completed");
        updates.extend(updates_of(&read));
        if read.sweep_completed {
            break;
        }
    }
    // The resumed sweep continues from the retained token: rows the
    // first quantum already reported are not owed a second visit.
    for cookie in 100..=104 {
        assert_eq!(
            rows.visits.get(&cookie).copied().unwrap_or(0),
            1,
            "row {cookie} visited exactly once across the failure: {:?}",
            rows.visits
        );
    }
    assert_eq!(
        updates.len() + first.updates.len(),
        5,
        "interrupted + resumed quanta report every row exactly once: {updates:?}"
    );
}

#[test]
fn count_refresh_falls_back_to_per_key_where_batch_is_unsupported() {
    let mut rows = FakeRows::default(); // batch unsupported
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    rows.syscalls = 0;
    set_count(&mut rows, 1, 6);
    set_count(&mut rows, 2, 7);
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&first), [(1, 6), (2, 7)]);
    assert!(first.sweep_completed);
    assert_eq!(rows.batch_calls, 1, "the probe runs once");
    assert!(rows.syscalls > 0, "unsupported batch falls back to per-key");
    // The latch holds: no second probe.
    set_count(&mut rows, 1, 8);
    let second = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&second), [(1, 8)]);
    assert_eq!(rows.batch_calls, 1, "unsupported stays latched");
}

#[test]
fn a_batch_probe_error_fails_the_quantum_and_retries_next_pass() {
    let mut rows = FakeRows {
        batch_supported: true,
        fail_batch: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, 6);
    let window = Instant::now() + Duration::from_secs(5);
    let failed = cursor.refresh_with(&mut rows, 100, window);
    assert!(failed.updates.is_empty());
    assert!(!failed.sweep_completed);
    assert_eq!(failed.read_failures.len(), 1);
    assert!(
        failed.read_failures[0].contains("count refresh"),
        "{}",
        failed.read_failures[0]
    );
    assert!(
        failed.read_failures[0].contains("injected batch failure"),
        "{}",
        failed.read_failures[0]
    );
    // A transport error is not a probe verdict: the next pass probes again.
    rows.fail_batch = false;
    let retried = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&retried), [(1, 6)]);
    assert_eq!(rows.batch_calls, 2);
}

#[test]
fn count_refresh_honors_an_expired_deadline_without_syscalls() {
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    rows.syscalls = 0;
    rows.batch_calls = 0;
    let expired = cursor.refresh_with(&mut rows, 100, Instant::now() - Duration::from_secs(1));
    assert!(expired.deadline_reached && expired.visited == 0);
    assert!(expired.updates.is_empty());
    assert_eq!(rows.syscalls, 0);
    assert_eq!(rows.batch_calls, 0, "an expired deadline probes nothing");
}

#[test]
fn a_deadline_starved_refresh_reports_starvation_on_the_batch() {
    // F1: the witness and refresh share the window's deadline and the
    // witness runs first — when the witness scan consumes the window,
    // the refresh reports deadline_reached with no failures, no gaps,
    // and no sweep, and the batch carries that starvation beside the
    // witness flag so discovery withholds quiet.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut first = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut first, window, 8);
    assert!(first.refresh_sweep_completed);
    assert!(!first.refresh_deadline_reached);
    // The next pass's window expires during the witness scan: the
    // refresh never runs.
    let starved = ReadWindow::new(16, Instant::now() - Duration::from_secs(1)).unwrap();
    let mut second = read_witnesses_from(None, &mut book, CapturePhase::Active, starved);
    read_rows_from_with(&mut rows, &mut book, &mut second, starved, 8);
    assert!(
        second.deadline_reached,
        "the witness hit the expired deadline"
    );
    assert!(
        second.refresh_deadline_reached,
        "starvation rides the batch beside the witness flag"
    );
    assert!(!second.refresh_sweep_completed);
    assert!(
        second.read_failures.is_empty() && !second.refresh_sweep_gaps,
        "starvation carries no failures or gaps"
    );
}

#[test]
fn count_lookup_stamp_precedes_the_batch_stamp() {
    // Round 5, anchor skew (astra-R5-N2): the count-refresh lookup
    // stamp is taken when the refresh begins (before the quantum)
    // while the batch stamp is taken after it — every count here was
    // observed at or after the lookup stamp.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut batch, window, 8);
    assert_ne!(
        batch.counts_read_ns, 0,
        "the lookup stamp is taken when the refresh begins"
    );
    assert_ne!(
        batch.counts_read_ns,
        u64::MAX,
        "the lookup clock read succeeded"
    );
    assert!(
        batch.counts_read_ns <= batch.rows_read_ns,
        "the lookup begins before the batch stamp: {} <= {}",
        batch.counts_read_ns,
        batch.rows_read_ns
    );
}
