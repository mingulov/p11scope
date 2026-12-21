
/// Keymeta Task 7 stop scrub (spec §17.4, INV-2): the per-poll map
/// validation reads the map shape once and charges that read to the
/// same native-operation allowance as the table calls — the shape
/// is owned and unchanged, so one metadata read proves it.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_poll_validates_the_map_once_against_the_allowance() {
    use std::cell::Cell;
    let fetches = Cell::new(0u64);
    let mut fetch = || {
        fetches.set(fetches.get() + 1);
        Ok(crate::attach::map_metadata(
            aya::maps::MapType::Hash,
            16,
            32,
            1024,
            0,
        ))
    };
    let mut budget = generous_budget();
    let capacity = scrub_table_capacity_with("INFO_START", &mut fetch, &mut budget)
        .expect("a healthy shape validates")
        .expect("a generous budget fetches");
    assert_eq!(capacity, 1024, "the map's own capacity carries");
    assert_eq!(fetches.get(), 1, "one metadata read per poll");
    assert_eq!(
        budget.ops_remaining,
        INFO_SCRUB_OPS_PER_POLL - 1,
        "the metadata read charges to the poll allowance"
    );
    // An expired budget fetches nothing: zero native calls.
    let mut expired = ScrubBudget {
        ops_remaining: INFO_SCRUB_OPS_PER_POLL,
        deadline: Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
        now: Instant::now,
    };
    let before = fetches.get();
    assert_eq!(
        scrub_table_capacity_with("INFO_START", &mut fetch, &mut expired).unwrap(),
        None,
        "an expired poll skips validation"
    );
    assert_eq!(
        fetches.get(),
        before,
        "zero metadata reads past the deadline"
    );
    // A wrong shape refuses without spending table work.
    let mut wrong = || {
        Ok(crate::attach::map_metadata(
            aya::maps::MapType::Array,
            16,
            32,
            1024,
            0,
        ))
    };
    assert!(
        scrub_table_capacity_with("INFO_START", &mut wrong, &mut generous_budget()).is_err(),
        "a mistyped map refuses"
    );
}

/// Keymeta Task 7 stop scrub (spec §17.4, INV-2): a poll that
/// resumes at Remove still clears at most a 64-row batch — the
/// resumed removal consumes its row slot instead of clearing 65.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_poll_resumed_at_remove_counts_against_the_row_batch() {
    let mut table = FakeScrubTable::full(70, 1024);
    let mut progress = 0u64;
    let mut pending = None;
    // Three operations: row one enumerated, zeroed and verified,
    // with its removal pending.
    let mut short = ScrubBudget {
        ops_remaining: 3,
        deadline: Instant::now() + Duration::from_secs(60),
        now: Instant::now,
    };
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut pending, &mut short).unwrap(),
        InfoScrubOutcome::Pending
    );
    assert_eq!(progress, 0, "the interrupted row clears on resume");
    assert_eq!(
        pending,
        Some(PendingScrubRow {
            key: {
                let mut key = [0u8; 16];
                key[..2].copy_from_slice(&0u16.to_le_bytes());
                key
            },
            next: ScrubSubstep::Remove,
        }),
        "the removal pends"
    );
    // The resume removes row one plus at most 63 fresh rows: 64
    // rows for the poll, with rows remaining afterwards.
    assert_eq!(
        scrub_info_start_step(
            &mut table,
            &mut progress,
            &mut pending,
            &mut generous_budget()
        )
        .unwrap(),
        InfoScrubOutcome::Pending
    );
    assert_eq!(progress, 64, "one poll clears one 64-row batch");
    assert_eq!(table.rows.len(), 6, "six rows wait for the next poll");
}

/// Keymeta Task 7 stop scrub (spec §17.4, INV-2): one poll spends
/// at most 257 native operations all-in — one metadata read plus
/// the 64-row table batch — and the terminal emptiness observation
/// waits for the next poll when the allowance is spent.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_poll_spends_at_most_257_native_operations_all_in() {
    use std::cell::Cell;
    let fetches = Cell::new(0u64);
    let mut fetch = || {
        fetches.set(fetches.get() + 1);
        Ok(crate::attach::map_metadata(
            aya::maps::MapType::Hash,
            16,
            32,
            1024,
            0,
        ))
    };
    let mut table = FakeScrubTable::full(64, 1024);
    let mut progress = 0u64;
    let mut pending = None;
    let mut budget = generous_budget();
    let capacity = scrub_table_capacity_with("INFO_START", &mut fetch, &mut budget)
        .expect("a healthy shape validates")
        .expect("a generous budget fetches");
    assert_eq!(capacity, 1024);
    let outcome =
        scrub_info_start_step(&mut table, &mut progress, &mut pending, &mut budget).unwrap();
    assert_eq!(
        fetches.get() + table.ops,
        INFO_SCRUB_OPS_PER_POLL,
        "one metadata read plus the 64-row table batch, nothing more"
    );
    assert_eq!(progress, 64, "the full batch cleared");
    assert_eq!(
        outcome,
        InfoScrubOutcome::Pending,
        "the spent allowance defers the emptiness observation"
    );
    // The next poll validates again and observes the empty table.
    let ops_before = table.ops;
    let mut budget = generous_budget();
    let capacity = scrub_table_capacity_with("INFO_START", &mut fetch, &mut budget)
        .expect("a healthy shape validates")
        .expect("a generous budget fetches");
    assert_eq!(capacity, 1024);
    let outcome =
        scrub_info_start_step(&mut table, &mut progress, &mut pending, &mut budget).unwrap();
    assert_eq!(outcome, InfoScrubOutcome::Complete);
    assert_eq!(
        table.ops - ops_before,
        1,
        "one terminal emptiness observation"
    );
}

/// Keymeta Task 7 stop scrub (spec §17.4): a row an in-flight
/// return removed between polls never strands the scrub at its
/// stale key — the absence clears the cursor, counts the resolved
/// row, and the step re-enumerates (charged) to a fresh empty-map
/// observation before completing.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_disappeared_row_clears_the_cursor_and_reenumerates() {
    let mut table = FakeScrubTable::full(1, 1024);
    let mut key = [0u8; 16];
    key[..2].copy_from_slice(&0u16.to_le_bytes());
    // The return removes the row after the enumeration pinned it:
    // the resumed removal observes the absence.
    let mut progress = 0u64;
    let mut pending = Some(PendingScrubRow {
        key,
        next: ScrubSubstep::Remove,
    });
    table.rows.remove(&key);
    assert_eq!(
        scrub_info_start_step(
            &mut table,
            &mut progress,
            &mut pending,
            &mut generous_budget()
        )
        .unwrap(),
        InfoScrubOutcome::Complete,
        "a disappeared row completes on a fresh empty observation"
    );
    assert_eq!(progress, 1, "the resolved row counts");
    assert_eq!(pending, None, "the stale cursor clears");
    assert_eq!(
        table.ops, 2,
        "the failed removal plus the charged re-enumeration"
    );
}

/// Keymeta Task 7 stop scrub (spec §17.4): a row disappearing
/// mid-step — between its zero and its verify — resolves the same
/// way, while a concrete non-absence failure still retries with
/// the cursor kept.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_row_disappearing_mid_step_resolves_and_non_absence_retries() {
    let mut table = FakeScrubTable::full(1, 1024);
    let mut key = [0u8; 16];
    key[..2].copy_from_slice(&0u16.to_le_bytes());
    table.remove_on_verify.insert(key);
    let mut progress = 0u64;
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut None, &mut generous_budget())
            .unwrap(),
        InfoScrubOutcome::Complete,
        "a mid-step disappearance completes on re-enumeration"
    );
    assert_eq!(progress, 1, "the resolved row counts");
    assert_eq!(
        table.ops, 4,
        "enumerate, zero, the observing verify, re-enumeration"
    );
    // A concrete failure is not an absence: it retries with the
    // pending substep kept.
    let mut table = FakeScrubTable::full(1, 1024);
    table.fail_on_substep = Some("verify");
    let mut progress = 0u64;
    let mut pending = None;
    let error = scrub_info_start_step(
        &mut table,
        &mut progress,
        &mut pending,
        &mut generous_budget(),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("persistent scrub fault"),
        "concrete failures stay reportable: {error:#}"
    );
    assert_eq!(
        pending,
        Some(PendingScrubRow {
            key,
            next: ScrubSubstep::Verify,
        }),
        "concrete failures keep the cursor for retry"
    );
    assert_eq!(progress, 0, "nothing resolves on failure");
}

/// Keymeta Task 7 stop scrub (spec §17.4): retained links refuse the
/// scrub outright — the step never runs — and transfer with teardown
/// explicitly unproven.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_phase_refuses_retained_links() {
    let mut phase = InfoScrubPhase::default();
    let mut stepped = false;
    assert_eq!(
        phase.poll(true, |_, _| {
            stepped = true;
            Ok(InfoScrubOutcome::Complete)
        }),
        InfoScrubDirective::Transfer { unproven: true }
    );
    assert!(!stepped, "refused scrubs run no map operations");
    assert_eq!(
        phase.error.as_deref(),
        Some("scrub refused: links retained")
    );
}

/// Keymeta Task 7 stop scrub (spec §17.4): the phase lifecycle —
/// pending work retries with progress kept, concrete failures retry
/// with the failure carried, saturation resets progress and retries,
/// and completion transfers clean, clearing transient errors.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_phase_drives_pending_errors_and_saturation() {
    let mut phase = InfoScrubPhase::default();
    assert_eq!(
        phase.poll(false, |cleared, _| {
            *cleared = 64;
            Ok(InfoScrubOutcome::Pending)
        }),
        InfoScrubDirective::Retry
    );
    assert_eq!(phase.cleared, 64, "pending keeps progress");
    assert_eq!(
        phase.poll(false, |_, _| Err("cells broke".into())),
        InfoScrubDirective::Retry
    );
    assert_eq!(phase.error.as_deref(), Some("cells broke"));
    assert_eq!(phase.cleared, 64, "errors keep progress");
    assert_eq!(
        phase.poll(false, |_, _| Ok(InfoScrubOutcome::Saturated)),
        InfoScrubDirective::Retry
    );
    assert_eq!(phase.cleared, 0, "saturation resets progress");
    assert_eq!(
        phase.poll(false, |_, _| Ok(InfoScrubOutcome::Complete)),
        InfoScrubDirective::Transfer { unproven: false }
    );
    assert!(phase.error.is_none(), "completion clears transient errors");
}

/// Keymeta Task 7 teardown reporting (spec §17.4): a persistent
/// zero-substep failure retries with its concrete error carried,
/// and the timeout classifies it beside the detach outcome —
/// never a bare "probes did not detach".
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn persistent_zero_failure_reports_its_concrete_error_on_timeout() {
    use crate::inventory_capture::{Retirement, classify_retirement};
    let mut table = FakeScrubTable::full(2, 1024);
    table.fail_on_substep = Some("zero");
    let mut phase = InfoScrubPhase::default();
    for poll in 1..=2u32 {
        assert_eq!(
            phase.poll(false, |cleared, pending| {
                scrub_info_start_step(&mut table, cleared, pending, &mut generous_budget())
                    .map_err(|error| format!("{error:#}"))
            }),
            InfoScrubDirective::Retry,
            "poll {poll}: a failing zero retries"
        );
        let InfoTeardown::Failed { error } = phase.status() else {
            panic!("poll {poll}: the status carries the failure");
        };
        assert!(
            error.contains("zero"),
            "poll {poll}: the concrete zero error survives: {error}"
        );
        let Retirement::Unsettled(reason) = classify_retirement(
            true,
            false,
            None,
            None,
            &InfoTeardown::Failed {
                error: error.clone(),
            },
            Duration::from_millis(300),
        ) else {
            panic!("poll {poll}: a timed-out retirement reads unsettled");
        };
        assert!(
            reason.contains("probes detached"),
            "poll {poll}: completed detach reads as completed: {reason}"
        );
        assert!(
            !reason.contains("did not detach"),
            "poll {poll}: no detach timeout past completed detach: {reason}"
        );
        assert!(
            reason.contains(&error),
            "poll {poll}: the concrete error crosses the timeout: {reason}"
        );
    }
}

/// Keymeta Task 7 teardown reporting (spec §17.4): a persistent
/// read-back failure reports end to end like the zero twin.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn persistent_readback_failure_reports_its_concrete_error_on_timeout() {
    use crate::inventory_capture::{Retirement, classify_retirement};
    let mut table = FakeScrubTable::full(2, 1024);
    table.fail_on_substep = Some("verify");
    let mut phase = InfoScrubPhase::default();
    for poll in 1..=2u32 {
        assert_eq!(
            phase.poll(false, |cleared, pending| {
                scrub_info_start_step(&mut table, cleared, pending, &mut generous_budget())
                    .map_err(|error| format!("{error:#}"))
            }),
            InfoScrubDirective::Retry,
            "poll {poll}: a failing read-back retries"
        );
        let InfoTeardown::Failed { error } = phase.status() else {
            panic!("poll {poll}: the status carries the failure");
        };
        assert!(
            error.contains("verify"),
            "poll {poll}: the concrete read-back error survives: {error}"
        );
        let Retirement::Unsettled(reason) = classify_retirement(
            true,
            false,
            None,
            None,
            &InfoTeardown::Failed {
                error: error.clone(),
            },
            Duration::from_millis(300),
        ) else {
            panic!("poll {poll}: a timed-out retirement reads unsettled");
        };
        assert!(
            reason.contains(&error),
            "poll {poll}: the concrete error crosses the timeout: {reason}"
        );
    }
}

/// Keymeta Task 7 teardown reporting (spec §17.4): a persistent
/// remove-substep failure reports end to end like the zero twin.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn persistent_remove_failure_reports_its_concrete_error_on_timeout() {
    use crate::inventory_capture::{Retirement, classify_retirement};
    let mut table = FakeScrubTable::full(2, 1024);
    table.fail_on_substep = Some("remove");
    let mut phase = InfoScrubPhase::default();
    for poll in 1..=2u32 {
        assert_eq!(
            phase.poll(false, |cleared, pending| {
                scrub_info_start_step(&mut table, cleared, pending, &mut generous_budget())
                    .map_err(|error| format!("{error:#}"))
            }),
            InfoScrubDirective::Retry,
            "poll {poll}: a failing remove retries"
        );
        let InfoTeardown::Failed { error } = phase.status() else {
            panic!("poll {poll}: the status carries the failure");
        };
        assert!(
            error.contains("remove"),
            "poll {poll}: the concrete remove error survives: {error}"
        );
        let Retirement::Unsettled(reason) = classify_retirement(
            true,
            false,
            None,
            None,
            &InfoTeardown::Failed {
                error: error.clone(),
            },
            Duration::from_millis(300),
        ) else {
            panic!("poll {poll}: a timed-out retirement reads unsettled");
        };
        assert!(
            reason.contains(&error),
            "poll {poll}: the concrete error crosses the timeout: {reason}"
        );
    }
}
