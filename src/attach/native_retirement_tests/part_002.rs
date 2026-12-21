
#[test]
fn collected_retirement_same_pool_exact_fit_and_one_short() {
    let (_dir, pins, mut baseline, slots) = collected_case(
        2,
        Box::new(|_, _| panic!("sizing and seal do not close original links")),
    );
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots.clone(),
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let q = baseline.observe_q();
    let (ticket, requested) = crate::test_alloc::requested_peak_during(|| {
        collected_prepare_to_ticket(&mut baseline, &q, &mut input, &reserve).unwrap()
    });
    assert!(!requested.incomplete && requested.failed_requests == 0);
    let exact = pool.snapshot().peak_charged_bytes;
    let initial = SEMANTIC_TRANSITION_SCRATCH + COLLECTED_INPUT_BYTES;
    assert!(
        exact > initial,
        "native cursor/ticket storage must be prepaid"
    );
    assert!(
        exact - initial >= requested.realloc_overlap_bytes,
        "actual new allocations must fit their additional live charge: {requested:?}"
    );
    assert!(input.is_none());
    assert_eq!(baseline.native_counts(), (0, 0, 0, 0));
    drop(ticket);
    drop(baseline);

    // Repeat the real admission boundary on the SAME provider/file and same
    // input capacities, rather than mirroring a production sizing formula.
    for (limit, healthy) in [(exact, true), (exact - 1, false)] {
        let mut native = CollectedRetirementFixture::new(
            &slots,
            &pins,
            Box::new(|_, _| panic!("an envelope test must not close native ownership")),
        );
        let q = native.observe_q();
        let pool = SemanticResourcePool::reference_limit(limit);
        let reserve = pool.reserver();
        let removed = slots.clone();
        let ptr = removed.as_ptr();
        let mut input = Some(collected_input(
            removed,
            reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
        ));
        let links = native.original_links();
        let retained = native.retained_slots();
        let result = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve);
        assert_eq!(result.is_ok(), healthy);
        if healthy {
            assert!(input.is_none());
            assert_eq!(pool.snapshot().peak_charged_bytes, exact);
        } else {
            let input = input
                .as_ref()
                .expect("short admission returns its untouched input");
            assert_eq!(input.removed.as_ptr(), ptr);
            assert_eq!(input.removed, slots);
            assert_eq!(pool.snapshot().charged_bytes, initial);
        }
        assert_eq!(native.original_links(), links);
        assert_eq!(native.retained_slots(), retained);
        assert_eq!(native.native_counts(), (0, 0, 0, 0));
        assert_eq!(native.reads_and_transfers().1, 0);
    }
}

#[test]
fn collected_retirement_foreign_q_ticket_and_worker_are_untouched() {
    use super::super::cleanup_worker::concurrency_tests::{CloseGate, ReleaseGuard};

    let gate = Arc::new(CloseGate::default());
    let closer_gate = Arc::clone(&gate);
    let (_dir, pins, mut native, slots) = collected_case(
        1,
        Box::new(move |owned, producer| {
            if producer == ProducerProgram::UProbe("p11_return") {
                closer_gate.before_close(0);
                drop(owned);
                closer_gate.after_close(0);
            } else {
                drop(owned);
            }
            Ok(())
        }),
    );
    let release_guard = ReleaseGuard(Arc::clone(&gate));
    let mut foreign = CollectedRetirementFixture::new(
        &slots,
        &pins,
        Box::new(|_, _| panic!("foreign ownership must not be submitted")),
    );
    let q = native.observe_q();
    let other_q = foreign.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let removed = slots.clone();
    let ptr = removed.as_ptr();
    let mut input = Some(collected_input(
        removed,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let links = native.original_links();
    let before = pool.snapshot();
    assert!(native.prepare(&other_q, &mut input, &reserve, 1).is_err());
    assert_eq!(input.as_ref().unwrap().removed.as_ptr(), ptr);
    assert_eq!(pool.snapshot(), before);
    assert_eq!(native.original_links(), links);
    assert_eq!(native.native_counts(), (0, 0, 0, 0));

    let mut stale = CollectedRetirementFixture::new(
        &slots,
        &pins,
        Box::new(|_, _| panic!("post-Q producer movement cannot authorize detach")),
    );
    let stale_q = stale.observe_q();
    stale.append_after_q();
    let mut stale_input = Some(collected_input(
        slots.clone(),
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let stale_identity = stale_input.as_ref().unwrap().identity;
    let stale_links = stale.original_links();
    assert!(
        stale
            .prepare(&stale_q, &mut stale_input, &reserve, 1)
            .is_err()
    );
    assert_eq!(stale_input.as_ref().unwrap().identity, stale_identity);
    assert_eq!(stale.original_links(), stale_links);
    assert_eq!(stale.native_counts(), (0, 0, 0, 0));
    assert_eq!(stale.remaining_records(), (2, 1));

    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    let other_pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let other_reserve = other_pool.reserver();
    let mut other_input = Some(collected_input(
        slots,
        other_reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let other_ticket =
        collected_prepare_to_ticket(&mut foreign, &other_q, &mut other_input, &other_reserve)
            .unwrap();
    assert!(native.begin(&q, &other_ticket, 1).is_err());
    assert!(foreign.begin(&other_q, &ticket, 1).is_err());
    assert_eq!(native.original_links(), links);
    assert_eq!(native.native_counts(), (0, 0, 0, 0));
    assert_eq!(foreign.native_counts(), (0, 0, 0, 0));

    collected_submit(&mut native, &q, &ticket);
    assert!(gate.wait_for(Duration::from_secs(2), |state| state.started.contains(&0)));
    assert_eq!(native.native_counts(), (2, 2, 1, 0));
    assert!(
        native
            .poll_with_worker(&q, &ticket, foreign.worker())
            .is_err()
    );
    let before = native.reads_and_transfers();
    let no_work = native.poll(&q, &ticket, 0).unwrap();
    assert_eq!(no_work.used, 0);
    assert!(matches!(no_work.state, CollectedRetirementState::Yielded));
    assert_eq!(native.reads_and_transfers(), before);
    let pending = native.poll(&q, &ticket, 1).unwrap();
    assert_eq!(pending.used, 1);
    assert!(matches!(pending.state, CollectedRetirementState::Pending));
    gate.release_all();
    let original = collected_close(&mut native, &q, &ticket);
    let (removed, storage) = original.into_removed();
    assert_eq!(removed.as_ptr(), ptr);
    assert!(reserve.covers(&storage, COLLECTED_INPUT_BYTES));
    assert!(
        native.worker().running(),
        "batch release must not require pool join"
    );
    assert!(native.poll(&q, &ticket, 1).is_err(), "closure is once-only");
    assert!(native.join().completed);
    drop(release_guard);
}

#[test]
fn collected_retirement_changed_input_cannot_inherit_preflight_credit() {
    for (same_allocation, grow_deep) in [(false, true), (true, false), (true, true)] {
        let (_dir, _pins, mut native, slots) = collected_case(
            4,
            Box::new(|_, _| panic!("changed preflight input cannot reach native mutation")),
        );
        let q = native.observe_q();
        let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
        let reserve = pool.reserver();
        let mut input = Some(collected_input(
            slots,
            reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
        ));
        let old_identity = input.as_ref().unwrap().identity;
        for _ in 0..3 {
            let progress = native.prepare(&q, &mut input, &reserve, 1).unwrap();
            assert_eq!(progress.used, 1);
            assert!(matches!(
                progress.state,
                CollectedRetirementState::Preparing
            ));
            assert!(input.is_some(), "the deep input is still caller-owned");
        }
        let (original, storage) = input.take().unwrap().into_removed();
        let old_ptr = original.as_ptr();
        let mut replacement = if same_allocation {
            original
        } else {
            let copy = original.clone();
            // Keep the previous owner alive so pointer reuse cannot make this
            // distinct-input branch accidentally equal the old allocation.
            assert_ne!(copy.as_ptr(), old_ptr);
            copy
        };
        if grow_deep {
            replacement[0].names[0].reserve_exact(COLLECTED_INPUT_BYTES * 2);
        }
        if same_allocation {
            assert_eq!(replacement.as_ptr(), old_ptr);
        }
        let ptr = replacement.as_ptr();
        let capacity = replacement.capacity();
        input = Some(collected_input(replacement, storage));
        assert_ne!(input.as_ref().unwrap().identity, old_identity);
        let identity = input.as_ref().unwrap().identity;
        let links = native.original_links();
        // Pin refusal of an input replacement during this active preflight.
        // Even an unchanged, fully covered SAME Vec re-wrap has a new owner;
        // eventual budget rejection would not detect inherited sizing credit.
        assert!(native.prepare(&q, &mut input, &reserve, 1).is_err());
        let input = input.as_ref().unwrap();
        assert_eq!(input.identity, identity);
        assert_eq!(input.removed.as_ptr(), ptr);
        assert_eq!(input.removed.capacity(), capacity);
        if grow_deep {
            assert!(input.removed[0].names[0].capacity() > COLLECTED_INPUT_BYTES);
        }
        assert_eq!(native.original_links(), links);
        assert_eq!(native.native_counts(), (0, 0, 0, 0));
        assert_eq!(native.reads_and_transfers().1, 0);
        assert_eq!(
            pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH + COLLECTED_INPUT_BYTES
        );
    }
}

#[test]
fn collected_retirement_input_identity_exhaustion_returns_original_owners() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let (_dir, _pins, _native, slots) = collected_case(
        1,
        Box::new(|_, _| panic!("input packaging does not retire a native link")),
    );
    let ptr = slots.as_ptr();
    let original = slots.clone();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let storage = reserve.reserve(COLLECTED_INPUT_BYTES).unwrap();
    let issuer = AtomicU64::new(u64::MAX - 1);
    let (last, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
        RetainedRetirementInput::from_reserved_removed_with_issuer(slots, storage, &issuer)
    });
    assert_eq!((allocations, bytes), (0, 0));
    let last = match last {
        Ok(input) => input,
        Err(_) => panic!("the final nonzero identity is still available"),
    };
    assert_eq!(last.identity.get(), u64::MAX);
    let (mut removed, mut storage) = last.into_removed();
    for _ in 0..2 {
        let (result, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            RetainedRetirementInput::from_reserved_removed_with_issuer(removed, storage, &issuer)
        });
        assert_eq!((allocations, bytes), (0, 0));
        let refusal = match result {
            Err(refusal) => refusal,
            Ok(_) => panic!("exhausted identities must never wrap or be reused"),
        };
        (removed, storage) = refusal.into_removed();
        assert_eq!(removed.as_ptr(), ptr);
        assert_eq!(removed, original);
        assert!(reserve.covers(&storage, COLLECTED_INPUT_BYTES));
        assert_eq!(issuer.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(
            pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH + COLLECTED_INPUT_BYTES
        );
    }
    drop(storage);
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
}

#[test]
fn collected_retirement_external_ticket_clone_is_bounded_and_inert() {
    let (dir, pins, mut native, slots) = collected_case(
        4,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let file = native.original_file();
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let ptr = slots.as_ptr();
    let original = slots.clone();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    let (external, requested) = crate::test_alloc::requested_peak_during(|| {
        let before_clone = crate::test_alloc::armed_requested_snapshot();
        let external = ticket.clone();
        assert_eq!(crate::test_alloc::armed_requested_snapshot(), before_clone);
        external
    });
    {
        collected_submit(&mut native, &q, &ticket);
        let returned = collected_close(&mut native, &q, &ticket);
        assert_eq!(native.native_counts(), (8, 8, 8, 0));
        assert!(native.worker().running());
        let (removed, storage) = returned.into_removed();
        assert_eq!(removed.as_ptr(), ptr);
        assert_eq!(removed, original);
        assert!(reserve.covers(&storage, COLLECTED_INPUT_BYTES));
        let receipt = native.join();
        assert!(receipt.completed);
        assert_eq!(
            (receipt.total, receipt.released, receipt.uncertain),
            (8, 8, 0)
        );
        drop(removed);
        drop(storage);
        drop(ticket);
        drop(native);
        drop(pins);
        drop(dir);
        assert!(
            file.upgrade().is_none(),
            "external identity cannot retain an old provider"
        );
        assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
    }
    assert!(!requested.incomplete && requested.failed_requests == 0);
    assert!(
        requested.live_bytes <= 64 && requested.live_blocks <= 2,
        "an external ticket may retain only constant-size identities, not a selection: {requested:?}"
    );
    let charged = pool.snapshot();
    let (_, allocations, bytes) = crate::test_alloc::count_allocs_during(|| drop(external));
    assert_eq!((allocations, bytes), (0, 0));
    assert_eq!(pool.snapshot(), charged);
    assert!(file.upgrade().is_none());
}

#[test]
fn collected_retirement_cancel_before_and_after_first_mutation() {
    for post_take in [false, true] {
        let (_dir, _pins, mut native, slots) = collected_case(
            2,
            Box::new(|_, _| panic!("untouched cancellation cannot close")),
        );
        let q = native.observe_q();
        let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
        let reserve = pool.reserver();
        let ptr = slots.as_ptr();
        let mut input = Some(collected_input(
            slots,
            reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
        ));
        let original = native.original_links();
        let mut ticket = None;
        for _ in 0..COLLECTED_CREDITS {
            let progress = native.prepare(&q, &mut input, &reserve, 1).unwrap();
            assert_eq!(progress.used, 1);
            if !post_take {
                break;
            }
            if input.is_none() {
                assert!(matches!(
                    progress.state,
                    CollectedRetirementState::Preparing
                ));
                ticket = Some(
                    progress
                        .ticket
                        .expect("post-take preparation has a cancel identity"),
                );
                break;
            }
        }
        assert_eq!(input.is_none(), post_take);
        assert_eq!(ticket.is_some(), post_take);
        let before = (native.reads_and_transfers(), pool.snapshot());
        let (zero, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            native.cancel(input.as_ref(), ticket.as_ref(), 0).unwrap()
        });
        assert_eq!((zero.used, allocations), (0, 0));
        assert!(zero.ticket.is_none());
        assert_eq!((native.reads_and_transfers(), pool.snapshot()), before);
        let mut returned = None;
        for poll in 0..COLLECTED_CREDITS {
            let progress = native.cancel(input.as_ref(), ticket.as_ref(), 1).unwrap();
            assert_eq!(progress.used, 1);
            match progress.state {
                CollectedRetirementState::Yielded if !post_take => break,
                CollectedRetirementState::Preparing => yield_to_worker(poll),
                CollectedRetirementState::RefusedUntouched(input) => {
                    returned = Some(input);
                    break;
                }
                _ => panic!("untouched cancellation lost its original owner"),
            }
        }
        if post_take {
            input = Some(returned.expect("same input returned after bounded cleanup"));
        }
        assert_eq!(input.as_ref().unwrap().removed.as_ptr(), ptr);
        assert_eq!(native.original_links(), original);
        assert_eq!(native.native_counts(), (0, 0, 0, 0));
        assert_eq!(
            pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH + COLLECTED_INPUT_BYTES
        );
        assert!(!native.blocking());
    }

    let (_dir, _pins, mut native, slots) = collected_case(
        2,
        Box::new(|_, _| panic!("first invalidation precedes FD extraction")),
    );
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    let links = native.original_links();
    for _ in 0..COLLECTED_CREDITS {
        let progress = native.begin(&q, &ticket, 1).unwrap();
        assert_eq!(progress.used, 1);
        if native.recorded_generation(0).is_none() {
            break;
        }
        assert_eq!(native.native_counts(), (0, 0, 0, 0));
    }
    assert!(native.recorded_generation(0).is_none());
    assert_eq!(native.original_links().len(), links.len());
    assert_eq!(native.native_counts(), (0, 0, 0, 0));
    let charge = pool.snapshot().charged_bytes;
    let refused = native.cancel(None, Some(&ticket), 1).unwrap();
    assert!(matches!(
        refused.state,
        CollectedRetirementState::RefusedRetained
    ));
    assert!(native.blocking());
    assert_eq!(pool.snapshot().charged_bytes, charge);
    assert_eq!(native.native_counts(), (0, 0, 0, 0));
}

#[test]
fn collected_retirement_foreign_cancel_preserves_active_preparation() {
    let closes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_closes = Arc::clone(&closes);
    let (_dir, _pins, mut native, slots) = collected_case(
        2,
        Box::new(move |owned, _| {
            drop(owned);
            count_closes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }),
    );
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots.clone(),
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let other = collected_input(slots, reserve.reserve(COLLECTED_INPUT_BYTES).unwrap());
    native.prepare(&q, &mut input, &reserve, 1).unwrap();
    let before = pool.snapshot();
    assert!(native.cancel(Some(&other), None, 1).is_err());
    assert_eq!(pool.snapshot(), before);
    assert!(native.blocking());
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    assert!(native.cancel(Some(&other), Some(&ticket), 1).is_err());
    assert!(native.cancel(Some(&other), None, 1).is_err());
    assert!(native.blocking());
    assert_eq!(
        closes.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "foreign cancellation cannot close original ownership"
    );
    assert_eq!(native.native_counts(), (0, 0, 0, 0));
    collected_submit(&mut native, &q, &ticket);
    drop(collected_close(&mut native, &q, &ticket));
    assert!(native.join().completed);
    assert_eq!(closes.load(std::sync::atomic::Ordering::Relaxed), 4);
}

#[test]
fn collected_retirement_batch_close_precedes_terminal_join() {
    let (_dir, _pins, mut native, slots) = collected_case(
        2,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    drop(collected_close(&mut native, &q, &ticket));
    assert!(native.worker().running());
    assert_eq!(native.native_counts(), (4, 4, 4, 0));
    assert!(!native.blocking());
    let receipt = native.join();
    assert!(receipt.completed);
    assert_eq!(
        (receipt.total, receipt.released, receipt.uncertain),
        (4, 4, 0)
    );
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
}

#[test]
fn collected_retirement_failed_handoff_keeps_files_and_charge() {
    let (_dir, pins, mut native, slots) =
        collected_case(2, Box::new(|_, _| panic!("closed worker must refuse")));
    let file = native.original_file();
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    for _ in 0..COLLECTED_CREDITS {
        let progress = native.begin(&q, &ticket, 1).unwrap();
        assert_eq!(progress.used, 1);
        if native.recorded_generation(0).is_none() {
            break;
        }
    }
    assert!(native.recorded_generation(0).is_none());
    assert_eq!(native.native_counts(), (0, 0, 0, 0));
    let charged = pool.snapshot().charged_bytes;
    native.worker().begin_terminal();
    let mut refused = false;
    for _ in 0..COLLECTED_CREDITS {
        let progress = native.begin(&q, &ticket, 1).unwrap();
        if matches!(progress.state, CollectedRetirementState::RefusedRetained) {
            refused = true;
            break;
        }
    }
    assert!(refused);
    assert!(native.blocking());
    assert!(file.upgrade().is_some());
    assert_eq!(pool.snapshot().charged_bytes, charged);
    drop(pins);
    drop(native);
    assert!(
        file.upgrade().is_some(),
        "abandoned debt retains provider custody"
    );
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn collected_retirement_batch_released_while_worker_alive_then_joined_receipt() {
    let (_dir, _pins, mut native, slots) = collected_case(
        2,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    drop(collected_close(&mut native, &q, &ticket));
    // The graph verdict follows its exact batch ticket: poll returned Closed
    // with no join, so the worker still runs.
    assert!(native.worker().running());
    // Whole-Session completion stays gated on the joined receipt: a later
    // try_join reaps one receipt whose closed count includes that batch once.
    let mut receipt = None;
    wait_for(|| {
        receipt = native.try_join();
        receipt.is_some()
    });
    let receipt = receipt.expect("a live worker joins after shutdown");
    assert!(receipt.completed);
    assert_eq!(
        (receipt.total, receipt.released, receipt.uncertain),
        (4, 4, 0)
    );
    assert!(!native.worker().running());
    let again = native
        .try_join()
        .expect("a settled worker reaps its receipt again");
    assert!(again.completed);
    assert_eq!(
        (again.total, again.released, again.uncertain),
        (4, 4, 0),
        "the closed batch is counted exactly once"
    );
}

#[test]
fn collected_retirement_failed_batch_keeps_custody_and_unproved_completion() {
    let (_dir, _pins, mut native, slots) = collected_case(
        2,
        Box::new(|owned, producer| {
            drop(owned);
            if producer == ProducerProgram::UProbe("p11_return") {
                Err("real collected closer failure".into())
            } else {
                Ok(())
            }
        }),
    );
    let file = native.original_file();
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    let charged = pool.snapshot().charged_bytes;
    let links = native.original_links();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut refused = false;
    for poll in 0..COLLECTED_CREDITS {
        assert!(
            Instant::now() < deadline,
            "a failed original batch must refuse, not hang"
        );
        let progress = native.poll(&q, &ticket, 1).unwrap();
        assert_eq!(progress.used, 1);
        match progress.state {
            CollectedRetirementState::Pending => yield_to_worker(poll),
            CollectedRetirementState::RefusedRetained => {
                refused = true;
                break;
            }
            _ => panic!("a failed original batch keeps custody, never closure"),
        }
    }
    assert!(refused, "a failed batch refuses retained");
    // The cursor, files and leases are kept: the fence still holds, the
    // cursor still answers, and nothing was refunded or released.
    assert!(native.blocking());
    assert!(matches!(
        native.poll(&q, &ticket, 1).unwrap().state,
        CollectedRetirementState::RefusedRetained
    ));
    assert_eq!(native.original_links(), links);
    assert_eq!(native.native_counts().0, 4);
    assert!(file.upgrade().is_some());
    assert_eq!(pool.snapshot().charged_bytes, charged);
    // The Session's later mint is Unproved: the joined receipt is incomplete,
    // and the Session's own detach adjudication refuses it as uncertain —
    // the exact evidence its terminal detach settles as Unproved, which the
    // mint join gates refuse. No consuming drive, resubmission, or
    // deadline-as-completion anywhere on this path.
    let receipt = native.join();
    assert!(!receipt.completed);
    assert!(!receipt.failures.is_empty());
    let joined = super::super::cleanup_worker::settle_cleanup_exit(
        super::super::cleanup_worker::CleanupExit::Completed(receipt),
    )
    .unwrap();
    let mut detached = true;
    let verdict = super::super::finish_producer_detach(&mut detached, &joined, Ok(()));
    assert!(!detached);
    assert!(
        verdict
            .unwrap_err()
            .to_string()
            .contains("remains uncertain"),
        "an incomplete joined receipt cannot settle the Session detach"
    );
}

#[test]
fn collected_retirement_rank_and_partial_multi_are_exact() {
    use super::super::cleanup_worker::concurrency_tests::{CloseGate, ReleaseGuard};
    let gate = Arc::new(CloseGate::default());
    let closer = Arc::clone(&gate);
    let returned = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let returns = Arc::clone(&returned);
    let (_dir, _pins, mut native, slots) = collected_case(
        2,
        Box::new(move |owned, producer| {
            if producer == ProducerProgram::UProbe("p11_entry") {
                closer.before_close(0);
                drop(owned);
                closer.after_close(0);
            } else {
                returns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                drop(owned);
            }
            Ok(())
        }),
    );
    native.combine_original_groups();
    let release = ReleaseGuard(Arc::clone(&gate));
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut partial = Some(collected_input(
        vec![slots[0].clone()],
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ptr = partial.as_ref().unwrap().removed.as_ptr();
    let links = native.original_links();
    let result = collected_prepare_to_ticket(&mut native, &q, &mut partial, &reserve);
    assert!(result.is_err());
    assert_eq!(partial.as_ref().unwrap().removed.as_ptr(), ptr);
    assert_eq!(native.original_links(), links);
    assert_eq!(native.native_counts(), (0, 0, 0, 0));
    assert!(
        !native.blocking(),
        "untouched partial refusal must release its own fence"
    );
    drop(partial);
    let mut full = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut full, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    assert!(gate.wait_for(Duration::from_secs(2), |state| state.started.contains(&0)));
    assert_eq!(returned.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert!(matches!(
        native.poll(&q, &ticket, 1).unwrap().state,
        CollectedRetirementState::Pending
    ));
    gate.release_all();
    drop(collected_close(&mut native, &q, &ticket));
    assert_eq!(returned.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(native.native_counts(), (2, 2, 2, 0));
    assert!(native.join().completed);
    drop(release);
}

#[test]
fn collected_retirement_metadata_release_respects_one_credit() {
    let (_dir, _pins, mut native, slots) = collected_case(
        4,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    wait_for(|| native.native_counts() == (8, 8, 8, 0));
    let count = native.retained_slots().len();
    let before = pool.snapshot().charged_bytes;
    let progress = native.poll(&q, &ticket, 1).unwrap();
    assert_eq!(progress.used, 1);
    assert!(matches!(progress.state, CollectedRetirementState::Pending));
    assert!(native.retained_slots().len() >= count.saturating_sub(1));
    assert_eq!(
        pool.snapshot().charged_bytes,
        before,
        "backing remains paid throughout disposal"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut closed = false;
    for poll in 0..COLLECTED_CREDITS {
        assert!(Instant::now() < deadline);
        let before = native.foreground_backing_items();
        let progress = native.poll(&q, &ticket, 1).unwrap();
        assert_eq!(progress.used, 1);
        assert!(
            before.saturating_sub(native.foreground_backing_items()) <= 1,
            "one credit cannot dispose multiple foreground cursor items"
        );
        match progress.state {
            CollectedRetirementState::Pending => {
                yield_while_waiting(poll, native.foreground_backing_items() < before);
            }
            CollectedRetirementState::Closed(input) => {
                drop(input);
                closed = true;
                break;
            }
            _ => panic!("healthy metadata disposition lost original ownership"),
        }
    }
    assert!(closed);
    assert!(native.join().completed);
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
}

#[test]
fn collected_retirement_authenticates_bound_from_original_registry() {
    let (_dir, pins, _old, mut slots) = collected_case(2, Box::new(|_, _| panic!("unused owner")));
    // A small real owner demonstrates the validated physical index domain;
    // no8192 native population or experimental scalar grants authority here.
    slots[1].index = p11scope_ebpf_common::MAX_SLOTS + 1;
    let mut native = CollectedRetirementFixture::new(
        &slots,
        &pins,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    drop(collected_close(&mut native, &q, &ticket));
    assert_eq!(native.native_counts(), (4, 4, 4, 0));
    assert!(native.join().completed);
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
}
