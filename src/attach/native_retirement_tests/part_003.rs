
#[test]
fn collected_retirement_worker_failure_retains_actual_paid_provider() {
    use super::super::cleanup_worker::{CollectedCleanupRetention, collected_allocation_charge};
    for failure in 0..3 {
        let closed_channel = failure == 2;
        let (dir, pins, target) = fixture();
        let file = target.retirement_lease().unwrap();
        let weak = Arc::downgrade(&file);
        let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
        let reserve = pool.reserver();
        let bytes = collected_allocation_charge(1, 1).unwrap();
        let guard = CollectedCleanupRetention::new(reserve.reserve(bytes).unwrap(), 1);
        guard.retain_file(file);
        let mut worker = CleanupWorker::pre_start_with(
            Box::new(move |_owned, _| {
                if failure == 1 {
                    panic!("actual caught native-close panic");
                }
                Err("actual retained native-close failure".into())
            }),
            Arc::new(|| Duration::ZERO),
        );
        if closed_channel {
            assert!(worker.join().completed);
        }
        let leaf = OwnedLink::Multi(vec![File::open("/dev/null").unwrap().into()]);
        let result = worker.submit_collected(
            vec![(leaf, ProducerProgram::UProbe("p11_entry"))],
            Arc::new(Vec::new()),
            Arc::clone(&guard),
        );
        let ticket = if closed_channel {
            let failure = result.expect_err("closed original worker refuses the same owned leaf");
            worker.retain_unsubmitted(failure);
            None
        } else {
            Some(result.expect("original running worker owns the leaf"))
        };
        drop(guard);
        drop(target);
        drop(pins);
        drop(dir);
        if let Some(ticket) = ticket {
            wait_for(|| ticket.status() == BatchStatus::Failed);
            let receipt = worker.join();
            assert!(!receipt.completed);
            assert_eq!(
                (receipt.total, receipt.released, receipt.uncertain),
                (1, 0, 1)
            );
            drop(ticket);
        }
        assert!(weak.upgrade().is_some());
        assert_eq!(
            pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH + bytes
        );
        drop(worker);
        assert!(
            weak.upgrade().is_some(),
            "explicit abandon retains its original guard"
        );
        assert_eq!(
            pool.snapshot().charged_bytes,
            SEMANTIC_TRANSITION_SCRATCH + bytes
        );
    }
}

#[test]
fn collected_retirement_refused_pool_keeps_preflight_and_posttake_owner() {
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
    let foreign = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let ptr = slots.as_ptr();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    for _ in 0..COLLECTED_CREDITS {
        if native.preflight_at_input_coverage() {
            break;
        }
        assert_eq!(native.prepare(&q, &mut input, &reserve, 1).unwrap().used, 1);
    }
    assert!(native.preflight_at_input_coverage());
    let checkpoint = native.preflight_checkpoint();
    let reads = native.reads_and_transfers();
    let charged = pool.snapshot();
    let (zero, allocations, _) = crate::test_alloc::count_allocs_during(|| {
        native
            .prepare(&q, &mut input, &foreign.reserver(), 0)
            .unwrap()
    });
    assert_eq!((zero.used, allocations), (0, 0));
    assert!(zero.ticket.is_none());
    assert_eq!(native.preflight_checkpoint(), checkpoint);
    assert_eq!(native.reads_and_transfers(), reads);
    assert_eq!(pool.snapshot(), charged);
    assert!(
        native
            .prepare(&q, &mut input, &foreign.reserver(), 1)
            .is_err()
    );
    assert!(native.blocking());
    assert_eq!(native.preflight_checkpoint(), checkpoint);
    assert_eq!(native.reads_and_transfers(), reads);
    assert_eq!(input.as_ref().unwrap().removed.as_ptr(), ptr);
    assert_eq!(pool.snapshot(), charged);

    for _ in 0..COLLECTED_CREDITS {
        if native.preflight_at_admission() {
            break;
        }
        native.prepare(&q, &mut input, &reserve, 1).unwrap();
    }
    assert!(native.preflight_at_admission());
    let checkpoint = native.preflight_checkpoint();
    let room = pool.snapshot().limit_bytes - pool.snapshot().charged_bytes;
    let competing = reserve.reserve(room).unwrap();
    let full = pool.snapshot().charged_bytes;
    assert!(native.prepare(&q, &mut input, &reserve, 1).is_err());
    assert_eq!(native.preflight_checkpoint(), checkpoint);
    assert!(native.blocking());
    assert_eq!(pool.snapshot().charged_bytes, full);
    assert_eq!(input.as_ref().unwrap().removed.as_ptr(), ptr);
    drop(competing);
    let progress = native.prepare(&q, &mut input, &reserve, 1).unwrap();
    assert_eq!(progress.used, 1);
    assert!(
        input.is_none(),
        "correct owner resumes admission without restarting its scan"
    );
    let cancel_identity = progress
        .ticket
        .expect("first take owns a cancellation identity");
    assert!(matches!(
        progress.state,
        CollectedRetirementState::Preparing
    ));
    let phase = native.cursor_phase();
    let reads = native.reads_and_transfers();
    let charged = pool.snapshot();
    let (zero, allocations, _) = crate::test_alloc::count_allocs_during(|| {
        native
            .prepare(&q, &mut input, &foreign.reserver(), 0)
            .unwrap()
    });
    assert_eq!((zero.used, allocations), (0, 0));
    assert!(zero.ticket.is_none());
    assert!(
        native
            .prepare(&q, &mut input, &foreign.reserver(), 1)
            .is_err()
    );
    assert_eq!(native.cursor_phase(), phase);
    assert_eq!(native.reads_and_transfers(), reads);
    assert_eq!(pool.snapshot(), charged);
    // Even a same-pool lease shorter than the checked deep input cannot
    // replace its retained payment and inherit prepared allocation credit.
    let paid = native.replace_taken_input_storage(reserve.reserve(1).unwrap());
    assert!(native.prepare(&q, &mut input, &reserve, 1).is_err());
    assert_eq!(native.cursor_phase(), phase);
    assert_eq!(native.reads_and_transfers(), reads);
    let short = native.replace_taken_input_storage(paid);
    drop(short);
    let room = pool.snapshot().limit_bytes - pool.snapshot().charged_bytes;
    let competing = reserve.reserve(room).unwrap();
    let full = pool.snapshot().charged_bytes;
    let resumed = native.prepare(&q, &mut input, &reserve, 1).unwrap();
    assert_eq!(resumed.used, 1);
    assert!(matches!(resumed.state, CollectedRetirementState::Preparing));
    assert_eq!(
        pool.snapshot().charged_bytes,
        full,
        "already precharged preparation does not require free pool capacity"
    );
    drop(competing);
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    assert!(
        native
            .cancel(None, Some(&cancel_identity), 0)
            .unwrap()
            .ticket
            .is_none()
    );
    collected_submit(&mut native, &q, &ticket);
    let phase = native.cursor_phase();
    assert!(
        native.prepare(&q, &mut input, &reserve, 1).is_err(),
        "preparation cannot turn an already-mutated carrier into untouched disposal"
    );
    assert_eq!(native.cursor_phase(), phase);
    let original = collected_close(&mut native, &q, &ticket);
    assert_eq!(original.removed.as_ptr(), ptr);
    drop(original);
    assert!(native.join().completed);
}

#[test]
fn collected_retirement_undercharge_keeps_original_cancellation_owner() {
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
    let ptr = slots.as_ptr();
    let mut input = Some(collected_input(slots, reserve.reserve(1).unwrap()));
    for _ in 0..COLLECTED_CREDITS {
        if native.preflight_at_input_coverage() {
            break;
        }
        native.prepare(&q, &mut input, &reserve, 1).unwrap();
    }
    assert!(native.preflight_at_input_coverage());
    let checkpoint = native.preflight_checkpoint();
    assert!(native.prepare(&q, &mut input, &reserve, 1).is_err());
    assert_eq!(native.preflight_checkpoint(), checkpoint);
    assert!(native.blocking());
    assert_eq!(input.as_ref().unwrap().removed.as_ptr(), ptr);
    assert_eq!(native.native_counts(), (0, 0, 0, 0));
    let cancel = native.cancel(input.as_ref(), None, 1).unwrap();
    assert_eq!(cancel.used, 1);
    assert!(matches!(cancel.state, CollectedRetirementState::Yielded));
    assert!(!native.blocking());
    let (removed, short) = input.take().unwrap().into_removed();
    drop(short);
    input = Some(collected_input(
        removed,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    let original = collected_close(&mut native, &q, &ticket);
    assert_eq!(original.removed.as_ptr(), ptr);
    drop(original);
    assert!(native.join().completed);
}

#[test]
fn collected_retirement_partial_extract_drop_never_queues_return_before_entry() {
    for partial in [true, false] {
        let closes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = Arc::clone(&closes);
        let (_dir, pins, mut native, slots) = collected_case(
            1,
            Box::new(move |owned, producer| {
                observed.lock().unwrap().push(producer);
                drop(owned);
                Ok(())
            }),
        );
        let file = native.original_file();
        let return_fd = native.original_return_fd();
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
            let reached = if partial {
                native.extraction_has_return_before_entry()
            } else {
                native.all_extracted_before_transfer()
            };
            if reached {
                break;
            }
        }
        assert!(if partial {
            native.extraction_has_return_before_entry()
        } else {
            native.all_extracted_before_transfer()
        });
        assert_eq!(native.native_counts(), (0, 0, 0, 0));
        let charge = pool.snapshot().charged_bytes;
        drop(pins);
        let mut worker = native.abandon_for_drop();
        let receipt = worker.join();
        let order = closes.lock().unwrap().clone();
        if partial {
            assert_eq!(order, vec![ProducerProgram::UProbe("p11_entry")]);
            assert!(
                !receipt.completed,
                "the actual unsubmitted return is uncertain"
            );
            assert_eq!(
                (receipt.total, receipt.released, receipt.uncertain),
                (1, 1, 1)
            );
            // SAFETY: read-only query of the original still-owned harmless FD.
            assert!(unsafe { libc::fcntl(return_fd, libc::F_GETFD) } >= 0);
        } else {
            assert_eq!(
                order,
                vec![
                    ProducerProgram::UProbe("p11_entry"),
                    ProducerProgram::UProbe("p11_return")
                ]
            );
            assert_eq!(
                (receipt.total, receipt.released, receipt.uncertain),
                (2, 2, 0)
            );
            assert!(
                receipt.completed,
                "native2/2/0 is truthful; it grants no graph/cancel completion"
            );
        }
        assert!(file.upgrade().is_some());
        assert_eq!(pool.snapshot().charged_bytes, charge);
        drop(worker);
        assert!(file.upgrade().is_some());
    }
}

#[test]
fn collected_retirement_final_file_and_exports_release_on_original_worker() {
    let (_dir, pins, mut native, slots, exports) = super::fixture::exported_owner_case();
    let file = native.original_file();
    let q = native.observe_q();
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let ptr = slots.as_ptr();
    let mut input = Some(collected_input(
        slots,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut input, &reserve).unwrap();
    let (entered, on_worker) = mpsc::channel();
    let (resume, blocked) = mpsc::channel();
    native.observe_retained_release(entered, blocked);
    struct Resume(Option<mpsc::Sender<()>>);
    impl Drop for Resume {
        fn drop(&mut self) {
            if let Some(resume) = self.0.take() {
                let _ = resume.send(());
            }
        }
    }
    let resume = Resume(Some(resume));
    collected_submit(&mut native, &q, &ticket);
    wait_for(|| native.native_counts() == (4, 4, 4, 0));
    drop(pins);
    assert!(file.upgrade().is_some() && exports.upgrade().is_some());
    let charged = pool.snapshot().charged_bytes;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut executing = None;
    let mut backing = native.foreground_backing_items();
    for poll in 0..COLLECTED_CREDITS {
        assert!(Instant::now() < deadline);
        let progress = native.poll(&q, &ticket, 1).unwrap();
        assert_eq!(progress.used, 1);
        assert!(matches!(progress.state, CollectedRetirementState::Pending));
        if let Ok(thread) = on_worker.try_recv() {
            executing = Some(thread);
            break;
        }
        let now = native.foreground_backing_items();
        let progressed = now < backing;
        backing = now;
        yield_while_waiting(poll, progressed);
    }
    let executing = executing.expect("actual retained-owner release reached original worker");
    assert_ne!(executing, std::thread::current().id());
    assert_eq!(
        executing,
        native.original_worker_thread_id(),
        "the SAME prestarted coordinator executes actual owner destruction"
    );
    assert!(native.worker().running());
    assert_eq!(
        native.native_counts(),
        (4, 4, 4, 0),
        "metadata is not a native FD payload"
    );
    assert!(file.upgrade().is_some() && exports.upgrade().is_some());
    assert_eq!(
        pool.snapshot().charged_bytes,
        charged,
        "queued owner/backing still paid before real drop"
    );
    let progress = native.poll(&q, &ticket, 1).unwrap();
    assert!(matches!(progress.state, CollectedRetirementState::Pending));
    drop(resume);
    let original = collected_close(&mut native, &q, &ticket);
    assert_eq!(original.removed.as_ptr(), ptr);
    assert!(
        file.upgrade().is_none(),
        "Closed follows actual final File owner drop"
    );
    assert!(
        exports.upgrade().is_none(),
        "Closed follows actual final nonempty export owner drop"
    );
    assert!(
        native.worker().running(),
        "batch/metadata release precedes terminal join"
    );
    assert_eq!(native.native_counts(), (4, 4, 4, 0));
    drop(original);
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
    assert!(native.join().completed);
}

#[test]
fn collected_retirement_retained_release_failure_keeps_original_owners() {
    let (_dir, pins, mut native, slots, exports) = super::fixture::exported_owner_case();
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
    wait_for(|| native.native_counts() == (4, 4, 4, 0));
    drop(pins);
    let charged = pool.snapshot().charged_bytes;
    assert!(
        native.join().completed,
        "native4/4/0 precedes the refused metadata handoff"
    );
    let mut refused = false;
    for _ in 0..COLLECTED_CREDITS {
        let progress = native.poll(&q, &ticket, 1).unwrap();
        assert_eq!(progress.used, 1);
        if matches!(progress.state, CollectedRetirementState::RefusedRetained) {
            refused = true;
            break;
        }
    }
    assert!(refused);
    assert_eq!(native.native_counts(), (4, 4, 4, 0));
    assert!(file.upgrade().is_some() && exports.upgrade().is_some());
    assert_eq!(pool.snapshot().charged_bytes, charged);
    drop(native);
    assert!(file.upgrade().is_some() && exports.upgrade().is_some());
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn collected_retirement_boxed_q_survives_owner_moves() {
    fn prepare_at_depth_one(
        fixture: &mut RetirementFixture,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
    ) -> anyhow::Result<CollectedRetirementTicket> {
        for poll in 0..COLLECTED_CREDITS {
            let progress = fixture.collected_prepare(input, reserve, 1)?;
            assert_eq!(progress.used, 1);
            match progress.state {
                CollectedRetirementState::Preparing => yield_to_worker(poll),
                CollectedRetirementState::Prepared(ticket) => return Ok(ticket),
                _ => anyhow::bail!("unexpected collected preparation phase"),
            }
        }
        anyhow::bail!("boxed preparation exhausted its finite credits")
    }

    fn begin_to_pending_via_helper(
        fixture: &mut RetirementFixture,
        ticket: &CollectedRetirementTicket,
    ) {
        for poll in 0..COLLECTED_CREDITS {
            let progress = fixture.collected_begin(ticket, 1).unwrap();
            assert_eq!(progress.used, 1);
            match progress.state {
                CollectedRetirementState::Transferring => yield_to_worker(poll),
                CollectedRetirementState::Pending => return,
                _ => panic!("boxed ownership did not reach its own worker"),
            }
        }
        panic!("boxed transfer exhausted its finite credits");
    }

    struct MovedHolder {
        fixture: RetirementFixture,
    }

    let (_dir, pins, mut native, slots) = collected_case(
        1,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let mut boxed = RetirementFixture::new_collected(
        &slots,
        &pins,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let mut input = Some(collected_input(
        slots.clone(),
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ticket = prepare_at_depth_one(&mut boxed, &mut input, &reserve).unwrap();
    assert!(input.is_none());
    // Move the owner of the boxed Q into a struct, then into a Vec; the
    // heap Q address stays stable across both moves.
    let holder = MovedHolder { fixture: boxed };
    let mut holders: Vec<MovedHolder> = std::iter::once(holder).collect();
    begin_to_pending_via_helper(&mut holders[0].fixture, &ticket);
    let polled = holders[0].fixture.collected_poll(&ticket, 1).unwrap();
    assert_eq!(polled.used, 1);
    assert!(matches!(polled.state, CollectedRetirementState::Pending));
    assert_eq!(holders[0].fixture.begins, 1);

    // A second Q with equal contents but a different address is refused.
    let q = native.observe_q();
    let other = native.observe_q_again();
    assert_eq!(q.events_stop(), other.events_stop());
    assert_eq!(q.discovery_stop(), other.discovery_stop());
    assert_eq!(q.observed_without_grant(), other.observed_without_grant());
    assert!(!std::ptr::eq(&q, &other));
    let links = native.original_links();
    let retained = native.retained_slots();
    let mut second_input = Some(collected_input(
        slots.clone(),
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let second_ticket =
        collected_prepare_to_ticket(&mut native, &q, &mut second_input, &reserve).unwrap();
    assert!(second_input.is_none());
    let refused = native
        .begin(&other, &second_ticket, 1)
        .err()
        .expect("a second Q must be refused");
    assert_eq!(
        refused.to_string(),
        "collected transfer owner/registry changed"
    );
    assert_eq!(native.original_links(), links);
    assert_eq!(native.retained_slots(), retained);
    collected_submit(&mut native, &q, &second_ticket);
    let pending = native.poll(&q, &second_ticket, 1).unwrap();
    assert_eq!(pending.used, 1);
    assert!(matches!(pending.state, CollectedRetirementState::Pending));
}

fn exact_slot_clone(slot: &Slot) -> Slot {
    let mut object_path = String::with_capacity(slot.object_path.len());
    object_path.push_str(&slot.object_path);
    let mut names = Vec::with_capacity(slot.names.len());
    for name in &slot.names {
        let mut owned = String::with_capacity(name.len());
        owned.push_str(name);
        names.push(owned);
    }
    let mut module_ids = Vec::with_capacity(slot.module_ids.len());
    module_ids.extend_from_slice(&slot.module_ids);
    Slot {
        index: slot.index,
        descriptor_index: slot.descriptor_index,
        object: slot.object,
        object_path,
        file_offset: slot.file_offset,
        names,
        aliased: slot.aliased,
        semantics: slot.semantics,
        semantic_authorized: slot.semantic_authorized,
        semantic_ambiguous: slot.semantic_ambiguous,
        fork_safe: slot.fork_safe,
        module_ids,
    }
}

fn drive_measure(slots: &[Slot]) -> usize {
    let mut measure = RetainedInputMeasure::new(slots.len()).unwrap();
    for slot in slots {
        while !measure.step(slot).unwrap() {}
    }
    measure.bytes()
}

#[test]
fn collected_retirement_input_measure_covers_preflight() {
    let (_dir, pins, mut native, slots) = collected_case(
        2,
        Box::new(|_, _| panic!("measure and seal do not close original links")),
    );
    // (a) Spare capacities cover the exact-clone need.
    let mut spare = slots.clone();
    for slot in &mut spare {
        slot.object_path.reserve(128);
        slot.names.reserve(8);
        for name in &mut slot.names {
            name.reserve(64);
        }
        slot.module_ids.reserve(8);
    }
    for (spare_slot, slot) in spare.iter().zip(&slots) {
        assert!(spare_slot.object_path.capacity() > slot.object_path.len());
        assert!(spare_slot.names.capacity() > slot.names.len());
        assert!(spare_slot.module_ids.capacity() >= slot.module_ids.len());
    }
    let spare_bytes = drive_measure(&spare);
    let exact: Vec<Slot> = slots.iter().map(exact_slot_clone).collect();
    for (clone, slot) in exact.iter().zip(&slots) {
        assert_eq!(clone.object_path.capacity(), slot.object_path.len());
        assert_eq!(clone.names.capacity(), slot.names.len());
        for (a, b) in clone.names.iter().zip(&slot.names) {
            assert_eq!(a.capacity(), b.len());
        }
        assert_eq!(clone.module_ids.capacity(), slot.module_ids.len());
    }
    let exact_bytes = drive_measure(&exact);
    assert!(
        spare_bytes >= exact_bytes,
        "spare capacities must cover the exact clone: spare={spare_bytes} exact={exact_bytes}"
    );

    let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
    let reserve = pool.reserver();
    let q = native.observe_q();
    let mut removed = Vec::with_capacity(exact.len());
    removed.extend_from_slice(&exact);
    assert_eq!(removed.capacity(), exact.len());
    let mut input = Some(collected_input(
        removed,
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let mut preflight_need = None;
    let ticket = (0..COLLECTED_CREDITS)
        .find_map(|poll| {
            let progress = native.prepare(&q, &mut input, &reserve, 1).unwrap();
            assert_eq!(progress.used, 1);
            if native.preflight_at_input_coverage() && preflight_need.is_none() {
                preflight_need = native.preflight_checkpoint().map(|checkpoint| checkpoint.3);
            }
            match progress.state {
                CollectedRetirementState::Preparing => {
                    yield_to_worker(poll);
                    None
                }
                CollectedRetirementState::Prepared(ticket) => Some(ticket),
                _ => panic!("spare-measured input did not prepare"),
            }
        })
        .expect("spare-measured preparation exhausted its finite credits");
    let preflight_need = preflight_need.expect("input coverage must be observable");
    assert_eq!(exact_bytes, preflight_need);
    assert!(spare_bytes >= preflight_need);
    assert!(input.is_none());
    drop(ticket);
    drop(native);

    // (b) Exact capacities: the measured bytes fit exactly, one less fails.
    for (delta, healthy) in [(0, true), (1, false)] {
        let mut native = CollectedRetirementFixture::new(
            &slots,
            &pins,
            Box::new(|_, _| panic!("an envelope test must not close native ownership")),
        );
        let q = native.observe_q();
        let pool = SemanticResourcePool::reference_limit(COLLECTED_POOL_BYTES);
        let reserve = pool.reserver();
        let exact: Vec<Slot> = slots.iter().map(exact_slot_clone).collect();
        let need = drive_measure(&exact);
        assert_eq!(need, exact_bytes);
        let mut removed = Vec::with_capacity(exact.len());
        removed.extend_from_slice(&exact);
        let ptr = removed.as_ptr();
        let lease = reserve.reserve(need - delta).unwrap();
        let mut input = Some(collected_input(removed, lease));
        let links = native.original_links();
        let retained = native.retained_slots();
        let mut ticket = None;
        let mut failure = None;
        for poll in 0..COLLECTED_CREDITS {
            match native.prepare(&q, &mut input, &reserve, 1) {
                Ok(progress) => {
                    assert_eq!(progress.used, 1);
                    match progress.state {
                        CollectedRetirementState::Preparing => yield_to_worker(poll),
                        CollectedRetirementState::Prepared(found) => {
                            ticket = Some(found);
                            break;
                        }
                        _ => panic!("exact envelope reached an unexpected phase"),
                    }
                }
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        assert_eq!(ticket.is_some(), healthy);
        assert_eq!(failure.is_some(), !healthy);
        if healthy {
            assert!(input.is_none());
        } else {
            let error = failure.unwrap();
            assert_eq!(
                error.to_string(),
                "collected retirement input is foreign or undercharged"
            );
            let kept = input.as_ref().expect("short input stays with the caller");
            assert_eq!(kept.removed.as_ptr(), ptr);
            assert_eq!(kept.removed, exact);
        }
        assert_eq!(native.original_links(), links);
        assert_eq!(native.retained_slots(), retained);
        assert_eq!(native.native_counts(), (0, 0, 0, 0));
    }
}

#[test]
fn collected_partial_group_defers_to_joined_session_closure() {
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
    // No-partial prelude: single-member groups pass the input through
    // untouched, with the same allocation and identity.
    let mut whole_only = Some(collected_input(
        vec![slots[0].clone()],
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ptr = whole_only.as_ref().unwrap().removed.as_ptr();
    let mut scanning = 0;
    let passed = loop {
        match native.defer(&q, &mut whole_only, &reserve, 1).unwrap() {
            DeferralProgress::Yielded => panic!("a credited deferral scans"),
            DeferralProgress::Scanning => {
                scanning += 1;
                assert_eq!(whole_only.as_ref().unwrap().removed.as_ptr(), ptr);
            }
            DeferralProgress::Split { .. } => panic!("whole groups never split"),
            DeferralProgress::NoPartial(input) => break input,
        }
    };
    assert_eq!(scanning, 1, "one member per credit");
    assert_eq!(passed.removed.as_ptr(), ptr);
    assert!(native.deferred_slots().is_empty());
    drop(passed);
    // Partial groups split: {0, 1} is whole, {2} is deferred, {3} survives.
    native.combine_slot_groups(&[&[0, 1], &[2, 3]]);
    let before = native.original_links();
    let mut input = Some(collected_input(
        vec![slots[0].clone(), slots[1].clone(), slots[2].clone()],
        reserve.reserve(COLLECTED_INPUT_BYTES).unwrap(),
    ));
    let ptr = input.as_ref().unwrap().removed.as_ptr();
    let mut scanning = 0;
    let (whole, deferred) = loop {
        match native.defer(&q, &mut input, &reserve, 1).unwrap() {
            DeferralProgress::Yielded => panic!("a credited deferral scans"),
            DeferralProgress::Scanning => {
                scanning += 1;
                assert_eq!(input.as_ref().unwrap().removed.as_ptr(), ptr);
            }
            DeferralProgress::Split { whole, deferred } => break (whole, deferred),
            DeferralProgress::NoPartial(_) => panic!("a partial group must split"),
        }
    };
    assert_eq!(scanning, 3, "one member per credit");
    assert!(input.is_none(), "the split takes the caller input");
    assert_eq!(
        whole
            .removed
            .iter()
            .map(|slot| slot.index)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(deferred.q(), &q as *const _ as usize);
    assert!(std::sync::Arc::ptr_eq(
        deferred.owner(),
        native.allocation_for_test()
    ));
    let expected: Vec<_> = before
        .iter()
        .filter(|link| link.slots.contains(&2))
        .map(|link| link.registration.expect("a registered original link"))
        .collect();
    assert_eq!(expected.len(), 2);
    assert_eq!(deferred.registrations(), expected.as_slice());
    assert_eq!(
        native.deferred_slots(),
        &BTreeSet::from([2]),
        "the partial member is recorded"
    );
    // The whole input closes natively; the deferred link stays exactly.
    let mut whole = Some(whole);
    let ticket = collected_prepare_to_ticket(&mut native, &q, &mut whole, &reserve).unwrap();
    collected_submit(&mut native, &q, &ticket);
    drop(collected_close(&mut native, &q, &ticket));
    assert_eq!(native.native_counts(), (2, 2, 2, 0));
    for link in native.original_links() {
        let original = before
            .iter()
            .find(|candidate| candidate.program == link.program && candidate.slots == link.slots)
            .expect("no rebuilt link appears");
        assert_eq!(&link, original);
    }
    assert!(
        native.has_slot_link(2),
        "the deferred member keeps its links"
    );
    assert!(
        native.has_slot_link(3),
        "the surviving sibling keeps its links"
    );
    assert!(
        !native.has_slot_link(0) && !native.has_slot_link(1),
        "whole members detach"
    );
    assert_eq!(native.recorded_generation(2), Some(1));
    assert_eq!(native.recorded_generation(3), Some(1));
    // Joined session closure: the terminal submit takes every remaining
    // link, and the deferred slots are proven submitted.
    let submitted = native.submit_terminal_links(&BTreeSet::new());
    assert_eq!(submitted, BTreeSet::from([2, 3]));
    assert!(super::super::deferred_slots_proven(
        native.deferred_slots(),
        &submitted
    ));
    let receipt = native.join();
    assert!(receipt.completed);
    assert_eq!(
        (receipt.total, receipt.released, receipt.uncertain),
        (4, 4, 0)
    );
}
