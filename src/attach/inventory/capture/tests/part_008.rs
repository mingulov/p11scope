
/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an expiry
/// just after the final Multi validation keeps the original site
/// storage — the 33rd lookup completes a 32-site filter and the
/// clock crosses the deadline before native work, so the group
/// requeues its original vector, cursor and mask with no
/// whole-group scan or copy.
#[test]
fn multi_expiry_after_final_validation_keeps_original_site_storage() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..32u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 32);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let sites_ptr_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { sites, .. } => sites.as_ptr() as usize,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    harness.io.emfile_returns.clear();
    // A scripted clock: wide through the entry gate, the queue gate
    // and all 32 site visits (34 reads), expired at the post-filter
    // recheck before native work.
    let deadline = Instant::now() + Duration::from_secs(30);
    let wide = deadline.checked_sub(Duration::from_secs(1)).unwrap();
    let expired = deadline.checked_add(Duration::from_secs(1)).unwrap();
    let mut calls = 0usize;
    let mut scripted = || {
        calls += 1;
        if calls <= 34 { wide } else { expired }
    };
    let mut receipt = ExtendReceipt::default();
    retry_info_returns(
        &mut harness.io,
        &harness.targets,
        &mut harness.links,
        &mut harness.book,
        &mut receipt,
        deadline,
        &mut scripted,
    );
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the expired post-filter requeues instead of dropping"
    );
    let (sites_len, validated, sites_ptr_after) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated, sites.as_ptr() as usize),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites_len, 32, "every site survives the expiry");
    assert_eq!(validated, 32, "the completed filter stays complete");
    assert_eq!(
        sites_ptr_after, sites_ptr_before,
        "the expiry keeps the original site storage instead of scanning and copying survivors"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links past the deadline: {:?}",
        harness.group_ops()
    );
}

/// Keymeta Task 7 INFO service (spec §17.4): the inventory session
/// drains the INFO ring alongside DISCOVERY with the same bounded
/// quantum shape (positive record bound, deadline, no read-ahead,
/// exact consumed-but-undelivered evidence on dispatch failure).
#[test]
fn info_drain_service_dispatches_bounded_quantums() {
    use super::super::activation::{
        InfoItem, InventoryInfoDispatchFailure, service_inventory_info_with,
    };
    use std::collections::VecDeque;
    let one = [1u8; 176];
    let two = [2u8; 176];
    let mut feeder = VecDeque::from([InfoItem::Record(one), InfoItem::Record(two)]);
    let mut seen = Vec::new();
    let service = service_inventory_info_with(
        16,
        Instant::now() + Duration::from_secs(30),
        || Ok(feeder.pop_front()),
        |record: [u8; 176]| {
            seen.push(record);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(service.dispatched, 2);
    assert!(!service.record_bound_reached && !service.deadline_reached);
    assert_eq!(seen, [one, two]);
    // A malformed record bails with exact evidence, like DISCOVERY.
    let mut feeder = VecDeque::from([InfoItem::Record(one), InfoItem::Malformed]);
    let failure = service_inventory_info_with(
        16,
        Instant::now() + Duration::from_secs(30),
        || Ok(feeder.pop_front()),
        |_record: [u8; 176]| Ok(()),
    )
    .unwrap_err();
    let InventoryInfoDispatchFailure {
        record, dispatched, ..
    } = failure;
    assert_eq!(dispatched, 1);
    assert!(record.is_none(), "malformed carries no record");
    // A zero record bound refuses without dequeuing.
    let mut feeder = VecDeque::from([InfoItem::Record(one)]);
    assert!(
        service_inventory_info_with(
            0,
            Instant::now() + Duration::from_secs(30),
            || { Ok(feeder.pop_front()) },
            |_record: [u8; 176]| Ok(())
        )
        .is_err()
    );
    assert_eq!(feeder.len(), 1, "nothing dequeued");
}

/// Keymeta Task 7 drain errors (spec §17.4): a malformed frame
/// counts as malformed with no failure, while a dequeue (ring-read)
/// error surfaces as a batch failure with the error text — a
/// failing INFO ring never hides behind the malformed count.
#[test]
fn info_drain_distinguishes_malformed_frames_from_dequeue_errors() {
    use super::super::activation::InfoItem;
    use std::collections::VecDeque;
    let window = || ReadWindow::new(16, Instant::now() + Duration::from_secs(30)).unwrap();
    let mut feeder = VecDeque::from([InfoItem::Record([7u8; 176]), InfoItem::Malformed]);
    let (records, malformed, failure, complete) =
        drain_info_quantum(window(), || Ok(feeder.pop_front()));
    assert_eq!(records, [[7u8; 176]]);
    assert_eq!(malformed, 1, "the malformed frame counts once");
    assert_eq!(failure, None, "no failure on a malformed frame");
    assert!(!complete, "a malformed stop never completes the drain");
    let (records, malformed, failure, complete) = drain_info_quantum(window(), || {
        Err::<Option<InfoItem>, _>(anyhow::anyhow!("ring read broke"))
    });
    assert!(records.is_empty());
    assert_eq!(malformed, 0, "a dequeue error is not malformed");
    assert!(
        failure
            .as_deref()
            .unwrap_or_default()
            .contains("ring read broke"),
        "the error text survives: {failure:?}"
    );
    assert!(!complete, "a dequeue error never completes the drain");
    // A drain to empty completes.
    let mut feeder = VecDeque::from([InfoItem::Record([7u8; 176])]);
    let (records, malformed, failure, complete) =
        drain_info_quantum(window(), || Ok(feeder.pop_front()));
    assert_eq!(records, [[7u8; 176]]);
    assert_eq!((malformed, failure, complete), (0, None, true));
    // A record bound stops the drain early: incomplete, with records
    // still pending.
    let mut feeder = VecDeque::from([InfoItem::Record([7u8; 176]), InfoItem::Record([8u8; 176])]);
    let bound = ReadWindow::new(1, Instant::now() + Duration::from_secs(30)).unwrap();
    let (records, _, _, complete) = drain_info_quantum(bound, || Ok(feeder.pop_front()));
    assert_eq!(records, [[7u8; 176]]);
    assert!(!complete, "a bound stop never completes the drain");
    assert_eq!(feeder.len(), 1, "one record still pends");
}

/// One INFO quantum's scripted native source: counts dequeues and
/// counter reads, and optionally sleeps through the window on its
/// first dequeue (the cooperative slice expiring mid-drain).
struct CountingInfoSource {
    dequeues: usize,
    produced_calls: std::cell::Cell<usize>,
    evidence_calls: std::cell::Cell<usize>,
    sleep_on_first_dequeue: Duration,
}

impl CountingInfoSource {
    fn idle() -> Self {
        Self {
            dequeues: 0,
            produced_calls: std::cell::Cell::new(0),
            evidence_calls: std::cell::Cell::new(0),
            sleep_on_first_dequeue: Duration::ZERO,
        }
    }
}

impl super::InfoQuantumSource for CountingInfoSource {
    fn dequeue_info(&mut self) -> Result<Option<super::super::activation::InfoItem>> {
        self.dequeues += 1;
        if self.dequeues == 1 && !self.sleep_on_first_dequeue.is_zero() {
            std::thread::sleep(self.sleep_on_first_dequeue);
        }
        Ok(None)
    }
    fn info_produced(&self) -> Option<Result<u64, String>> {
        self.produced_calls.set(self.produced_calls.get() + 1);
        Some(Ok(9))
    }
    fn info_evidence(
        &self,
        _deadline: Instant,
    ) -> Option<super::super::activation::InfoEvidenceRead> {
        self.evidence_calls.set(self.evidence_calls.get() + 1);
        Some(super::super::activation::InfoEvidenceRead::Done(Ok([
            1, 0, 0, 0, 0, 0,
        ])))
    }
}

/// Keymeta Task 7 stop window (spec §17.4): a quantum whose window
/// already expired reads nothing — no dequeue, no produced
/// counter, no evidence cells — and stages incomplete, so the
/// terminal cut reports the expired window instead of a clean cut
/// over unread counters.
#[test]
fn info_quantum_with_an_expired_window_reads_no_counters() {
    let mut book = test_book(8, 16, None);
    let expired = ReadWindow::new(
        16,
        Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
    )
    .unwrap();
    let mut source = CountingInfoSource::idle();
    let batch = service_info_quantum(&mut book, expired, &mut source);
    assert_eq!(source.dequeues, 0, "no dequeue starts past the window");
    assert_eq!(
        source.produced_calls.get(),
        0,
        "no produced read starts past the window"
    );
    assert_eq!(
        source.evidence_calls.get(),
        0,
        "no evidence read starts past the window"
    );
    assert!(!batch.complete, "the expired window stages incomplete");
}

/// Keymeta Task 7 stop window (spec §17.4): a cooperative quantum
/// whose slice deadline passes during the dequeue still reads no
/// counters past it — the last observation stages incomplete with
/// the records it already drained.
#[test]
fn info_quantum_with_a_deadline_crossed_during_dequeue_reads_no_counters() {
    let mut book = test_book(8, 16, None);
    // A generous window (no plausible scheduling stall trips the
    // pre-drain check) with a far longer first dequeue, so the
    // deadline crossing is established by construction.
    let window = ReadWindow::new(16, Instant::now() + Duration::from_millis(100)).unwrap();
    let mut source = CountingInfoSource {
        sleep_on_first_dequeue: Duration::from_millis(300),
        ..CountingInfoSource::idle()
    };
    let batch = service_info_quantum(&mut book, window, &mut source);
    assert_eq!(source.dequeues, 1, "the drain started inside the window");
    assert_eq!(
        source.produced_calls.get(),
        0,
        "no produced read starts past the crossed deadline"
    );
    assert_eq!(
        source.evidence_calls.get(),
        0,
        "no evidence read starts past the crossed deadline"
    );
    assert!(
        !batch.complete,
        "the crossed window stages incomplete, never a clean cut"
    );
}

/// A source whose evidence read mimics the production four-lookup
/// loop: it records each cell start and crosses the window deadline
/// inside the first cell, so a conforming quantum starts no further
/// cell past it.
struct CellCrossingInfoSource {
    cell_starts: std::cell::RefCell<Vec<usize>>,
    sleep_in_first_cell: Duration,
}

impl super::InfoQuantumSource for CellCrossingInfoSource {
    fn dequeue_info(&mut self) -> Result<Option<super::super::activation::InfoItem>> {
        Ok(None)
    }
    fn info_produced(&self) -> Option<Result<u64, String>> {
        Some(Ok(9))
    }
    fn info_evidence(
        &self,
        deadline: Instant,
    ) -> Option<super::super::activation::InfoEvidenceRead> {
        // The production loop issues five native lookups, each gated
        // on the window; this mimic records the same shape so the
        // twin pins the per-cell gating.
        for cell in 0..5 {
            if Instant::now() >= deadline {
                return Some(super::super::activation::InfoEvidenceRead::Yielded);
            }
            self.cell_starts.borrow_mut().push(cell);
            if cell == 0 {
                std::thread::sleep(self.sleep_in_first_cell);
            }
        }
        Some(super::super::activation::InfoEvidenceRead::Done(Ok([
            1, 0, 0, 0, 0, 0,
        ])))
    }
}

/// Keymeta Task 7 stop window (spec §17.4): a quantum whose window
/// deadline passes inside the first evidence lookup starts no
/// further evidence cell — each of the five native lookups gates on
/// the window — and stages incomplete instead of a clean cut over a
/// partially read group.
#[test]
fn info_evidence_deadline_crossed_mid_first_cell_starts_no_further_cell() {
    let mut book = test_book(8, 16, None);
    // A generous window (no plausible scheduling stall trips the
    // pre-evidence check) with a far longer first cell, so the
    // crossing is established by construction.
    let window = ReadWindow::new(16, Instant::now() + Duration::from_millis(100)).unwrap();
    let mut source = CellCrossingInfoSource {
        cell_starts: std::cell::RefCell::new(Vec::new()),
        sleep_in_first_cell: Duration::from_millis(300),
    };
    let batch = service_info_quantum(&mut book, window, &mut source);
    assert_eq!(
        *source.cell_starts.borrow(),
        [0],
        "no evidence cell starts at or past the crossed deadline"
    );
    assert!(
        !batch.complete,
        "the mid-evidence crossing stages incomplete, never a clean cut"
    );
}

/// Keymeta Task 7 ring cross-check (spec §17.4): the drain compares
/// produced vs consumed per quantum, never a silent drop. Loss is
/// derived, so submitted-but-undrained records read as provisional
/// loss until the next quantum drains them; regressing counters
/// retain the prior triple.
#[test]
fn info_ring_accounting_counts_produced_minus_consumed_per_quantum() {
    let mut accounting = InfoRingAccounting::default();
    accounting.note_info_quantum(5, 5);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (5, 5, 0)
    );
    accounting.note_info_quantum(9, 7);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (9, 7, 2)
    );
    // The next quantum drains the backlog: derived loss recovers to
    // zero instead of sticking at the provisional count.
    accounting.note_info_quantum(12, 12);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (12, 12, 0)
    );
    // A regressing produced read retains the whole prior triple.
    accounting.note_info_quantum(11, 12);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (12, 12, 0)
    );
}

/// Keymeta Task 7 evidence (spec §17.4, never silent): each quantum
/// reports the INFO_EVIDENCE deltas since the last one. A failed
/// cell read reports its cause and keeps the last cells, so the
/// next success reports the full delta; P0 (no reading) reports
/// zero deltas with no error.
#[test]
fn info_evidence_deltas_span_failures_and_p0() {
    let mut book = test_book(8, 16, None);
    let quantum = |book: &mut CaptureBook, evidence: Option<Result<[u64; 6], String>>| {
        book.finish_info_quantum(Vec::new(), 0, None, true, None, evidence)
    };
    let first = quantum(&mut book, Some(Ok([2, 1, 0, 3, 0, 1])));
    assert_eq!(first.evidence_delta, [2, 1, 0, 3, 0, 1]);
    assert!(first.evidence_error.is_none());
    let second = quantum(&mut book, Some(Ok([2, 4, 1, 3, 0, 4])));
    assert_eq!(second.evidence_delta, [0, 3, 1, 0, 0, 3]);
    assert!(second.evidence_error.is_none());
    let failed = quantum(&mut book, Some(Err("cells broke".into())));
    assert_eq!(failed.evidence_delta, [0; 6]);
    assert_eq!(failed.evidence_error.as_deref(), Some("cells broke"));
    // The failed read kept the last cells: the next success reports
    // everything since the second quantum.
    let third = quantum(&mut book, Some(Ok([5, 4, 1, 4, 0, 4])));
    assert_eq!(third.evidence_delta, [3, 0, 0, 1, 0, 0]);
    assert!(third.evidence_error.is_none());
    // P0: no reading, zero deltas, no error.
    let mut p0 = test_book(8, 16, None);
    let idle = quantum(&mut p0, None);
    assert_eq!(idle.evidence_delta, [0; 6]);
    assert!(idle.evidence_error.is_none());
}

/// Keymeta Task 7 INFO ring loss (spec §17.4): a reserve failure on
/// the INFO ring lands in the fifth evidence cell — the quantum
/// differences it like the others — while the lifecycle ring-loss
/// count and custody stay untouched. Control: a risen discovery
/// counter still demotes, so the quiet above is the routing, not a
/// deaf twin.
#[test]
fn info_ring_loss_routes_to_evidence_not_lifecycle() {
    let mut book = test_book(8, 16, None);
    let batch = book.finish_info_quantum(
        Vec::new(),
        0,
        None,
        true,
        None,
        Some(Ok([0, 0, 0, 0, 7, 0])),
    );
    assert_eq!(batch.evidence_delta, [0, 0, 0, 0, 7, 0]);
    assert_eq!(book.ring_loss, 0);
    assert!(book.lifecycle_lost.is_none());
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([0; 5]),
        ..CaptureHealth::default()
    });
    assert!(book.lifecycle_lost.is_none());
    // Control: the lifecycle machinery still hears discovery loss.
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([3, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    });
    assert!(book.lifecycle_lost.is_some());
    assert_eq!(book.ring_loss, 3);
}

/// Keymeta Task 7 retry bound (spec §17.4, INV-2): one table over
/// the Singles retry's visit accounting. Every row parks through
/// the real extend path, drives `retry_info_returns` directly with
/// a counting clock, and pins the visits spent, the clock samples
/// spent, the yield point and the outcome: a clean link, a
/// pre-work expiry that touches nothing, an EMFILE head that
/// re-parks and stops, and
/// the allowance spent at the 65th pop.
#[test]
fn info_retry_budget_table_pins_singles_charges_and_yields() {
    use std::cell::Cell;
    // Park `count` info endpoints as Singles (EMFILE, then
    // cleared): the harness holds that many pendings. The fixture
    // stays alive beside the harness: dropping it deletes the temp
    // provider files and the pin check fails the retry.
    fn park_singles(count: u32) -> (SetFixture, Harness) {
        let mut fixture = SetFixture::new(128);
        let entries: Vec<(&'static str, u64)> = (0..count)
            .map(|n| ("C_GetTokenInfo", 0x1000 + u64::from(n) * 0x10))
            .collect();
        let delta = absorb_named(&mut fixture, "a.so", &entries);
        assert_eq!(delta.endpoints.len(), count as usize);
        let mut harness = Harness::new(128, None);
        for endpoint in &delta.endpoints {
            harness.io.emfile_returns.insert(endpoint.id.0);
        }
        let first = harness.extend(delta, &fixture.set);
        assert_eq!(first.info_return_deferred, u64::from(count));
        assert_eq!(harness.book.info_return_pending.len(), count as usize);
        match &harness.book.info_return_pending[0] {
            InfoReturnPending::Singles(parked) => assert!(
                parked.info_kind.is_some(),
                "a parked Single keeps its info kind"
            ),
            InfoReturnPending::Multi { .. } => panic!("Singles park as Singles"),
        }
        harness.io.emfile_returns.clear();
        (fixture, harness)
    }
    // (parked, expired, emfile_head, expect_linked, expect_pending,
    // expect_visits, expect_calls): the full Singles bound matrix.
    for (
        parked,
        expired,
        emfile_head,
        expect_linked,
        expect_pending,
        expect_visits,
        expect_calls,
    ) in [
        (1u32, false, false, 1usize, 0usize, 1usize, 2usize),
        (1, true, false, 0, 1, 0, 1),
        (2, false, true, 0, 2, 1, 2),
        (65, false, false, 64, 1, 64, 66),
    ] {
        let (_fixture, mut harness) = park_singles(parked);
        if emfile_head {
            harness.io.emfile_returns.insert(0);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let fixed = if expired {
            deadline + Duration::from_secs(1)
        } else {
            deadline - Duration::from_secs(1)
        };
        let calls = Cell::new(0usize);
        let mut clock = || {
            calls.set(calls.get() + 1);
            fixed
        };
        let mut receipt = ExtendReceipt::default();
        let visits = retry_info_returns(
            &mut harness.io,
            &harness.targets,
            &mut harness.links,
            &mut harness.book,
            &mut receipt,
            deadline,
            &mut clock,
        );
        assert_eq!(
            visits, expect_visits,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: visits"
        );
        let linked = harness
            .ops()
            .iter()
            .filter(|op| matches!(op, Op::Return(_)))
            .count();
        assert_eq!(
            linked,
            expect_linked,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: links (failed={:?} pending={} refused={})",
            receipt.failed,
            harness.book.info_return_pending.len(),
            harness.book.info_return_refused
        );
        assert_eq!(
            harness.book.info_return_pending.len(),
            expect_pending,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: pendings"
        );
        assert_eq!(
            calls.get(),
            expect_calls,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: clock samples"
        );
    }
}

/// Keymeta Task 7 retry bound (spec §17.4, INV-2): one table over
/// the Multi retry's visit accounting. Every row parks one group
/// through the real extend path, drives `retry_info_returns`
/// directly with a counting clock, and pins the visits spent, the
/// clock samples spent, the yield point and the storage outcome:
/// a clean link,
/// a 96-site filter yielding at the 64-visit allowance with its
/// storage in place, revoked sites spending visits without
/// linking, and a post-filter expiry requeueing the original
/// vector, cursor and mask.
#[test]
fn info_retry_budget_table_pins_multi_charges_and_yields() {
    use std::cell::Cell;
    // Park one Multi group of `count` sites (EMFILE, then
    // cleared): the harness holds that one pending group. The
    // fixture stays alive beside the harness (see park_singles).
    fn park_multi(count: u32) -> (SetFixture, Harness) {
        let mut fixture = SetFixture::new(128);
        let entries: Vec<(&'static str, u64)> = (0..count)
            .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
            .collect();
        let delta = absorb_named(&mut fixture, "a.so", &entries);
        assert_eq!(delta.endpoints.len(), count as usize);
        let mut harness = Harness::multi(128, None);
        for endpoint in &delta.endpoints {
            harness.io.emfile_returns.insert(endpoint.id.0);
        }
        let first = harness.extend(delta, &fixture.set);
        assert_eq!(first.info_return_deferred, 1);
        assert_eq!(harness.book.info_return_pending.len(), 1);
        harness.io.emfile_returns.clear();
        (fixture, harness)
    }
    fn pending_sites(harness: &Harness) -> (usize, usize, usize) {
        match &harness.book.info_return_pending[0] {
            InfoReturnPending::Multi {
                sites, validated, ..
            } => (sites.len(), *validated, sites.as_ptr() as usize),
            InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
        }
    }
    struct Row {
        sites: u32,
        revoke: &'static [u32],
        expire_after_filter: bool,
        expect_linked: usize,
        expect_pending: usize,
        expect_validated: Option<usize>,
        expect_visits: usize,
        expect_calls: usize,
    }
    for row in [
        Row {
            sites: 3,
            revoke: &[],
            expire_after_filter: false,
            expect_linked: 3,
            expect_pending: 0,
            expect_validated: None,
            expect_visits: 3,
            expect_calls: 6,
        },
        Row {
            sites: 96,
            revoke: &[],
            expire_after_filter: false,
            expect_linked: 0,
            expect_pending: 1,
            expect_validated: Some(64),
            expect_visits: 64,
            expect_calls: 66,
        },
        Row {
            sites: 4,
            revoke: &[0, 2],
            expire_after_filter: false,
            expect_linked: 2,
            expect_pending: 0,
            expect_validated: None,
            expect_visits: 4,
            expect_calls: 7,
        },
        Row {
            sites: 5,
            revoke: &[],
            expire_after_filter: true,
            expect_linked: 0,
            expect_pending: 1,
            expect_validated: Some(5),
            expect_visits: 5,
            expect_calls: 8,
        },
    ] {
        let (_fixture, mut harness) = park_multi(row.sites);
        for endpoint in row.revoke {
            harness.book.info_revoked.insert(*endpoint);
        }
        let ptr_before = pending_sites(&harness).2;
        let deadline = Instant::now() + Duration::from_secs(30);
        let wide = deadline - Duration::from_secs(1);
        let expired = deadline + Duration::from_secs(1);
        // Wide through the pre-work check, the queue gate and every
        // site visit, then expired at the post-filter recheck: the
        // group requeues instead of attaching.
        let wide_reads = 2 + row.sites as usize;
        let calls = Cell::new(0usize);
        let mut clock = || {
            calls.set(calls.get() + 1);
            if row.expire_after_filter && calls.get() > wide_reads {
                expired
            } else {
                wide
            }
        };
        let mut receipt = ExtendReceipt::default();
        let visits = retry_info_returns(
            &mut harness.io,
            &harness.targets,
            &mut harness.links,
            &mut harness.book,
            &mut receipt,
            deadline,
            &mut clock,
        );
        assert_eq!(
            visits, row.expect_visits,
            "row sites={} revoke={:?}: visits",
            row.sites, row.revoke
        );
        let returns: Vec<usize> = harness
            .group_ops()
            .into_iter()
            .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids.len()))
            .collect();
        assert_eq!(
            returns.iter().sum::<usize>(),
            row.expect_linked,
            "row sites={} revoke={:?}: linked members",
            row.sites,
            row.revoke
        );
        assert_eq!(
            harness.book.info_return_pending.len(),
            row.expect_pending,
            "row sites={} revoke={:?}: pendings",
            row.sites,
            row.revoke
        );
        if let Some(validated) = row.expect_validated {
            let (len, at, ptr_after) = pending_sites(&harness);
            assert_eq!(
                len, row.sites as usize,
                "row sites={}: survivors",
                row.sites
            );
            assert_eq!(at, validated, "row sites={}: cursor", row.sites);
            assert_eq!(
                ptr_after, ptr_before,
                "row sites={}: the yield keeps the original site storage",
                row.sites
            );
        }
        assert_eq!(
            calls.get(),
            row.expect_calls,
            "row sites={} revoke={:?}: clock samples",
            row.sites,
            row.revoke
        );
    }
}

/// Keymeta Task 7 retry bound (spec §17.4, INV-2): the retry
/// consults one budget owner — a queue-gate poll, an unconditional
/// post-gate charge, an atomic filter visit and a window-only
/// recheck — and no raw allowance or clock comparison remains in
/// its body. Six scattered rounds preceded this owner; the pin
/// fails any seventh.
#[test]
fn info_retry_bound_has_one_owner() {
    fn body_of(source: &str) -> &str {
        source
            .split_once("fn retry_info_returns<")
            .expect("retry_info_returns exists")
            .1
            .split_once("\n}")
            .expect("retry_info_returns ends")
            .0
    }
    fn is_code(line: &str) -> bool {
        !line.trim_start().starts_with("//")
    }
    fn contract(body: &str) -> bool {
        let code: Vec<&str> = body.lines().filter(|line| is_code(line)).collect();
        let has = |needle: &str| code.iter().any(|line| line.contains(needle));
        has("budget.poll()")
            && has("budget.charge()")
            && has("budget.visit()")
            && has("budget.window_open()")
            && !code.iter().any(|line| line.contains("remaining"))
            && !code.iter().any(|line| line.contains("now()"))
    }
    let source = crate::test_support::split_sources::read("src/attach/inventory/capture.rs");
    let body = body_of(source).to_string();
    assert!(
        contract(&body),
        "retry_info_returns must consult one budget owner with no raw bound checks"
    );
    // A reintroduced raw allowance check must fail.
    let tail = body.replacen("budget.poll()", "budget.poll() || remaining == 0", 1);
    assert!(!contract(&tail), "a scattered allowance check");
    // A reintroduced raw clock check must fail.
    let tail = body.replacen(
        "budget.window_open()",
        "budget.window_open() && now() < deadline",
        1,
    );
    assert!(!contract(&tail), "a scattered clock check");
    // A bypassed filter visit must fail.
    let tail = body.replace("budget.visit()", "true");
    assert!(!contract(&tail), "a filter step outside the owner");
    // A bypassed charge must fail.
    let tail = body.replace("budget.charge()", "remaining -= 1");
    assert!(!contract(&tail), "a charge outside the owner");
}

/// Keymeta Task 7 hazard gate (spec §17.4): an extend with no info
/// endpoints and no pendings never consults the verdict — an
/// info-free capture probes nothing. Control: an info endpoint
/// consults exactly once, then reuses the retained approval.
#[test]
fn info_gate_consults_only_when_info_returns_may_attach() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut fixture = SetFixture::new(64);
    let plain = absorb_named(&mut fixture, "a.so", &[("C_Sign", 0x2000)]);
    assert!(plain.endpoints[0].info_kind.is_none());
    let mut harness = Harness::new(64, None);
    let probes = std::sync::Arc::new(AtomicUsize::new(0));
    let counting = probes.clone();
    harness.book.set_info_return_gate(Box::new(move |_, _| {
        counting.fetch_add(1, Ordering::SeqCst);
        Ok(crate::uretprobe_hazard::ReturnProbeAdmission::for_test())
    }));
    let receipt = harness.extend(plain, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0]);
    assert_eq!(probes.load(Ordering::SeqCst), 0, "no info, no probe");
    // Control: an info endpoint consults once, then reuses.
    let info = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    assert!(info.endpoints[0].info_kind.is_some());
    let receipt = harness.extend(info, &fixture.set);
    assert_eq!(ids(&receipt.attached), [1]);
    assert_eq!(probes.load(Ordering::SeqCst), 1, "one probe");
    let more = absorb_named(&mut fixture, "c.so", &[("C_GetTokenInfo", 0x1010)]);
    let receipt = harness.extend(more, &fixture.set);
    assert_eq!(ids(&receipt.attached), [2]);
    assert_eq!(
        probes.load(Ordering::SeqCst),
        1,
        "the retained approval serves later extends"
    );
}
