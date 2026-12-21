
fn blocked_close_discovery_oracle(candidate: bool) -> (InventoryCleanupReceipt, Vec<u32>) {
    use crate::events::{DiscoveryDrain, ScriptedRecords};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    // SAFETY: DiscoveryRecord contains only integer fields; this is the same
    // fixed, zero-reserved lifecycle wire shape emitted by the real producer.
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = 0x5151u64 << 32;
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&record as *const DiscoveryRecord).cast::<u8>(),
            std::mem::size_of::<DiscoveryRecord>(),
        )
        .to_vec()
    };
    let mut drain = DiscoveryDrain::over(ScriptedRecords::records([bytes], 1));
    let serviced = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let (release, receiver) = mpsc::sync_channel(1);
    let mut io = HeldCloseIo {
        release: receiver,
        entered: entered.clone(),
        serviced: serviced.clone(),
        attempts: attempts.clone(),
    };
    let mut links = vec![
        InventoryLinked {
            target: InventoryLinkIdentity::Lifecycle("sched_process_exec"),
            handle: 0,
        },
        InventoryLinked {
            target: InventoryLinkIdentity::Lifecycle("sched_process_exit"),
            handle: 1,
        },
        InventoryLinked {
            target: InventoryLinkIdentity::Entry(575),
            handle: 575,
        },
    ];
    let mut service = || {
        if !entered.load(Ordering::SeqCst) || serviced.load(Ordering::SeqCst) {
            return;
        }
        let Some(DiscoveryItem::Record(observed)) = drain.dequeue() else {
            panic!("valid independent lifecycle record was not consumed");
        };
        assert_eq!(
            observed.kind,
            p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT
        );
        assert_eq!(observed.pid_tgid, 0x5151u64 << 32);
        serviced.store(true, Ordering::SeqCst);
        // The baseline receiver remains owned even after its bounded rescue.
        // A fixed controller may already have returned its completed close IO.
        let _ = release.send(());
    };
    let receipt = if candidate {
        drive_candidate_retirement(io, links, &mut service)
    } else {
        let receipt = stop_inventory_links_with(&mut io, &mut links);
        service();
        receipt
    };
    assert!(serviced.load(Ordering::SeqCst));
    assert_eq!(drain.source().remaining(), 0);
    let observed = attempts.lock().unwrap().clone();
    (receipt, observed)
}

#[test]
fn inventory_retirement_services_discovery_while_close_is_blocked() {
    let (receipt, attempts) = blocked_close_discovery_oracle(true);
    assert!(
        receipt.failures.is_empty(),
        "retirement blocked the sole discovery consumer: {receipt:?}"
    );
    assert_eq!(receipt.closed, 3);
    assert_eq!(attempts.first(), Some(&575));
    assert_eq!(attempts.len(), 3);
    assert_eq!(
        attempts[1..].iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([0, 1])
    );
    assert!(!receipt.callback_quiescence_proven);
}

#[test]
fn inventory_synchronous_retirement_negative_control_starves_discovery() {
    let (receipt, attempts) = blocked_close_discovery_oracle(false);
    assert_eq!(receipt.failures.len(), 1);
    assert_eq!(
        receipt.failures[0].target,
        InventoryLinkIdentity::Entry(575)
    );
    assert!(
        receipt.failures[0]
            .error
            .to_string()
            .contains("close rescue")
    );
    assert_eq!(receipt.closed, 2);
    assert_eq!(attempts, [575, 1, 0]);
    assert!(!receipt.callback_quiescence_proven);
}

// Existing mutable mock I/O keeps its old serialized leaf behavior.
// New scheduling/custody controls call the concurrent production path directly.
fn serial_fixture_close<L>(
    closer: impl FnMut(&mut L) -> Result<()> + Send,
) -> impl Fn(&mut L) -> Result<()> + Send + Sync {
    let closer = Mutex::new(closer);
    move |link| closer.lock().unwrap_or_else(|error| error.into_inner())(link)
}

fn retirement_links<L>(
    handles: impl IntoIterator<Item = (InventoryLinkIdentity, L)>,
) -> Vec<RetirementLink<L>> {
    handles
        .into_iter()
        .map(|(target, handle)| RetirementLink {
            target,
            handle: Some(handle),
            quarantine: None,
            _leases: Arc::default(),
        })
        .collect()
}

fn collect_job<L: Send + 'static>(job: &mut RetirementJob<L>) -> RetirementWork<L> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(work) = job.poll(deadline).unwrap() {
            return work;
        }
        assert!(Instant::now() < deadline, "owned worker did not complete");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn lifecycle_bytes(pid: u32) -> Vec<u8> {
    // SAFETY: repr(C) integer-only wire record, including zeroed reserved bytes.
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = u64::from(pid) << 32;
    unsafe {
        std::slice::from_raw_parts(
            (&record as *const DiscoveryRecord).cast::<u8>(),
            std::mem::size_of::<DiscoveryRecord>(),
        )
        .to_vec()
    }
}

#[test]
fn inventory_retirement_actual_fd_payload_is_send_without_sharing_target_cells() {
    fn assert_send<T: Send>() {}
    assert_send::<RetirementWork<Vec<InventoryFd>>>();
    assert_send::<Arc<std::fs::File>>();
}

#[test]
fn inventory_retirement_expired_poll_keeps_job_pin_reader_and_positive_history() {
    use crate::events::{DiscoveryDrain, ScriptedRecords};
    use std::sync::mpsc;
    let fixture = Fixture::new();
    let targets = fixture.targets(1, 576);
    let lease = targets.pins.values().next().unwrap().retirement_lease();
    let inode = lease.metadata().unwrap().ino();
    let weak = Arc::downgrade(&lease);
    let attempts = Arc::new(Mutex::new(vec![]));
    let observed = attempts.clone();
    let (entered, entered_rx) = mpsc::sync_channel(1);
    let (release, release_rx) = mpsc::sync_channel(1);
    let work = RetirementWork::new(
        retirement_links([
            (InventoryLinkIdentity::Lifecycle("sched_process_exec"), 0),
            (InventoryLinkIdentity::Lifecycle("sched_process_exit"), 1),
            (InventoryLinkIdentity::Entry(575), 575),
        ]),
        vec![lease],
    );
    let mut job = RetirementJob::start(
        work,
        serial_fixture_close(move |id| {
            observed.lock().unwrap().push(*id);
            if *id == 575 {
                entered.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5))?;
            }
            Ok(())
        }),
    )
    .unwrap_or_else(|failure| panic!("{}", failure.error));
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(targets);
    drop(fixture);
    assert_eq!(weak.upgrade().unwrap().metadata().unwrap().ino(), inode);
    assert!(job.poll(Instant::now()).unwrap().is_none());
    assert!(
        job.poll(Instant::now() + Duration::from_millis(10))
            .unwrap()
            .is_none()
    );
    assert_eq!(*attempts.lock().unwrap(), [575]);
    let mut history = InventoryUsageHistory::new(vec![575]);
    assert_eq!(
        history.read_with(read_window(1), |_| Ok(1)).positive_count,
        1
    );
    assert_eq!(
        history.read_with(read_window(1), |_| Ok(0)).positive_count,
        1
    );
    let mut reader = DiscoveryDrain::over(ScriptedRecords::records([lifecycle_bytes(0x5252)], 1));
    let service = service_inventory_discovery_with(
        1,
        Instant::now() + Duration::from_secs(1),
        || match reader.dequeue() {
            Some(DiscoveryItem::Record(record)) => Ok(Some(record)),
            _ => bail!("expected retained valid reader"),
        },
        |record| {
            ensure!(record.pid_tgid == 0x5252u64 << 32);
            release.send(())?;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(service.dispatched, 1);
    let work = collect_job(&mut job);
    let attempts = attempts.lock().unwrap().clone();
    assert_eq!(attempts.first(), Some(&575));
    assert_eq!(attempts.len(), 3);
    assert_eq!(
        attempts[1..].iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([0, 1])
    );
    assert_eq!(work.receipt.closed, 3);
    assert!(work.receipt.failures.is_empty());
    assert!(weak.upgrade().is_some());
    drop(work);
    assert!(weak.upgrade().is_none());
}

#[test]
fn inventory_retirement_close_panic_and_failure_keep_handles_and_attempt_roots_last() {
    let fixture = Fixture::new();
    let targets = fixture.targets(3, 576);
    let mut io = LinkIo {
        fail_attach: Some(4),
        ..Default::default()
    };
    let mut failure = match attach_inventory_with(&mut io, &targets) {
        Ok(_) => panic!("expected original attach failure"),
        Err(failure) => failure,
    };
    let links = std::mem::take(&mut failure.links);
    let observed = io.state.clone();
    let mut job = RetirementJob::start(
        RetirementWork::new(
            retirement_links(links.into_iter().map(|link| (link.target, link.handle))),
            vec![],
        ),
        serial_fixture_close(move |link: &mut TestLink| {
            observed.lock().unwrap().detach_attempts.push(link.ordinal);
            match link.ordinal {
                3 => panic!("owned injected close panic"),
                2 => bail!("owned injected close failure"),
                _ => Ok(()),
            }
        }),
    )
    .unwrap_or_else(|failure| panic!("{}", failure.error));
    let work = collect_job(&mut job);
    assert!(format!("{:#}", failure.error).contains("original attach failure 4"));
    let attempts = io.state.lock().unwrap().detach_attempts.clone();
    assert_eq!(attempts.len(), 4);
    assert_eq!(
        attempts[..2].iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([2, 3])
    );
    assert_eq!(
        attempts[2..].iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([0, 1])
    );
    assert_eq!(work.receipt.attempted, 4);
    assert_eq!(work.receipt.closed, 2);
    assert_eq!(work.receipt.failures.len(), 2);
    let panic_failure = work
        .receipt
        .failures
        .iter()
        .find(|failure| failure.target == InventoryLinkIdentity::Entry(1))
        .unwrap();
    assert!(
        panic_failure
            .error
            .to_string()
            .contains("owned injected close panic")
    );
    assert!(
        work.receipt
            .failures
            .iter()
            .any(|failure| failure.target == InventoryLinkIdentity::Entry(0))
    );
    assert_eq!(io.state.lock().unwrap().live, BTreeSet::from([2, 3]));
    assert_eq!(
        work.links
            .iter()
            .filter(|link| link.handle.is_some())
            .count(),
        2
    );
    drop(work);
    assert!(io.state.lock().unwrap().live.is_empty());
}

#[test]
fn inventory_retirement_spawn_and_transfer_failure_recover_owned_unattempted_work() {
    for transfer_failure in [false, true] {
        let fixture = Fixture::new();
        let targets = fixture.targets(1, 576);
        let mut io = LinkIo::default();
        let links =
            attach_inventory_with(&mut io, &targets).unwrap_or_else(|error| panic!("{error}"));
        let mut close_io = io.clone();
        let result = RetirementJob::start_with(
            RetirementWork::new(
                retirement_links(links.into_iter().map(|link| (link.target, link.handle))),
                vec![],
            ),
            serial_fixture_close(move |link| close_io.detach(link)),
            |task| {
                // Closing the receiver before transfer deterministically makes
                // send return its original owned payload to the controller.
                drop(task);
                if transfer_failure {
                    std::thread::Builder::new().spawn(|| None)
                } else {
                    Err(std::io::Error::other("owned spawn failure"))
                }
            },
        );
        let failure = match result {
            Ok(_) => panic!("injected launch failure unexpectedly succeeded"),
            Err(failure) => failure,
        };
        assert_eq!(failure.work.links.len(), 3);
        assert_eq!(failure.work.receipt.attempted, 0);
        assert!(io.state.lock().unwrap().detach_attempts.is_empty());
        assert_eq!(io.state.lock().unwrap().live, BTreeSet::from([0, 1, 2]));
        assert_eq!(failure.empty_worker.is_some(), transfer_failure);
        if let Some(worker) = failure.empty_worker {
            assert!(worker.join().unwrap().is_none());
        }
        drop(failure.work);
        assert_eq!(io.state.lock().unwrap().dropped, [2, 1, 0]);
    }
}

#[test]
fn inventory_retirement_unexpected_worker_panic_cannot_manufacture_success() {
    let fixture = Fixture::new();
    let targets = fixture.targets(1, 576);
    let mut io = LinkIo::default();
    let links = attach_inventory_with(&mut io, &targets).unwrap_or_else(|error| panic!("{error}"));
    let observed = io.state.clone();
    let work = RetirementWork::new(
        retirement_links(links.into_iter().map(|link| (link.target, link.handle))),
        vec![targets.pins.values().next().unwrap().retirement_lease()],
    );
    let job = RetirementJob::start_with(
        work,
        serial_fixture_close(move |link: &mut TestLink| {
            observed.lock().unwrap().detach_attempts.push(link.ordinal);
            bail!("retained before outer unwind");
        }),
        |task| {
            std::thread::Builder::new().spawn(move || {
                let _owned = task();
                // Outside the per-close catch, so the ordered resource guard
                // must reclaim custody and the controller must return failure.
                panic!("owned unexpected worker panic");
            })
        },
    )
    .unwrap_or_else(|failure| panic!("{}", failure.error));
    let evidence = RetirementFallbackEvidence::default();
    let error = match abandon_and_reclaim_with(job, &evidence, || None) {
        Ok(_) => panic!("unexpected worker panic reported successful completion"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("panicked outside close handling")
    );
    let attempts = io.state.lock().unwrap().detach_attempts.clone();
    assert_eq!(attempts.first(), Some(&2));
    assert_eq!(attempts.len(), 3);
    assert_eq!(
        attempts[1..].iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([0, 1])
    );
    assert_eq!(io.state.lock().unwrap().dropped, [2, 1, 0]);
    assert!(io.state.lock().unwrap().live.is_empty());
    assert!(evidence.snapshot().abandoned);
    assert_eq!(evidence.snapshot().worker_failures, 1);
}

#[test]
fn inventory_retirement_guard_keeps_file_lease_through_ordered_handle_drops() {
    struct GuardedLink {
        id: u32,
        pin: std::sync::Weak<std::fs::File>,
        dropped: Arc<Mutex<Vec<u32>>>,
    }
    impl Drop for GuardedLink {
        fn drop(&mut self) {
            assert!(self.pin.upgrade().unwrap().metadata().is_ok());
            self.dropped.lock().unwrap().push(self.id);
        }
    }
    let file = Arc::new(tempfile::tempfile().unwrap());
    let weak = Arc::downgrade(&file);
    let dropped = Arc::new(Mutex::new(vec![]));
    // Deliberately intermixed roots: the unwind guard must classify them.
    let work = RetirementWork::new(
        retirement_links(
            [
                (InventoryLinkIdentity::Entry(2), 2),
                (InventoryLinkIdentity::Lifecycle("sched_process_exec"), 0),
                (InventoryLinkIdentity::Entry(3), 3),
                (InventoryLinkIdentity::Lifecycle("sched_process_exit"), 1),
            ]
            .map(|(target, id)| {
                (
                    target,
                    GuardedLink {
                        id,
                        pin: weak.clone(),
                        dropped: dropped.clone(),
                    },
                )
            }),
        ),
        vec![file],
    );
    drop(work);
    assert_eq!(*dropped.lock().unwrap(), [3, 2, 1, 0]);
    assert!(weak.upgrade().is_none());
}

#[test]
fn inventory_abandoned_retirement_pumps_real_decoder_and_retains_discard_evidence() {
    use crate::events::{DiscoveryDrain, ScriptedRecords};
    use std::sync::mpsc;
    let (entered, entered_rx) = mpsc::sync_channel(1);
    let (release, release_rx) = mpsc::sync_channel(1);
    let evidence = RetirementFallbackEvidence::default();
    let retained_evidence = evidence.clone();
    let job = RetirementJob::start(
        RetirementWork::new(
            retirement_links([(InventoryLinkIdentity::Entry(575), 575)]),
            vec![],
        ),
        serial_fixture_close(move |_| {
            entered.send(())?;
            release_rx.recv_timeout(Duration::from_secs(5))?;
            Ok(())
        }),
    )
    .unwrap_or_else(|failure| panic!("{}", failure.error));
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut reader = DiscoveryDrain::over(ScriptedRecords::records(
        [vec![0], lifecycle_bytes(0x5353)],
        2,
    ));
    let work = abandon_and_reclaim_with(job, &evidence, || {
        assert!(
            retained_evidence.snapshot().abandoned,
            "marker precedes dequeue"
        );
        let item = reader.dequeue();
        if let Some(DiscoveryItem::Record(record)) = &item {
            assert_eq!(record.pid_tgid, 0x5353u64 << 32);
            release.send(()).unwrap();
        }
        item
    })
    .unwrap();
    assert_eq!(work.receipt.closed, 1);
    assert!(work.receipt.failures.is_empty());
    drop(evidence);
    assert_eq!(
        retained_evidence.snapshot(),
        retirement::RetirementFallbackSnapshot {
            abandoned: true,
            records: 1,
            malformed: 1,
            worker_failures: 0,
        }
    );
}

#[test]
fn inventory_discovery_service_preserves_consumer_failure_and_enforces_both_bounds() {
    use crate::events::{DiscoveryDrain, ScriptedRecords};
    let mut reader =
        DiscoveryDrain::over(ScriptedRecords::records((1..=4).map(lifecycle_bytes), 4));
    let mut delivered = vec![];
    let mut dequeue = || match reader.dequeue() {
        Some(DiscoveryItem::Record(record)) => Ok(Some(record)),
        Some(DiscoveryItem::Malformed) => bail!("unexpected malformed fixture"),
        None => Ok(None),
    };
    let first = service_inventory_discovery_with(
        1,
        Instant::now() + Duration::from_secs(1),
        &mut dequeue,
        |record| {
            delivered.push(record.pid_tgid);
            Ok(())
        },
    )
    .unwrap();
    assert!(first.record_bound_reached);
    assert_eq!(first.dispatched, 1);
    let expired = service_inventory_discovery_with(10, Instant::now(), &mut dequeue, |_| {
        panic!("expired dispatch")
    })
    .unwrap();
    assert!(expired.deadline_reached);
    assert_eq!(expired.dispatched, 0);
    let failure = service_inventory_discovery_with(
        10,
        Instant::now() + Duration::from_secs(1),
        &mut dequeue,
        |record| {
            if record.pid_tgid == 3u64 << 32 {
                bail!("owned consumer error");
            }
            delivered.push(record.pid_tgid);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(failure.dispatched, 1);
    assert_eq!(failure.record.unwrap().pid_tgid, 3u64 << 32);
    assert!(failure.error.to_string().contains("owned consumer error"));
    assert_eq!(delivered, [1u64 << 32, 2u64 << 32]);
    assert_eq!(reader.source().remaining(), 1, "no read ahead after error");
    assert!(
        service_inventory_discovery_with(
            0,
            Instant::now(),
            || panic!("zero-bound read"),
            |_| Ok(())
        )
        .is_err()
    );
}

/// In-memory INFO_START stand-in for the scrub stepper: counts map
/// operations (budget pin), mirrors the zero-verify-remove sequence
/// and injects a fault on one operation.
#[cfg(not(feature = "stub-object-attributes"))]
struct FakeScrubTable {
    rows: BTreeMap<[u8; 16], [u8; 32]>,
    capacity: u32,
    ops: u64,
    fail_on_op: Option<u64>,
    fail_on_substep: Option<&'static str>,
    /// Keys an in-flight return removes between the fake's zero and
    /// verify: the verify observes the disappearance.
    remove_on_verify: BTreeSet<[u8; 16]>,
}

#[cfg(not(feature = "stub-object-attributes"))]
impl FakeScrubTable {
    fn full(rows: u16, capacity: u32) -> Self {
        let mut table = Self {
            rows: BTreeMap::new(),
            capacity,
            ops: 0,
            fail_on_op: None,
            fail_on_substep: None,
            remove_on_verify: BTreeSet::new(),
        };
        for row in 0..rows {
            let mut key = [0u8; 16];
            key[..2].copy_from_slice(&row.to_le_bytes());
            table.rows.insert(key, [0xa5; 32]);
        }
        table
    }

    fn tick(&mut self, what: &str) -> Result<()> {
        self.ops = self.ops.saturating_add(1);
        if self.fail_on_op == Some(self.ops) {
            anyhow::bail!("injected scrub fault at {what} op {}", self.ops);
        }
        if self.fail_on_substep == Some(what) {
            anyhow::bail!("injected persistent scrub fault at {what}");
        }
        Ok(())
    }

    fn tick_row(&mut self, what: &str) -> Result<(), ScrubRowError> {
        self.tick(what).map_err(ScrubRowError::Failed)
    }
}

#[cfg(not(feature = "stub-object-attributes"))]
impl InfoScrubTable for FakeScrubTable {
    fn capacity(&self) -> u32 {
        self.capacity
    }

    fn first_key(&mut self) -> Result<Option<[u8; 16]>> {
        self.tick("enumerate")?;
        Ok(self.rows.keys().next().copied())
    }

    fn zero_row(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError> {
        self.tick_row("zero")?;
        // BPF_EXIST, like the kernel: a missing row refuses instead
        // of manufacturing an owner.
        if !self.rows.contains_key(key) {
            return Err(ScrubRowError::Missing);
        }
        self.rows.insert(*key, [0; 32]);
        Ok(())
    }

    fn verify_row_zero(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError> {
        self.tick_row("verify")?;
        if self.remove_on_verify.remove(key) {
            self.rows.remove(key);
        }
        if !self.rows.contains_key(key) {
            return Err(ScrubRowError::Missing);
        }
        if self.rows.get(key) != Some(&[0; 32]) {
            return Err(ScrubRowError::Failed(anyhow::anyhow!(
                "stopped INFO_START zero readback differs"
            )));
        }
        Ok(())
    }

    fn remove_row(&mut self, key: &[u8; 16]) -> Result<(), ScrubRowError> {
        self.tick_row("remove")?;
        if self.rows.remove(key).is_none() {
            return Err(ScrubRowError::Missing);
        }
        Ok(())
    }
}

#[cfg(not(feature = "stub-object-attributes"))]
fn generous_budget() -> ScrubBudget<fn() -> Instant> {
    ScrubBudget::per_poll(Instant::now() + Duration::from_secs(60), Instant::now)
}

/// Keymeta Task 7 stop scrub (spec §17.4): a full 1024-row stash
/// clears in bounded 64-row steps within the map-I/O budget, and
/// the table observes empty exactly once at the end.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_clears_a_full_map_within_budget() {
    let mut table = FakeScrubTable::full(1024, 1024);
    let mut progress = 0u64;
    let mut steps = 0u32;
    loop {
        steps += 1;
        match scrub_info_start_step(&mut table, &mut progress, &mut None, &mut generous_budget())
            .expect("a healthy scrub never errors")
        {
            InfoScrubOutcome::Complete => break,
            InfoScrubOutcome::Pending => {}
            InfoScrubOutcome::Saturated => panic!("a quiet table never saturates"),
        }
        assert!(steps <= 17, "bounded steps");
    }
    assert_eq!(steps, 16, "1024 rows clear in sixteen 64-row steps");
    assert_eq!(progress, 1024);
    assert!(table.rows.is_empty());
    // Four map operations per row (enumerate, zero, verify, remove)
    // plus one emptiness observation per step: 1024×4 + 16.
    assert_eq!(table.ops, 4112);
    assert!(table.ops <= 5000, "full-map budget holds");
}

/// Keymeta Task 7 stop scrub (spec §17.4): a batch spent with rows
/// remaining yields `Pending` with progress carried; the next step
/// resumes where it left off and completes.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_yields_and_resumes_with_progress() {
    let mut table = FakeScrubTable::full(100, 1024);
    let mut progress = 0u64;
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut None, &mut generous_budget())
            .unwrap(),
        InfoScrubOutcome::Pending
    );
    assert_eq!(progress, 64);
    assert_eq!(table.rows.len(), 36);
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut None, &mut generous_budget())
            .unwrap(),
        InfoScrubOutcome::Complete
    );
    assert_eq!(progress, 100);
    assert!(table.rows.is_empty());
}

/// Keymeta Task 7 stop scrub (spec §17.4): a failed map operation
/// surfaces its concrete cause with progress preserved; clearing
/// the fault resumes to completion without redoing cleared rows.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_carries_concrete_failures_and_resumes() {
    let mut table = FakeScrubTable::full(10, 1024);
    table.fail_on_op = Some(7);
    let mut progress = 0u64;
    let error = scrub_info_start_step(&mut table, &mut progress, &mut None, &mut generous_budget())
        .unwrap_err();
    assert!(
        error.to_string().contains("injected scrub fault"),
        "concrete cause survives: {error:#}"
    );
    // Ops 1–4 clear row one (enumerate, zero, verify, remove); ops
    // 5–6 enumerate and zero row two; op 7 fails the verify.
    assert_eq!(progress, 1, "cleared rows stay cleared");
    assert_eq!(table.rows.len(), 9);
    table.fail_on_op = None;
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut None, &mut generous_budget())
            .unwrap(),
        InfoScrubOutcome::Complete
    );
    assert_eq!(progress, 10);
    assert!(table.rows.is_empty());
}

/// Keymeta Task 7 stop scrub (spec §17.4): clearing a full capacity
/// without emptying saturates instead of spinning — concurrent
/// inserts or an unremovable row retry from reset progress.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_saturates_past_capacity() {
    let mut table = FakeScrubTable::full(6, 4);
    let mut progress = 0u64;
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut None, &mut generous_budget())
            .unwrap(),
        InfoScrubOutcome::Saturated
    );
    assert_eq!(progress, 4);
    assert_eq!(table.rows.len(), 2);
}

/// Keymeta Task 7 stop scrub (spec §17.4, INV-2): the step spends
/// its native-operation allowance operation by operation — a short
/// allowance yields mid-row with the pending key and substep kept,
/// and the resume completes the row without redoing finished
/// substeps.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_yields_mid_row_on_a_short_allowance_and_resumes() {
    let mut table = FakeScrubTable::full(4, 1024);
    let mut progress = 0u64;
    let mut pending = None;
    // Six operations: row one (enumerate, zero, verify, remove) plus
    // the row-two enumeration and zero. The step yields with the
    // row-two verify pending instead of starting work it cannot pay.
    let mut budget = ScrubBudget {
        ops_remaining: 6,
        deadline: Instant::now() + Duration::from_secs(60),
        now: Instant::now,
    };
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut pending, &mut budget).unwrap(),
        InfoScrubOutcome::Pending
    );
    assert_eq!(progress, 1, "one row cleared");
    assert_eq!(table.ops, 6, "no operation starts without allowance");
    let mut key = [0u8; 16];
    key[..2].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        table.rows.get(&key),
        Some(&[0; 32]),
        "row two stays zeroed-but-present across the yield"
    );
    // The resume finishes row two (verify, remove), clears rows
    // three and four, and observes empty: 11 more operations, 17 in
    // all — exactly one pass with no redone zero.
    assert_eq!(
        scrub_info_start_step(
            &mut table,
            &mut progress,
            &mut pending,
            &mut generous_budget()
        )
        .unwrap(),
        InfoScrubOutcome::Complete
    );
    assert_eq!(progress, 4);
    assert!(table.rows.is_empty());
    assert_eq!(table.ops, 17, "the resume redoes no finished substep");
}

/// Keymeta Task 7 stop scrub (spec §17.4, INV-2): an expired budget
/// starts zero native calls — the step yields before its first map
/// operation.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_spends_nothing_once_expired() {
    let mut table = FakeScrubTable::full(4, 1024);
    let mut progress = 0u64;
    let mut budget = ScrubBudget {
        ops_remaining: INFO_SCRUB_OPS_PER_POLL,
        deadline: Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
        now: Instant::now,
    };
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut None, &mut budget).unwrap(),
        InfoScrubOutcome::Pending
    );
    assert_eq!(table.ops, 0, "an expired step runs zero native calls");
    assert_eq!(progress, 0);
    assert_eq!(table.rows.len(), 4);
}

/// Keymeta Task 7 stop scrub (spec §17.4, INV-2): a deadline that
/// passes mid-step stops new operations at once — the step yields
/// with the pending substep kept and resumes to completion.
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
fn scrub_step_stops_starting_operations_when_the_deadline_passes() {
    let mut table = FakeScrubTable::full(4, 1024);
    let mut progress = 0u64;
    let mut pending = None;
    let deadline = Instant::now() + Duration::from_secs(60);
    let before = deadline.checked_sub(Duration::from_secs(30)).unwrap();
    let after = deadline.checked_add(Duration::from_secs(1)).unwrap();
    // The clock reads healthy for the entry check plus three
    // operations, then passes the deadline for good.
    let calls = std::cell::Cell::new(0u32);
    let mut budget = ScrubBudget {
        ops_remaining: INFO_SCRUB_OPS_PER_POLL,
        deadline,
        now: || {
            calls.set(calls.get() + 1);
            if calls.get() <= 4 { before } else { after }
        },
    };
    assert_eq!(
        scrub_info_start_step(&mut table, &mut progress, &mut pending, &mut budget).unwrap(),
        InfoScrubOutcome::Pending
    );
    assert_eq!(table.ops, 3, "enumerate, zero, verify — then nothing new");
    assert_eq!(progress, 0, "the interrupted row clears on resume");
    assert_eq!(
        scrub_info_start_step(
            &mut table,
            &mut progress,
            &mut pending,
            &mut generous_budget()
        )
        .unwrap(),
        InfoScrubOutcome::Complete
    );
    assert_eq!(progress, 4);
    assert!(table.rows.is_empty());
    assert_eq!(table.ops, 17, "one pass with no redone substep");
}
