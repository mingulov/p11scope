//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The last calls of a process that ended before they were read.

use super::*;
use crate::attach::BirthObservationRefusal as Refusal;
use crate::semantics_objects::journal::SealCut;
use crate::semantics_objects::journal::joint_driver::RingPassage;

/// Let the child end and be reaped, so its pin reads as ended.
fn end(child: &mut std::process::Child) {
    child.kill().expect("kill the child");
    child.wait().expect("reap the child");
}

/// Each quantum drains its own stream: only its routing is under test.
fn fresh_stream(harness: &mut JointBirthHarness) {
    let events = crate::events::EventsDomain::test_standin(0xb101);
    harness.producers =
        crate::attach::SessionDrainProducers::test_pair(harness.io.domain, events.clone());
    harness.drain = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records([], 64),
        events,
    );
    harness.adapter = JournalAdapter::with_ledger(
        crate::semantics_objects::journal::JournalLimits::policy(),
        crate::semantics_objects::journal::StagingLedger::with_resources(harness.pool.reserver()),
    );
}

/// Collect and route one quantum holding `calls` calls of the process.
/// Returns how many of them joined, how many of its proofs are current in
/// this same quantum, and whether the task was retired.
fn quantum(harness: &mut JointBirthHarness, calls: usize) -> (usize, usize, bool) {
    fresh_stream(harness);
    for _ in 0..calls {
        harness.push_ordinary(ImageIdentity::default());
    }
    let mut raw = harness.collect();
    let mut report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("the quantum routes");
    let joined = report
        .calls()
        .filter(|call| matches!(call.route(), Route::Joined(_)))
        .count();
    let retired = report.outcomes().iter().any(|outcome| {
        matches!(outcome, TickOutcome::Invalidation(invalidation)
            if matches!(invalidation.scope(), InvalidationScope::TaskRetired(71)))
    });
    drop(raw);
    let proofs = report.take_current();
    let current = proofs
        .iter()
        .filter(|receipt| {
            harness
                .capture
                .validate_current_with(&mut harness.io, receipt, &mut TickReport::default())
                .is_ok()
        })
        .count();
    (joined, current, retired)
}

/// The end is seen while the process's last calls are still in the ring:
/// they join in the next quantum, and its seal still finds the task.
#[test]
fn an_ended_task_keeps_its_last_drained_calls_until_they_settle() {
    let (mut harness, witness, evidence, mut child) = witness_over_child();
    harness.io.pin = witness.candidate.receipt.pin.clone();
    harness.io.call_losses = Some(4);
    harness.io.receipt_refusal = Some(CurrentReceiptRefusal::Custody);
    end(&mut child);
    let settle = |harness: &mut JointBirthHarness| {
        witness.settle_take(
            Err(Refusal::CustodyLost),
            &mut harness.io,
            Ok(p11scope_ebpf_common::JournalAdmissionControl::default()),
            &harness.capture,
            SealCut::scripted(11, 20),
            None,
        )
    };
    assert_eq!(quantum(&mut harness, 1), (1, 1, false));
    assert_eq!(settle(&mut harness), Ok(evidence));
    assert_eq!(quantum(&mut harness, 2), (2, 1, false));
    assert_eq!(settle(&mut harness), Ok(evidence));
    // That quantum emptied the ring after the end, so nothing is left.
    assert_eq!(quantum(&mut harness, 0), (0, 0, true));
    assert_eq!(settle(&mut harness), Err(Refusal::CustodyLost));
}

fn sleeper() -> (std::process::Child, Arc<PidPin>) {
    let child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let pin = Arc::new(PidPin::open(child.id()).expect("pin the child"));
    (child, pin)
}

/// Bind one more task to `pin`.
fn bind(harness: &mut JointBirthHarness, task_cookie: u64, pin: Arc<PidPin>) {
    let binding = TaskBinding {
        domain: harness.capture.router.domain(),
        image: ImageIdentity {
            task_cookie,
            exec_id: 0,
        },
        program: None,
        pin,
        current: true,
    };
    harness.capture.tasks.bindings.insert(task_cookie, binding);
}

/// Route one call of the task `cookie`, which no scan has seen before.
fn newcomer(harness: &mut JointBirthHarness, task_cookie: u64) -> Vec<Route> {
    fresh_stream(harness);
    // Each scan proves the image its job asks for.
    harness.io.output_image = None;
    harness.io.current_image = ImageIdentity {
        task_cookie,
        exec_id: 0,
    };
    harness.push_ordinary(ImageIdentity::default());
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("the quantum routes");
    report.calls().map(|call| call.route()).collect()
}

fn bound(harness: &JointBirthHarness) -> Vec<u64> {
    harness.capture.tasks.bindings.keys().copied().collect()
}

/// A dead process never keeps a live one out of a full table, whether its end
/// was seen before or not. A live one keeps its place.
#[test]
fn a_newcomer_takes_the_place_of_an_ended_task_in_a_full_table() {
    for seen_before in [false, true] {
        let (mut harness, _, _, mut child) = witness_over_child();
        let live = Arc::new(PidPin::open(std::process::id()).expect("pin this process"));
        bind(&mut harness, 70, live);
        harness.capture.limits.bindings = 2;
        end(&mut child);
        if seen_before {
            quantum(&mut harness, 0);
        }
        assert_eq!(bound(&harness), [70, 71], "nobody needs the place yet");
        let routes = newcomer(&mut harness, 99);
        assert!(matches!(routes[..], [Route::Joined(_)]), "{routes:?}");
        assert_eq!(bound(&harness), [70, 99]);
        // Only live processes are left.
        assert_eq!(
            newcomer(&mut harness, 100),
            [Route::Unknown(UnknownReason::BindingCapacity)]
        );
        assert_eq!(bound(&harness), [70, 99]);
    }
}

/// The look for a free place that finds several ended tasks gives up one and
/// remembers the others.
#[test]
fn a_look_for_room_remembers_every_ended_task_it_saw() {
    let (mut harness, _, _, mut child) = witness_over_child();
    let (mut other, pin) = sleeper();
    bind(&mut harness, 70, pin);
    let live = Arc::new(PidPin::open(std::process::id()).expect("pin this process"));
    for cookie in 72..76 {
        bind(&mut harness, cookie, live.clone());
    }
    harness.capture.limits.bindings = 6;
    // One look sees 70 and 71, the next one of this tick only live tasks.
    harness.capture.limits.terminal_reads = 2;
    harness.capture.tasks.terminal_cursor = 0;
    end(&mut child);
    end(&mut other);
    newcomer(&mut harness, 99);
    assert_eq!(bound(&harness), [71, 72, 73, 74, 75, 99]);
    assert!(harness.capture.tasks.ended_tasks.contains_key(&71));
}

/// Many processes that ended together leave as fast as their ends are read:
/// 16 per quantum, and two quanta later their calls are settled.
#[test]
fn many_ended_tasks_leave_within_two_quanta_of_their_reading() {
    let (mut harness, _, _, mut witness) = witness_over_child();
    let (mut child, pin) = sleeper();
    end(&mut child);
    for cookie in 1_000..1_096 {
        bind(&mut harness, cookie, pin.clone());
    }
    let mut quanta = 0;
    while bound(&harness) != [71] {
        quanta += 1;
        assert!(quanta <= 97usize.div_ceil(16) + 2, "{:?}", bound(&harness));
        quantum(&mut harness, 0);
    }
    end(&mut witness);
}

/// On a busy machine the ring is never empty. Reading past the place where it
/// stood after the end is enough, and not one record less.
#[test]
fn an_ended_task_leaves_although_the_ring_never_empties() {
    let (mut harness, _, _, mut child) = witness_over_child();
    end(&mut child);
    let mut step = |ring: Option<(usize, usize)>| {
        fresh_stream(&mut harness);
        let mut raw = harness.collect();
        let mut delivery = raw.h0_delivery(harness.io.domain, 1024).unwrap();
        delivery.ring = ring.map(|(produced_at_start, consumed)| RingPassage {
            begun_at: 0,
            produced_at_start,
            consumed,
        });
        harness
            .capture
            .tick_with_inner(&mut harness.io, Some(delivery))
            .unwrap();
        harness.capture.tasks.bindings.contains_key(&71)
    };
    assert!(step(Some((900, 950))), "the end is seen");
    assert!(step(None), "how far this one read is unknown");
    assert!(step(Some((1_000, 960))));
    assert!(step(Some((1_200, 999))));
    assert!(step(Some((1_400, 1_000))), "its last calls settle now");
    assert!(!step(Some((1_600, 1_300))));
}

/// A process that replaced its program and ended at once, or ended before any
/// scan of it: nothing can prove its call any more, so nothing waits for it.
#[test]
fn a_call_of_a_process_that_ended_unscanned_holds_nobody_up() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    let (mut child, pin) = sleeper();
    io.pin = pin;
    io.fail_cookie = Some(1);
    io.call_image(1, 2, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert!(report.awaited_jobs_pending, "it lives: a later scan may do");
    end(&mut child);
    let report = capture.tick_with(&mut io).unwrap();
    assert!(!report.awaited_jobs_pending);
    let routes: Vec<_> = report.calls().map(|call| call.route()).collect();
    assert_eq!(routes, [Route::Unknown(UnknownReason::Unobserved)]);
}

/// The number of an ended process is in use again while its own calls still
/// wait. Each call goes to the process whose program made it.
#[test]
fn a_reused_pid_keeps_the_calls_of_both_processes_apart() {
    let (mut harness, witness, _, mut child) = witness_over_child();
    let old = witness.candidate.receipt.pin.clone();
    end(&mut child);
    fresh_stream(&mut harness);
    harness.io.output_image = None;
    harness.push_ordinary(ImageIdentity::default());
    harness.io.current_image = ImageIdentity {
        task_cookie: 99,
        exec_id: 0,
    };
    harness.push_ordinary(ImageIdentity::default());
    let mut raw = harness.collect();
    let report = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .expect("the quantum routes");
    let ids: Vec<_> = report
        .calls()
        .map(|call| match call.route() {
            Route::Joined(id) => id,
            other => panic!("each call has its process: {other:?}"),
        })
        .collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert!(Arc::ptr_eq(&harness.capture.tasks.bindings[&71].pin, &old));
    assert!(Arc::ptr_eq(
        &harness.capture.tasks.bindings[&99].pin,
        &harness.io.pin
    ));
    drop(report);
    drop(raw);
    quantum(&mut harness, 0);
    quantum(&mut harness, 0);
    assert_eq!(bound(&harness), [99], "only the old one leaves");
}

/// The main thread is gone and a worker still calls: the process has not
/// ended, so it keeps its place and its calls.
#[test]
fn a_process_whose_main_thread_exited_is_not_an_ended_one() {
    use crate::fixture_guard::DieWithParent as _;
    let (mut harness, _, _, mut child) = witness_over_child();
    let mut threaded = std::process::Command::new("python3")
        .args([
            "-c",
            "import threading, time, ctypes\n\
             threading.Thread(target=time.sleep, args=(60,)).start()\n\
             ctypes.CDLL(None).pthread_exit(None)\n",
        ])
        .die_with_parent()
        .spawn()
        .expect("python3 for the exited main thread");
    let pid = threaded.id();
    let pin = Arc::new(PidPin::open(pid).expect("pin the process"));
    let gone = (0..1_000).any(|_| {
        std::thread::sleep(Duration::from_millis(5));
        crate::discovery::pause::read_task_states(pid)
            .is_ok_and(|states| states.get(&pid) == Some(&b'Z') && states.len() >= 2)
    });
    assert!(gone, "the main thread exited while a thread lives");
    harness
        .capture
        .tasks
        .bindings
        .get_mut(&71)
        .expect("bound")
        .pin = pin.clone();
    harness.io.pin = pin;
    for _ in 0..4 {
        assert_eq!(quantum(&mut harness, 1), (1, 1, false));
    }
    end(&mut threaded);
    quantum(&mut harness, 0);
    quantum(&mut harness, 0);
    assert_eq!(quantum(&mut harness, 0), (0, 0, true));
    end(&mut child);
}

/// The provider was loaded again after the last scan, and then the process
/// ended. The proof of the first load says nothing about the second one.
#[test]
fn a_reload_after_the_last_scan_is_not_covered_by_it() {
    let (mut harness, witness, _, mut child) = witness_over_child();
    harness.io.pin = witness.candidate.receipt.pin.clone();
    assert_eq!(quantum(&mut harness, 1).0, 1, "the scanned load");
    harness.io.local += 1;
    end(&mut child);
    harness.io.fail_cookie = Some(71);
    let (joined, current, _) = quantum(&mut harness, 2);
    assert_eq!((joined, current), (0, 0));
    assert!(
        harness.capture.work.awaiting.is_empty(),
        "and nothing waits"
    );
}

/// The last live proof answers for later calls only while no lost call was
/// counted since, and never when a loss could go uncounted.
#[test]
fn a_lost_call_ends_what_the_last_live_read_covers() {
    let (mut harness, witness, evidence, mut child) = witness_over_child();
    end(&mut child);
    let mut settle = |losses| {
        harness.io.call_losses = losses;
        witness.settle_take(
            Err(Refusal::CustodyLost),
            &mut harness.io,
            Ok(p11scope_ebpf_common::JournalAdmissionControl::default()),
            &harness.capture,
            SealCut::scripted(11, 20),
            None,
        )
    };
    assert_eq!(settle(Some(4)), Ok(evidence));
    assert_eq!(settle(Some(5)), Err(Refusal::CustodyLost));
    assert_eq!(settle(None), Err(Refusal::CustodyLost));
}

/// The process ended between the check that it lives and the read of its
/// marker row. While it lives, an unreadable row refuses.
#[test]
fn a_row_that_went_with_its_process_is_answered_by_the_last_live_read() {
    let (mut harness, witness, evidence, mut child) = witness_over_child();
    let mut settle = || {
        witness.settle_take(
            Err(Refusal::RowUnreadable),
            &mut harness.io,
            Ok(p11scope_ebpf_common::JournalAdmissionControl::default()),
            &harness.capture,
            SealCut::scripted(10, 12),
            None,
        )
    };
    assert_eq!(settle(), Err(Refusal::RowUnreadable));
    end(&mut child);
    assert_eq!(settle(), Ok(evidence));
}

/// A check whose process ends half way fails for that process alone: the
/// failed read is not one of the whole capture.
#[test]
fn a_read_that_failed_with_its_process_is_a_lost_process() {
    use CurrentReceiptRefusal as Current;
    let (mut child, pin) = sleeper();
    let seen = |refusal| capture_io::lost_with_its_process(refusal, &pin);
    for live in [Current::Audit, Current::Epoch, Current::Attachment] {
        assert_eq!(seen(live), live);
    }
    end(&mut child);
    assert_eq!(seen(Current::Audit), Current::Custody);
    assert_eq!(seen(Current::Epoch), Current::Custody);
    assert_eq!(seen(Current::Attachment), Current::Attachment);
}

/// The rows of a process that ended: its marker row went with it.
struct EndedRows;

impl crate::attach::BirthRowReader for EndedRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        Err(crate::attach::BirthRowError::Absent)
    }
    fn read_admission_control(
        &mut self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError> {
        Ok(p11scope_ebpf_common::JournalAdmissionControl::default())
    }
}

/// A process whose load was proven while it lived, but which ended before
/// its birth was read, is still born: as attach-observed, which claims
/// nothing about earlier history. While it lives, a lost custody refuses.
#[test]
fn a_process_that_ended_before_its_birth_is_born_attach_observed() {
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (mut report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let mut candidate = report
        .take_current()
        .pop()
        .expect("the scan minted a receipt")
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("the first scan offers a birth"));
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let pin = Arc::new(PidPin::open(child.id()).expect("pin the child"));
    candidate.receipt.pin = pin.clone();
    harness
        .capture
        .tasks
        .bindings
        .get_mut(&candidate.receipt.image.task_cookie)
        .expect("the task is bound")
        .pin = pin.clone();
    let binding =
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding::scripted(
            harness.fixture.binding().caller(),
            crate::discovery::caller_registry::ModuleKey::known(
                crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 1),
                None,
            ),
            harness.fixture.domain(),
            candidate.receipt.image,
            pin,
        );
    // The first check runs out of time; the process ends before the next.
    harness.io.late_receipt_reads = 1;
    assert_eq!(
        harness
            .capture
            .validate_birth_even_if_ended(&mut harness.io, &candidate),
        Err(Refusal::TakeDeadline)
    );
    let candidate = candidate
        .into_receipt()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("the birth is still offered"));
    harness.io.receipt_refusal = Some(CurrentReceiptRefusal::Custody);
    assert_eq!(
        harness
            .capture
            .validate_birth_even_if_ended(&mut harness.io, &candidate),
        Err(Refusal::CustodyLost)
    );
    end(&mut child);
    harness
        .capture
        .validate_birth_even_if_ended(&mut harness.io, &candidate)
        .expect("everything but the process still stands");
    let witness = harness
        .capture
        .finish_birth(
            candidate,
            None,
            &admitted,
            &binding,
            harness.fixture.attachment(),
            &proof,
            &harness.adapter,
            &mut EndedRows,
        )
        .expect("the held pin proves whose load it was");
    assert_eq!(witness.receipt().birth(), BirthKind::AttachObserved);
    // Its proof never claimed a complete history, so a later lost call
    // does not end it.
    harness.io.call_losses = Some(9);
    witness
        .settle_take(
            Err(Refusal::CustodyLost),
            &mut harness.io,
            Ok(p11scope_ebpf_common::JournalAdmissionControl::default()),
            &harness.capture,
            SealCut::scripted(11, 20),
            None,
        )
        .expect("an attach-observed proof covers the last calls");
}

/// A receipt minted while the process lived stays current after its end,
/// so the calls that joined it are registered; a moved partition still
/// refuses, and so does a lost custody of a live process.
#[test]
fn a_receipt_outlives_its_process_but_not_its_partition() {
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (mut report, _) = harness.route(&mut raw);
    let mut receipt = report
        .take_current()
        .pop()
        .expect("the scan minted a receipt");
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let pin = Arc::new(PidPin::open(child.id()).expect("pin the child"));
    receipt.pin = pin.clone();
    harness
        .capture
        .tasks
        .bindings
        .get_mut(&receipt.image.task_cookie)
        .expect("the task is bound")
        .pin = pin;
    harness.io.receipt_refusal = Some(CurrentReceiptRefusal::Custody);
    let check = |harness: &mut JointBirthHarness, receipt: &CurrentPartitionReceipt| {
        harness
            .capture
            .validate_current_with(&mut harness.io, receipt, &mut TickReport::default())
    };
    assert_eq!(
        check(&mut harness, &receipt),
        Err(CurrentReceiptRefusal::Custody)
    );
    end(&mut child);
    assert_eq!(check(&mut harness, &receipt), Ok(()));
    receipt.epochs.local += 1;
    assert_eq!(
        check(&mut harness, &receipt),
        Err(CurrentReceiptRefusal::Partition)
    );
}

/// Seven calls missed, by cells that were all read.
fn seven_lost_calls() -> crate::metrics::KernelEvidence {
    use crate::metrics::{KernelControl, KernelEvidence};
    KernelEvidence {
        ring_loss: 1,
        start_insert_failures: 2,
        semantic_capture_failures: 4,
        // Of these, those that were calls are in the two cells above.
        control: KernelControl {
            identity_unavailable: 8,
            owner_admission_failures: 16,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// How many calls the key rows miss: known only when every cell was read and
/// the kernel still counts what it refuses.
#[test]
fn an_unread_counter_makes_the_lost_calls_unknown() {
    use super::super::capture_io::calls_lost;
    let counted = seven_lost_calls();
    assert_eq!(calls_lost(&counted), Some(7));
    let unread = crate::metrics::KernelEvidence {
        unknown_cells: 1,
        ..counted
    };
    assert_eq!(calls_lost(&unread), None);
}

/// A halted owner refuses each call and counts none of them.
#[test]
fn a_halted_kernel_owner_makes_the_lost_calls_unknown() {
    use super::super::capture_io::calls_lost;
    let mut halted = seven_lost_calls();
    halted.control.owner_poison = 1;
    assert_eq!(calls_lost(&halted), None);
}
