//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The last calls of a process that ended before they were read.

use super::*;
use crate::attach::BirthObservationRefusal as Refusal;
use crate::semantics_objects::journal::SealCut;

/// Let the child end and be reaped, so its pin reads as ended.
fn end(child: &mut std::process::Child) {
    child.kill().expect("kill the child");
    child.wait().expect("reap the child");
}

/// Collect and route one quantum holding `calls` calls of the process.
/// Returns how many of them joined, how many of its proofs are current in
/// this same quantum, and whether the task was retired.
fn quantum(harness: &mut JointBirthHarness, calls: usize) -> (usize, usize, bool) {
    // Each quantum drains its own stream: only its routing is under test.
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

/// A full binding table retires an ended task at once: a dead process never
/// keeps a live one out.
#[test]
fn an_ended_task_yields_its_place_in_a_full_table() {
    let (mut harness, witness, _, mut child) = witness_over_child();
    harness.io.pin = witness.candidate.receipt.pin.clone();
    harness.capture.limits.bindings = 1;
    end(&mut child);
    assert_eq!(quantum(&mut harness, 1), (1, 0, true));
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

/// The rows of a process that ended: its marker row went with it.
struct EndedRows;

impl crate::attach::BirthRowReader for EndedRows {
    fn read_marker_row(
        &mut self,
    ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
        Err(crate::attach::BirthRowError::Unreadable)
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
        .bindings
        .get_mut(&candidate.receipt.image.task_cookie)
        .expect("the task is bound")
        .pin = pin.clone();
    let binding =
        crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding::scripted(
            harness.fixture.binding().caller(),
            crate::discovery::caller_registry::ModuleKey::physical(8, 1, 1, None, "/p.so"),
            harness.fixture.domain(),
            candidate.receipt.image,
            pin,
        );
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
