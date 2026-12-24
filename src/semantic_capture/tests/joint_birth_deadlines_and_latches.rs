// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

/// The observer that did not get to run in time has learned nothing about
/// the process: the same birth can be checked again, and its age alone
/// refuses nothing.
#[test]
fn a_birth_check_that_ran_out_of_time_is_repeated() {
    use crate::attach::BirthObservationRefusal as Refusal;
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (mut report, _) = harness.route(&mut raw);
    let mut receipt = report.take_current().pop().unwrap();
    // Far older than the scan's own time limit.
    harness.io.now += Duration::from_secs(60);
    harness.io.late_receipt_reads = 3;
    for check in 0..4 {
        let candidate = receipt
            .into_birth_candidate()
            .unwrap_or_else(|_| panic!("the birth is still offered"));
        assert_eq!(
            harness
                .capture
                .validate_birth_even_if_ended(&mut harness.io, &candidate),
            if check < 3 {
                Err(Refusal::TakeDeadline)
            } else {
                Ok(())
            }
        );
        receipt = candidate.into_receipt();
    }
}

/// The reads of one pass share one slice of time. Past it no further read
/// starts; the one that used it up still counts.
#[test]
fn the_reads_of_a_pass_share_one_slice() {
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (mut report, _) = harness.route(&mut raw);
    let receipt = report.take_current().pop().unwrap();
    let candidate = receipt
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual New candidate"));
    let slice = harness.capture.limits.scan_slice;
    harness.capture.begin_read_pass();
    harness.io.receipt_advance = slice / 2;
    for over in [false, true] {
        harness
            .capture
            .validate_birth_even_if_ended(&mut harness.io, &candidate)
            .expect("a finished read counts");
        assert_eq!(harness.capture.read_pass_over(), over);
    }
    harness.capture.begin_read_pass();
    assert!(!harness.capture.read_pass_over());
}

/// A check of a current receipt that is cut short may be repeated until the
/// checks of the pass took four slices together, however many receipts
/// there are. Past that nothing is read.
#[test]
fn the_receipt_checks_of_a_pass_end_after_four_slices() {
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (mut report, _) = harness.route(&mut raw);
    let receipt = report.take_current().pop().unwrap();
    let slice = harness.capture.limits.scan_slice;
    for (before, reads) in [(Duration::ZERO, 4), (slice / 2, 4)] {
        harness.capture.begin_read_pass();
        // One finished read of `before` first.
        harness.io.receipt_advance = before;
        harness
            .capture
            .validate_current_with(&mut harness.io, &receipt, &mut report)
            .expect("a finished read counts");
        harness.io.receipt_advance = Duration::ZERO;
        harness.io.late_receipt_reads = 100;
        let started = harness.io.now;
        for _ in 0..10 {
            assert_eq!(
                harness
                    .capture
                    .validate_current_with(&mut harness.io, &receipt, &mut report),
                Err(CurrentReceiptRefusal::Deadline)
            );
        }
        assert_eq!(100 - harness.io.late_receipt_reads, reads);
        assert_eq!(harness.io.now - started, slice * 4 - before);
        harness.io.late_receipt_reads = 0;
    }
}

/// The last look at the process is cut short, after the birth was made from
/// a proof of absence: everything it was made from is still there, and the
/// same birth can be made again.
#[test]
fn a_birth_from_an_absence_survives_a_cut_last_check() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    harness.ingest(quiet, &admitted);
    harness.io.local = 2;
    let negative = harness.absence();
    harness.io.local = 3;
    harness.push_create(1);
    let mut raw = harness.collect();
    let (mut report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut rows = NativeBirthRows { row, control };
    let candidate = report
        .take_current()
        .pop()
        .unwrap()
        .into_birth_candidate()
        .unwrap_or_else(|_| panic!("actual New candidate"));
    let mut offer = BirthOffer::new(candidate);
    offer.absence = Some(negative);
    for cut in [true, true, false] {
        let absence = offer.absence.take();
        assert!(absence.is_some(), "the proof of absence is kept");
        let witness = harness
            .capture
            .finish_birth(
                offer.take(),
                absence.as_ref(),
                &admitted,
                harness.fixture.binding_for_collected(harness.caller),
                harness.fixture.attachment(),
                &proof,
                &harness.adapter,
                &mut rows,
            )
            .unwrap();
        assert_eq!(witness.receipt().birth_cut(), 1, "born from the absence");
        harness.io.late_receipt_reads = usize::from(cut);
        let confirmed =
            harness
                .capture
                .confirm_birth(&mut harness.io, witness, &mut offer, absence);
        assert_eq!(
            confirmed.err(),
            cut.then_some(crate::attach::BirthObservationRefusal::TakeDeadline)
        );
    }
}

/// Round 13 ruling 1: the capture's three never-clearing latches
/// (stopped, spent authority, failed coverage) are final take
/// refusals, each with its own variant, so delivery falls back at
/// once instead of retrying them as contention. Stop outranks the
/// others; a clean capture still takes (control).
/// The production absence acquisition runs its final-latch preflight
/// before any session drain, cut or proof read: a later fallible read
/// must never mask Stopped/AuthorityExhausted/CoverageFailed as
/// `StreamCut` or `CurrentPartition`. The port takes a live `Session`
/// (privileged), so this pins its body order like the drain-linkage
/// contract does; the latch table below pins the gate's outcomes.
#[test]
fn production_absence_acquisition_preflights_final_latches_first() {
    let source = crate::test_support::split_sources::read("src/semantic_capture.rs");
    let start = source
        .find("pub(crate) fn acquire_absence_birth(")
        .expect("production acquisition present");
    let end = source[start..]
        .find("fn absence_acquire_gate(")
        .expect("the gate follows the acquisition");
    let body = &source[start..start + end];
    let gate = body
        .find("self.absence_acquire_gate()?;")
        .expect("the acquisition calls its preflight");
    let first_session = body
        .find("session.")
        .expect("the acquisition reads its session");
    let commit = body
        .find("self.commit_absence_with(")
        .expect("the acquisition commits");
    assert!(
        gate < first_session && gate < commit,
        "the latch preflight precedes every session read and the commit"
    );
    assert_eq!(
        body.matches("self.absence_acquire_gate()?;").count(),
        1,
        "the acquisition carries exactly one latch preflight"
    );
    // Every fallible mapping in the acquisition body runs after the
    // preflight, so no drain, cut or proof failure can mask a final
    // latch refusal as retryable contention.
    for marker in [
        "Refusal::StreamCut",
        "Refusal::CurrentPartition",
        "Refusal::AttachmentMismatch",
    ] {
        for (at, _) in body.match_indices(marker) {
            assert!(
                gate < at,
                "the latch preflight precedes every {marker} mapping"
            );
        }
    }
    let gate_body = &source[start + end..];
    let gate_end = gate_body.find("\n    }\n").expect("gate body ends");
    assert!(
        gate_body[..gate_end].contains("self.capture_ended_refusal()?;"),
        "the preflight checks the three final latches"
    );
}

/// The live birth path validates the candidate (final latches first)
/// before any native row read, revalidates after the rows, and only
/// then checks the scan deadline; the production recheck twin keeps
/// the same order. The behavioural latch tests run against the
/// substituted-I/O twin, so this pins the production order against
/// drift. Both production ports take a live `Session` (privileged).
#[test]
fn production_consume_birth_validates_before_row_reads() {
    let source = crate::test_support::split_sources::read("src/semantic_capture.rs");
    for (name, end_marker, validator) in [
        (
            "pub(crate) fn consume_birth(",
            "pub(crate) fn validate_current(",
            "validate_birth_even_if_ended(",
        ),
        (
            "    fn live_evidence(",
            "fn fresh_evidence_with(",
            "revalidate_for_take(",
        ),
    ] {
        let start = source
            .find(name)
            .unwrap_or_else(|| panic!("{name} present"));
        let end = source[start..]
            .find(end_marker)
            .expect("the next item follows the production port");
        let body = &source[start..start + end];
        let validates: Vec<_> = body.match_indices(validator).collect();
        assert_eq!(
            validates.len(),
            2,
            "{name} validates before and after the row reads"
        );
        let rows = body
            .find("LiveBirthRows")
            .expect("the production port reads rows");
        assert!(
            validates[0].0 < rows,
            "{name} validates before any row read"
        );
        assert!(
            rows < validates[1].0,
            "{name} revalidates after the row reads"
        );
        assert_eq!(
            body.matches("LiveBirthRows").count(),
            1,
            "{name} reads rows once"
        );
    }
}

#[test]
fn joint_birth_witness_capture_latches_refuse_finally() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let closure = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], closure);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut outcomes = Vec::new();
    for (stopped, exhausted, image_failed) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
        (true, true, true),
        (false, true, true),
    ] {
        harness.capture.stop.stopped = stopped;
        harness.capture.positions.exhausted = exhausted;
        harness.capture.coverage.image_failed = image_failed;
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        let gate = harness.capture.absence_acquire_gate();
        outcomes.push(((stopped, exhausted, image_failed), taken, gate));
    }
    harness.capture.stop.stopped = false;
    harness.capture.positions.exhausted = false;
    harness.capture.coverage.image_failed = false;
    assert_eq!(
        outcomes,
        vec![
            ((false, false, false), Ok(()), Ok(())),
            (
                (true, false, false),
                Err(Refusal::Stopped),
                Err(Refusal::Stopped)
            ),
            (
                (false, true, false),
                Err(Refusal::AuthorityExhausted),
                Err(Refusal::AuthorityExhausted)
            ),
            (
                (false, false, true),
                Err(Refusal::CoverageFailed),
                Err(Refusal::CoverageFailed)
            ),
            (
                (true, true, true),
                Err(Refusal::Stopped),
                Err(Refusal::Stopped)
            ),
            (
                (false, true, true),
                Err(Refusal::AuthorityExhausted),
                Err(Refusal::AuthorityExhausted)
            ),
        ],
        "each latch names its own final refusal; stop outranks the rest"
    );
    for refusal in [
        Refusal::Stopped,
        Refusal::AuthorityExhausted,
        Refusal::CoverageFailed,
    ] {
        assert!(refusal.capture_ended(), "{refusal:?} is a capture end");
    }
    assert!(
        !Refusal::CurrentPartition.capture_ended(),
        "contention is never a capture end"
    );
    assert!(!Refusal::RetainedWitnessMismatch.capture_ended());
}

/// The absence gate refuses a busy H0 owner (an awaited record or a
/// queued scan job) as contention, but the three final latches
/// outrank busyness: an ended capture refuses finally even with
/// queued work, and an idle healthy capture admits.
#[test]
fn joint_birth_absence_gate_busy_refuses_current_partition() {
    use crate::attach::BirthObservationRefusal as Refusal;
    let mut harness = JointBirthHarness::new();
    let mut outcomes = Vec::new();
    // busy: 0 = idle, 1 = a queued scan job, 2 = an awaited record.
    for (busy, stopped, exhausted, image_failed) in [
        (0, false, false, false),
        (1, false, false, false),
        (2, false, false, false),
        (1, true, false, false),
        (2, true, false, false),
        (1, false, true, false),
        (2, false, true, false),
        (1, false, false, true),
        (2, false, false, true),
        (1, true, true, true),
    ] {
        harness.capture.stop.stopped = stopped;
        harness.capture.positions.exhausted = exhausted;
        harness.capture.coverage.image_failed = image_failed;
        harness.capture.work.jobs.clear();
        harness.capture.work.awaiting.clear();
        // The gate only tests emptiness, never the queued content.
        if busy == 1 {
            harness.capture.work.jobs.push_back(ScanJob {
                image: harness.io.current_image,
                endpoint: Endpoint {
                    object: PinnedObjectId(0),
                    file_slot: 0,
                    offset: 0,
                },
                slot: 0,
                pin: harness.io.pin.clone(),
                deadline: harness.io.now,
                birth_cut: None,
            });
        }
        if busy == 2 {
            harness.io.call(1, 0);
            let record = harness.io.records.pop_front().expect("scripted record");
            harness.capture.work.awaiting.insert(
                7,
                Awaiting {
                    record,
                    endpoint: None,
                    collected_origin: None,
                },
            );
        }
        outcomes.push((
            (busy, stopped, exhausted, image_failed),
            harness.capture.absence_acquire_gate().map(|_| ()),
        ));
    }
    assert_eq!(
        outcomes,
        vec![
            ((0, false, false, false), Ok(())),
            ((1, false, false, false), Err(Refusal::CurrentPartition)),
            ((2, false, false, false), Err(Refusal::CurrentPartition)),
            ((1, true, false, false), Err(Refusal::Stopped)),
            ((2, true, false, false), Err(Refusal::Stopped)),
            ((1, false, true, false), Err(Refusal::AuthorityExhausted)),
            ((2, false, true, false), Err(Refusal::AuthorityExhausted)),
            ((1, false, false, true), Err(Refusal::CoverageFailed)),
            ((2, false, false, true), Err(Refusal::CoverageFailed)),
            ((1, true, true, true), Err(Refusal::Stopped)),
        ],
        "busyness contends; an ended capture refuses finally even when busy"
    );
}

/// An attach observation reads a missing marker row as the unmarked word.
/// A lookup that failed says nothing about the row, so it refuses.
#[test]
fn attach_observed_birth_takes_a_missing_marker_row_and_refuses_an_unreadable_one() {
    use crate::semantics_objects::journal::tests::NativePublisher;
    struct NoMarkerRow {
        error: crate::attach::BirthRowError,
        control: p11scope_ebpf_common::JournalAdmissionControl,
    }
    impl crate::attach::BirthRowReader for NoMarkerRow {
        fn read_marker_row(
            &mut self,
        ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
            Err(self.error)
        }
        fn read_admission_control(
            &mut self,
        ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError>
        {
            Ok(self.control)
        }
    }
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (_, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let observe = |error| {
        crate::attach::observe_retained_birth(
            &mut NoMarkerRow { error, control },
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::AttachObserved,
        )
        .map(|_| ())
    };
    assert!(observe(crate::attach::BirthRowError::Absent).is_ok());
    assert_eq!(
        observe(crate::attach::BirthRowError::Unreadable).unwrap_err(),
        crate::attach::BirthObservationRefusal::RowUnreadable
    );
    assert_eq!(
        observe(crate::attach::BirthRowError::Short).unwrap_err(),
        crate::attach::BirthObservationRefusal::RowUnreadable
    );
}
