
/// The birth validation checks the three final latches before any
/// fallible read: a refused attachment read, a refused receipt read
/// or a failed health read must not mask
/// Stopped/AuthorityExhausted/CoverageFailed as contention. Every
/// native row read and every attachment read is a proof-side
/// operation, so a latch refusal performs none while a healthy take
/// reads both rows; on a healthy capture the original fault surfaces.
#[test]
fn joint_birth_validate_checks_final_latches_before_fallible_reads() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use std::cell::Cell;
    struct CountedRows<'a> {
        inner: &'a mut NativeBirthRows,
        reads: &'a Cell<usize>,
        fail_control: bool,
    }
    impl crate::attach::BirthRowReader for CountedRows<'_> {
        fn read_marker_row(
            &mut self,
        ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
            self.reads.set(self.reads.get() + 1);
            crate::attach::BirthRowReader::read_marker_row(self.inner)
        }
        fn read_admission_control(
            &mut self,
        ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError>
        {
            self.reads.set(self.reads.get() + 1);
            if self.fail_control {
                return Err(crate::attach::BirthRowError::Unreadable);
            }
            crate::attach::BirthRowReader::read_admission_control(self.inner)
        }
    }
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
    let reads = Cell::new(0usize);
    let mut outcomes = Vec::new();
    // fault: 0 = healthy io, 1 = the receipt read is refused,
    // 2 = the health read fails, 3 = the attachment read is refused.
    // A refused attachment read counts its endpoint probe once; the
    // refused retained call never reaches its own endpoint lookup.
    for (stopped, exhausted, image_failed, fault) in [
        (true, false, false, 1),
        (false, true, false, 1),
        (false, false, true, 1),
        (true, false, false, 2),
        (false, true, false, 2),
        (false, false, true, 2),
        (true, false, false, 3),
        (false, true, false, 3),
        (false, false, true, 3),
        (false, false, false, 1),
        (false, false, false, 2),
        (false, false, false, 3),
        (false, false, false, 0),
    ] {
        harness.capture.stop.stopped = stopped;
        harness.capture.positions.exhausted = exhausted;
        harness.capture.coverage.image_failed = image_failed;
        harness.io.receipt_refusal = None;
        harness.io.attachment_refusal = None;
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        match fault {
            1 => harness.io.receipt_refusal = Some(CurrentReceiptRefusal::Partition),
            2 => harness.io.health.push_back(Err(scripted_health_error())),
            3 => harness.io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment),
            _ => {}
        }
        reads.set(0);
        harness.io.endpoint_uses.set(0);
        harness.io.retained_uses.set(0);
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut CountedRows {
                    inner: &mut rows,
                    reads: &reads,
                    fail_control: false,
                },
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        outcomes.push((
            (stopped, exhausted, image_failed, fault),
            taken,
            reads.get(),
            harness.io.endpoint_uses.get(),
            harness.io.retained_uses.get(),
        ));
    }
    assert_eq!(
        outcomes,
        vec![
            ((true, false, false, 1), Err(Refusal::Stopped), 0, 0, 0),
            (
                (false, true, false, 1),
                Err(Refusal::AuthorityExhausted),
                0,
                0,
                0
            ),
            (
                (false, false, true, 1),
                Err(Refusal::CoverageFailed),
                0,
                0,
                0
            ),
            ((true, false, false, 2), Err(Refusal::Stopped), 0, 0, 0),
            (
                (false, true, false, 2),
                Err(Refusal::AuthorityExhausted),
                0,
                0,
                0
            ),
            (
                (false, false, true, 2),
                Err(Refusal::CoverageFailed),
                0,
                0,
                0
            ),
            ((true, false, false, 3), Err(Refusal::Stopped), 0, 0, 0),
            (
                (false, true, false, 3),
                Err(Refusal::AuthorityExhausted),
                0,
                0,
                0
            ),
            (
                (false, false, true, 3),
                Err(Refusal::CoverageFailed),
                0,
                0,
                0
            ),
            (
                (false, false, false, 1),
                Err(Refusal::CurrentPartition),
                0,
                2,
                1
            ),
            (
                (false, false, false, 2),
                Err(Refusal::CurrentPartition),
                0,
                0,
                0
            ),
            (
                (false, false, false, 3),
                Err(Refusal::AttachmentMismatch),
                0,
                1,
                1
            ),
            ((false, false, false, 0), Ok(()), 2, 6, 2),
        ],
        "a latch refusal precedes every fallible read and performs no proof-side operation"
    );
    // A healthy take with an unreadable control row surfaces the
    // original row error after reading both rows; only the first
    // validation's attachment reads happened.
    harness.capture.stop.stopped = false;
    harness.capture.positions.exhausted = false;
    harness.capture.coverage.image_failed = false;
    harness.io.receipt_refusal = None;
    harness.io.attachment_refusal = None;
    harness.io.health.clear();
    harness.io.last_health = Health {
        fault: 0,
        sticky: 0,
    };
    reads.set(0);
    harness.io.endpoint_uses.set(0);
    harness.io.retained_uses.set(0);
    let failed_rows = witness
        .fresh_evidence_with(
            &mut harness.io,
            &mut CountedRows {
                inner: &mut rows,
                reads: &reads,
                fail_control: true,
            },
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding(),
        )
        .map(|_| ());
    assert_eq!(
        (
            failed_rows,
            reads.get(),
            harness.io.endpoint_uses.get(),
            harness.io.retained_uses.get()
        ),
        (Err(Refusal::RowUnreadable), 2, 3, 1),
        "the original row error surfaces after both rows are read"
    );
}

/// The validation performs both health checks in each validation:
/// a scripted health failure refuses as contention. The scripted
/// queue pops once per check (first validation, recheck, second
/// validation), so the failure lands on the second validation's
/// first check: this pins the count of health checks per validation,
/// not the recheck's position; the steady queue is the control. The
/// receipt-drift test below pins the post-receipt recheck's position.
#[test]
fn joint_birth_recheck_after_reads_catches_health_drift() {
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
    for script in [
        [
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Err(scripted_health_error()),
        ],
        [
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
            Ok(Health {
                fault: 0,
                sticky: 0,
            }),
        ],
    ] {
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        harness.io.health.extend(script);
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        outcomes.push(taken);
    }
    assert_eq!(
        outcomes,
        vec![Err(Refusal::CurrentPartition), Ok(())],
        "a health drift after the reads refuses; steady health takes"
    );
}

/// The validation re-verifies capture health after the receipt read:
/// a drift introduced BY the receipt read itself refuses as
/// contention before any row is read. The drift lands after the
/// first check, so only the post-receipt recheck can catch it; the
/// empty health queue (every check reads `last_health`) keeps the
/// drift positional instead of count-based. The steady run is the
/// control.
#[test]
fn joint_birth_recheck_catches_receipt_read_health_drift() {
    use crate::attach::BirthObservationRefusal as Refusal;
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use std::cell::Cell;
    struct CountedRows<'a> {
        inner: &'a mut NativeBirthRows,
        reads: &'a Cell<usize>,
    }
    impl crate::attach::BirthRowReader for CountedRows<'_> {
        fn read_marker_row(
            &mut self,
        ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
            self.reads.set(self.reads.get() + 1);
            crate::attach::BirthRowReader::read_marker_row(self.inner)
        }
        fn read_admission_control(
            &mut self,
        ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError>
        {
            self.reads.set(self.reads.get() + 1);
            crate::attach::BirthRowReader::read_admission_control(self.inner)
        }
    }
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
    let reads = Cell::new(0usize);
    let mut outcomes = Vec::new();
    for drift in [
        Some(Health {
            fault: 1,
            sticky: 0,
        }),
        None,
    ] {
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        harness.io.receipt_health_drift = drift;
        reads.set(0);
        let taken = witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut CountedRows {
                    inner: &mut rows,
                    reads: &reads,
                },
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding(),
            )
            .map(|_| ());
        outcomes.push((taken, reads.get()));
    }
    assert_eq!(
        outcomes,
        vec![(Err(Refusal::CurrentPartition), 0), (Ok(()), 2)],
        "a drift during the receipt read refuses before any row read; steady health takes"
    );
}

/// The production commit with scripted fixtures, returning the
/// refusal instead of unwrapping: the same arguments
/// `JointBirthHarness::absence` commits.
fn try_commit_absence(
    harness: &mut JointBirthHarness,
) -> Result<CommittedAbsenceBirth, crate::attach::BirthObservationRefusal> {
    use crate::attach::image_query::acquire_test_absence;
    let (slot, endpoint) = harness.fixture.endpoint_for("C_GetSessionInfo");
    let proof = acquire_test_absence(
        harness.io.domain,
        harness.io.current_image,
        endpoint.file_slot,
        CompleteEpochs {
            local: u64::from(harness.io.local),
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        vec![scopekit_procfs::maps::MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 2 },
            inode: 1001,
            raw_path: None,
        }],
        harness.fixture.attachment().generation(),
        vec![harness.io.watched[0].object_key()],
        crate::discovery::instances::MappedFileIdentity {
            dev: 0x801,
            ino: 999,
        },
        |_, _| panic!("no watched-provider mapping"),
        harness.capture.router.fence(),
    )
    .expect("genuine provider-free acquisition before appearance");
    let before = harness.drain.consumption_cut().unwrap();
    let after = harness.drain.consumption_cut().unwrap();
    harness.capture.commit_absence_with(
        &mut harness.io,
        proof,
        before,
        after,
        harness.fixture.binding_for_collected(harness.caller),
        harness.fixture.attachment(),
        slot,
        &mut harness.adapter,
        &harness.producers,
    )
}

/// The absence commit checks the three final latches before any
/// attachment read: a refused attachment read or a failed health
/// read must not mask Stopped/AuthorityExhausted/CoverageFailed as
/// contention. A latch refusal performs no attachment read at all;
/// on a healthy capture the original fault surfaces, and the quiet
/// fixture commits.
#[test]
fn joint_birth_commit_checks_final_latches_before_attachment_reads() {
    use crate::attach::BirthObservationRefusal as Refusal;
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (quiet_report, admitted) = harness.route(&mut quiet);
    assert!(quiet_report.observations.contains(&ObserveOutcome::New));
    quiet
        .classify_ordinary(&admitted)
        .expect("only real canonical C_GetSessionInfo admission narrows history");
    harness.ingest(quiet, &admitted);
    harness.io.local = 2;
    let mut outcomes = Vec::new();
    // fault: 0 = healthy io, 1 = the attachment read is refused,
    // 2 = the health read fails.
    for (stopped, exhausted, image_failed, fault) in [
        (true, false, false, 0),
        (false, true, false, 0),
        (false, false, true, 0),
        (true, false, false, 1),
        (false, true, false, 1),
        (false, false, true, 1),
        (true, false, false, 2),
        (false, true, false, 2),
        (false, false, true, 2),
        (false, false, false, 0),
        (false, false, false, 1),
        (false, false, false, 2),
    ] {
        harness.capture.stop.stopped = stopped;
        harness.capture.positions.exhausted = exhausted;
        harness.capture.coverage.image_failed = image_failed;
        harness.io.attachment_refusal = None;
        harness.io.health.clear();
        harness.io.last_health = Health {
            fault: 0,
            sticky: 0,
        };
        match fault {
            1 => harness.io.attachment_refusal = Some(CurrentReceiptRefusal::Attachment),
            2 => harness.io.health.push_back(Err(scripted_health_error())),
            _ => {}
        }
        harness.io.endpoint_uses.set(0);
        harness.io.retained_uses.set(0);
        let taken = try_commit_absence(&mut harness).map(|_| ());
        outcomes.push((
            (stopped, exhausted, image_failed, fault),
            taken,
            harness.io.endpoint_uses.get(),
            harness.io.retained_uses.get(),
        ));
    }
    assert_eq!(
        outcomes,
        vec![
            ((true, false, false, 0), Err(Refusal::Stopped), 0, 0),
            (
                (false, true, false, 0),
                Err(Refusal::AuthorityExhausted),
                0,
                0
            ),
            ((false, false, true, 0), Err(Refusal::CoverageFailed), 0, 0),
            ((true, false, false, 1), Err(Refusal::Stopped), 0, 0),
            (
                (false, true, false, 1),
                Err(Refusal::AuthorityExhausted),
                0,
                0
            ),
            ((false, false, true, 1), Err(Refusal::CoverageFailed), 0, 0),
            ((true, false, false, 2), Err(Refusal::Stopped), 0, 0),
            (
                (false, true, false, 2),
                Err(Refusal::AuthorityExhausted),
                0,
                0
            ),
            ((false, false, true, 2), Err(Refusal::CoverageFailed), 0, 0),
            ((false, false, false, 0), Ok(()), 2, 1),
            (
                (false, false, false, 1),
                Err(Refusal::AttachmentMismatch),
                1,
                1
            ),
            (
                (false, false, false, 2),
                Err(Refusal::CurrentPartition),
                0,
                0
            ),
        ],
        "the commit refuses finally before any attachment read"
    );
}

#[test]
fn joint_birth_recheck_measures_the_window_on_the_test_clock() {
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
    // Plant the descheduling a parallel run inflicts: wall time passes
    // mid-recheck while every observed fact stays coherent. The test-only
    // recheck is bounded by the fixture clock, not the wall clock.
    struct StalledRows<'a>(&'a mut NativeBirthRows);
    impl crate::attach::BirthRowReader for StalledRows<'_> {
        fn read_marker_row(
            &mut self,
        ) -> Result<p11scope_ebpf_common::InstanceRecord, crate::attach::BirthRowError> {
            std::thread::sleep(Duration::from_millis(60));
            crate::attach::BirthRowReader::read_marker_row(self.0)
        }
        fn read_admission_control(
            &mut self,
        ) -> Result<p11scope_ebpf_common::JournalAdmissionControl, crate::attach::BirthRowError>
        {
            crate::attach::BirthRowReader::read_admission_control(self.0)
        }
    }
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut StalledRows(&mut rows),
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_ok(),
        "a descheduled-but-coherent recheck succeeds on the frozen test clock"
    );
}

#[test]
fn joint_birth_cut_cannot_bridge_busy_discard_or_malformed_movement() {
    use crate::events::{BoundedRecord, BoundedRecordSource, EventDrain, RecordSource};
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::cell::Cell;
    use std::rc::Rc;
    struct GapSource {
        queue: VecDeque<Vec<u8>>,
        cursor: usize,
        mode: Rc<Cell<u8>>,
        discarded: u64,
    }
    impl RecordSource for GapSource {
        fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                self.cursor += 8;
                return Some(record);
            }
            match self.mode.get() {
                1 => {
                    self.mode.set(0);
                    self.cursor += 8;
                    Some(vec![0])
                }
                2 => {
                    self.mode.set(0);
                    self.cursor += 8;
                    self.discarded += 1;
                    None
                }
                _ => None,
            }
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    impl BoundedRecordSource for GapSource {
        fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
            aya::maps::ring_buf::RingBufPositions {
                consumer: self.cursor,
                producer: self.cursor + 8 * (self.queue.len() + usize::from(self.mode.get() != 0)),
                capacity: 4096,
            }
        }
        fn consumer(&self) -> usize {
            self.cursor
        }
        fn bounded_record(
            &mut self,
            stop: usize,
        ) -> anyhow::Result<BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>> {
            if self.cursor == stop {
                return Ok(BoundedRecord::Reached);
            }
            let record = self.next_record().map(|record| record.to_vec());
            Ok(match record {
                Some(record) => BoundedRecord::Item(record),
                None if self.cursor == stop => BoundedRecord::Reached,
                None => BoundedRecord::Pending,
            })
        }
    }
    for mode in 1..=3 {
        let mut harness = JointBirthHarness::new();
        let events = harness.drain.consumption_cut().unwrap().events().clone();
        let switch = Rc::new(Cell::new(0));
        let ordinary = harness.ordinary(ImageIdentity::default(), 0, 0);

        let source = GapSource {
            queue: VecDeque::from([crate::events::record_bytes(&ordinary)]),
            cursor: 0,
            mode: switch.clone(),
            discarded: 0,
        };
        let mut drain = EventDrain::over_domain(source, events);
        let mut quiet = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &harness.rows,
            4_096,
            None,
            &BirthFault,
            &harness.producers,
            |bytes| harness.pool.reserve(bytes),
            &mut harness.adapter,
        )
        .unwrap();
        let (_, admitted) = harness.route(&mut quiet);
        quiet.classify_ordinary(&admitted).unwrap();
        harness.ingest(quiet, &admitted);
        let original = harness
            .adapter
            .resolve_birth_cut(&drain.consumption_cut().unwrap(), &harness.producers)
            .unwrap();
        switch.set(mode);
        let stop = (mode == 3).then_some(16);
        let mut raw = RawJointQuantum::collect_bounded_with_adapter(
            &mut drain,
            &harness.rows,
            4_096,
            stop.map(EventsStop::AtQ),
            &BirthFault,
            &harness.producers,
            |bytes| harness.pool.reserve(bytes),
            &mut harness.adapter,
        )
        .unwrap();
        let report = harness
            .capture
            .tick_collected_with(&mut harness.io, &mut raw)
            .unwrap();
        assert_eq!(report.calls().count(), 0);
        let (audit, _) = harness.ingest(raw, &admitted);
        assert!(audit.counter_error || audit.malformed_delta != 0 || audit.discarded_delta != 0);
        assert!(
            !harness.adapter.accepts_birth_cut(&original),
            "no clean prefix after mode {mode}"
        );
        switch.set(0);
        assert!(
            harness
                .adapter
                .resolve_birth_cut(&drain.consumption_cut().unwrap(), &harness.producers)
                .is_err(),
            "later healthy reads cannot heal the missing stream at mode {mode}"
        );
    }
}

#[test]
fn joint_birth_recheck_keeps_pending_original_for_actual_h0_publication() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (_, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) =
        publisher.publish_stamped(&["0", "0"], harness.fixture.attachment().generation());
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, None, &mut rows);
    let mut pending_record = harness.ordinary(ImageIdentity::default(), 0, 0);
    pending_record.event.image.task_cookie = 72;
    harness
        .drain
        .source_mut()
        .push_record(crate::events::record_bytes(&pending_record));
    harness.io.fail_cookie = Some(72);
    let mut pending_raw = harness.collect();
    let pending = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut pending_raw)
        .unwrap();
    let position = pending.awaiting_floor().expect("original pending position");
    assert_eq!(pending.calls().count(), 0);
    assert_eq!(harness.capture.work.awaiting.len(), 1);
    harness.io.last_health.fault = 1;
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err()
    );
    assert!(
        harness.capture.work.awaiting.contains_key(&position),
        "a birth read must not consume pending originals into a temporary report"
    );
    let mut resolved = harness
        .capture
        .tick_collected_with(&mut harness.io, &mut pending_raw)
        .unwrap();
    assert_eq!(
        resolved.calls().count(),
        1,
        "actual H0 publishes the original exactly once"
    );
    let call = resolved.calls().next().unwrap();
    assert_eq!(call.position(), Some(position));
    assert_eq!(
        crate::events::record_bytes(call.record()),
        crate::events::record_bytes(&pending_record)
    );
    assert!(
        resolved
            .take_outcomes()
            .iter()
            .any(TickOutcome::is_invalidation)
    );
    assert!(harness.capture.work.awaiting.is_empty());
}
