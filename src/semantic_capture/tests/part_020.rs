
#[test]
fn joint_void_break_ingest_counts_ingest_side_break() {
    // Failure twin: ingesting a quantum collected without cuts
    // (no birth cut, non-contiguous) breaks the stream through the ingest
    // arm (joint_driver.rs RawJointQuantum::ingest) and counts exactly one
    // ingest-side break, leaving the dispose counter at zero.
    use crate::semantics_objects::journal::SessionDrainGrant;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;

    let mut harness = JointBirthHarness::new();
    let before = harness.adapter.joint_void_diagnosis();
    assert_eq!(
        (before.break_dispose, before.break_ingest),
        (0, 0),
        "a fresh adapter counts no breaks"
    );
    harness.push_create(1);
    let mut raw = RawJointQuantum::collect_with_adapter(
        &mut harness.drain,
        &harness.rows,
        4_096,
        &BirthFault,
        &harness.producers,
        |bytes| harness.pool.reserve(bytes),
        &mut harness.adapter,
    )
    .expect("unbounded collection without cuts");
    let (_, admitted) = harness.route(&mut raw);
    harness.adapter.bind_admitted_key(&admitted).unwrap();
    let grant = SessionDrainGrant::observe(&harness.producers, &admitted).unwrap();
    harness.adapter.bind_session_drain(&grant).unwrap();
    let _ = raw
        .ingest(&mut harness.adapter, &harness.producers, &grant)
        .unwrap_or_else(|(_, reason)| panic!("actual raw ingest: {reason:?}"));
    assert!(
        harness.adapter.stream_broken_for_test(),
        "the cut-less ingest breaks the stream"
    );
    let after = harness.adapter.joint_void_diagnosis();
    assert_eq!(after.break_ingest, 1, "the ingest arm counts its own break");
    assert_eq!(
        after.break_dispose, 0,
        "an ingest-side break never counts as dispose"
    );
}

#[test]
fn joint_void_break_ingest_ignores_clean_bounded_ingest() {
    // Healthy twin: ingesting a clean bounded quantum (cuts, resolved
    // birth, no failure) breaks nothing and counts nothing on either side.
    let mut harness = JointBirthHarness::new();
    harness.push_create(1);
    let mut raw = harness.collect();
    let (_, admitted) = harness.route(&mut raw);
    let _ = harness.ingest(raw, &admitted);
    assert!(
        !harness.adapter.stream_broken_for_test(),
        "a clean bounded ingest breaks nothing"
    );
    let after = harness.adapter.joint_void_diagnosis();
    assert_eq!(
        (after.break_dispose, after.break_ingest),
        (0, 0),
        "a clean ingest counts no breaks"
    );
}

#[test]
fn evicted_zero_stamp_call_routes_unstamped_not_nofile() {
    // An evicted call carries a zeroed entry stamp (its INSTANCE_START
    // entry was gone on the return path): it has no file slot to check
    // against the endpoint, so it must reach the router (Unstamped)
    // instead of the endpoint-mismatch arm (NoFile).
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_Sign", 0, 0);
    let record = io.records.back_mut().unwrap();
    record.base.continuity.entry_stamp.flags = 0;
    record.base.continuity.entry_stamp.file_slot_plus1 = 0;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.collected_calls, 1);
    assert_eq!(report.calls().count(), 1);
    let call = report.calls().next().unwrap();
    assert_eq!(call.route(), Route::Unknown(UnknownReason::Unstamped));
    assert!(capture.work.awaiting.is_empty());
}

#[test]
fn stamped_wrong_slot_call_still_routes_nofile() {
    // Stamped control: a VALID stamp for the wrong file slot still takes
    // the endpoint-mismatch arm (NoFile), never the router.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_Sign", 0, 0);
    let record = io.records.back_mut().unwrap();
    record.base.continuity.entry_stamp.file_slot_plus1 = 2;
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.collected_calls, 1);
    assert_eq!(report.calls().count(), 1);
    let call = report.calls().next().unwrap();
    assert_eq!(call.route(), Route::Unknown(UnknownReason::NoFile));
    assert!(capture.work.awaiting.is_empty());
}

#[test]
fn stamped_matching_slot_calls_join() {
    // Positive control: correctly stamped calls on an owned endpoint join.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    assert!(
        report
            .calls()
            .all(|call| matches!(call.route(), Route::Joined(_)))
    );
}

#[test]
fn coverage_cause_names_discovery_transport_latch() {
    use crate::events::DiscoveryItem;
    for status in [CollectionStatus::ReadError, CollectionStatus::Malformed] {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        assert!(capture.coverage_failure_cause().is_none());
        let mut served = 0;
        capture.service_live_discovery_with(|| {
            served += 1;
            if served == 1 {
                match status {
                    CollectionStatus::ReadError => {
                        Err(anyhow::anyhow!("scripted DISCOVERY transport error"))
                    }
                    CollectionStatus::Malformed => Ok(Some(DiscoveryItem::Malformed)),
                    CollectionStatus::Complete => unreachable!("posed failure only"),
                }
            } else {
                Ok(None)
            }
        });
        let mut report = TickReport::default();
        let before = now_ns();
        assert!(
            !capture.audit(&mut io, &mut report),
            "{status:?}: audit refuses"
        );
        let after = now_ns();
        assert!(capture.coverage.image_failed, "{status:?}: the latch sets");
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::DiscoveryTransport { status },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the audit window"
        );
    }
}

#[test]
fn coverage_cause_names_health_read_latch() {
    for error in [
        HealthReadError::Continuity(ImageQueryRefusal::Coverage),
        HealthReadError::FaultCell(MapCellError {
            errno: Some(libc::EIO),
        }),
        HealthReadError::StickyCell(MapCellError { errno: None }),
    ] {
        let mut io = ScriptIo::new(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.semantic_call("C_SignInit", 0, 0);
        io.health.extend([Ok(io.last_health), Err(error.clone())]);
        let before = now_ns();
        let failed = capture.tick_with(&mut io).unwrap();
        let after = now_ns();
        assert_eq!(
            failed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{error:?}: the tick sheds coverage-fault"
        );
        assert!(capture.coverage.image_failed, "{error:?}: the latch sets");
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::HealthRead { error },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the tick window"
        );
    }
}

#[test]
fn coverage_cause_names_receipt_read_latch() {
    let mut io = ScriptIo::new(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let mut report = capture.tick_with(&mut io).unwrap();
    assert_eq!(report.calls().count(), 2);
    let receipt = report.current.pop().expect("accepted original receipt");
    assert!(capture.coverage_failure_cause().is_none());
    io.receipt_refusal = Some(CurrentReceiptRefusal::Audit);
    io.health.extend([Ok(io.last_health), Ok(io.last_health)]);
    let before = now_ns();
    assert_eq!(
        capture.validate_current_with(&mut io, &receipt, &mut report),
        Err(CurrentReceiptRefusal::Audit)
    );
    let after = now_ns();
    assert!(capture.coverage.image_failed, "a failed receipt read latches");
    let cause = capture
        .coverage_failure_cause()
        .expect("the latch records its cause");
    assert_eq!(
        cause.trigger,
        CoverageFailureTrigger::ReceiptRead {
            refusal: CurrentReceiptRefusal::Audit
        },
        "exact typed trigger"
    );
    assert!(
        (before..=after).contains(&cause.at_ns),
        "latch time inside the validation window"
    );
    // A later receipt under the stale latch refuses with the same
    // first cause: the row names the latch in force, not the retry.
    io.receipt_refusal = Some(CurrentReceiptRefusal::Audit);
    io.health.extend([Ok(io.last_health), Ok(io.last_health)]);
    assert_eq!(
        capture.validate_current_with(&mut io, &receipt, &mut report),
        Err(CurrentReceiptRefusal::Audit)
    );
    assert_eq!(
        capture.coverage_failure_cause().as_ref(),
        Some(&cause),
        "the first cause wins across validations"
    );
}

#[test]
fn coverage_cause_names_collected_quantum_latch() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::FaultReadError;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::ops::Deref;
    struct QueueRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for QueueRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
    }
    struct SaturatedRecords {
        queue: VecDeque<Vec<u8>>,
    }
    impl RecordSource for SaturatedRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            self.queue.pop_front()
        }
        fn discarded(&self) -> u64 {
            u64::MAX
        }
    }
    struct SteadyFault;
    impl crate::semantics_objects::journal::FaultEpoch for SteadyFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            Ok(0)
        }
    }
    struct FailingFault {
        reads: Cell<u32>,
        error: FaultReadError,
    }
    impl crate::semantics_objects::journal::FaultEpoch for FailingFault {
        fn fault_epoch(&self) -> Result<u64, FaultReadError> {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            if reads == 0 { Ok(0) } else { Err(self.error) }
        }
    }
    // (fault_error, counter_error): one case per unprovable audit shape.
    for (fault_error, counter_error) in [
        (Some(FaultReadError::Unreadable), false),
        (Some(FaultReadError::Saturated), false),
        (None, true),
        (Some(FaultReadError::Saturated), true),
    ] {
        let mut io = ScriptIo::small(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.semantic_call("C_SignInit", 0, 0);
        io.semantic_call("C_Sign", 0, 0);
        let (mut primed, _, _) = retained_joint_quantum(&mut io);
        let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
        assert_eq!(joined.calls().count(), 2);
        io.semantic_call("C_Sign", 0, 0);
        let records: Vec<_> = io
            .records
            .drain(..)
            .map(|record| record_bytes(&record.base))
            .collect();
        let events = EventsDomain::test_standin(0xef01);
        let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
        let pool = SemanticResourcePool::default();
        let mut failed = if counter_error {
            let fault = match fault_error {
                Some(error) => FailingFault {
                    reads: Cell::new(0),
                    error,
                },
                None => FailingFault {
                    reads: Cell::new(0),
                    error: FaultReadError::Unreadable,
                },
            };
            // Counter-only case reads a steady fault cell; the mixed
            // case fails the fault cell too.
            if fault_error.is_none() {
                let mut drain = EventDrain::over_domain(
                    SaturatedRecords {
                        queue: records.into(),
                    },
                    events,
                );
                RawJointQuantum::collect(
                    &mut drain,
                    &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
                    4_096,
                    &SteadyFault,
                    &producers,
                    |bytes| pool.reserve(bytes),
                )
                .unwrap()
            } else {
                let mut drain = EventDrain::over_domain(
                    SaturatedRecords {
                        queue: records.into(),
                    },
                    events,
                );
                RawJointQuantum::collect(
                    &mut drain,
                    &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
                    4_096,
                    &fault,
                    &producers,
                    |bytes| pool.reserve(bytes),
                )
                .unwrap()
            }
        } else {
            let fault = FailingFault {
                reads: Cell::new(0),
                error: fault_error.expect("fault-error case"),
            };
            let mut drain = EventDrain::over_domain(
                QueueRecords {
                    queue: records.into(),
                },
                events,
            );
            RawJointQuantum::collect(
                &mut drain,
                &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
                4_096,
                &fault,
                &producers,
                |bytes| pool.reserve(bytes),
            )
            .unwrap()
        };
        let before = now_ns();
        let shed = capture.tick_collected_with(&mut io, &mut failed).unwrap();
        let after = now_ns();
        assert_eq!(shed.calls().count(), 1);
        assert_eq!(
            shed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{fault_error:?}/{counter_error}: the quantum sheds coverage-fault"
        );
        assert!(
            capture.coverage.image_failed,
            "{fault_error:?}/{counter_error}: the latch sets"
        );
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::CollectedQuantum {
                fault_error,
                counter_error
            },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the tick window"
        );
    }
}

#[test]
fn coverage_cause_names_legacy_drain_latch() {
    for status in [CollectionStatus::ReadError, CollectionStatus::Malformed] {
        let mut io = ScriptIo::small(NativeDomainId::mint());
        let mut capture = capture(&io);
        io.semantic_call("C_Sign", 0, 0);
        io.collection_status = status;
        let before = now_ns();
        let failed = capture.tick_with(&mut io).unwrap();
        let after = now_ns();
        assert_eq!(
            failed.calls().next().unwrap().route(),
            Route::Unknown(UnknownReason::CoverageFault),
            "{status:?}: the drain sheds coverage-fault"
        );
        assert!(capture.coverage.image_failed, "{status:?}: the latch sets");
        let cause = capture
            .coverage_failure_cause()
            .expect("the latch records its cause");
        assert_eq!(
            cause.trigger,
            CoverageFailureTrigger::LegacyDrain {
                status,
                over_limit: false
            },
            "exact typed trigger"
        );
        assert!(
            (before..=after).contains(&cause.at_ns),
            "latch time inside the tick window"
        );
    }
    // An over-limit legacy batch latches with a Complete status: the
    // record names the bound, not a transport error.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let limits = TickLimits {
        records: 2,
        ..TickLimits::default()
    };
    let mut capture = SemanticCapture::in_domain(io.domain, limits).unwrap();
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    io.over_deliver = 1;
    let failed = capture.tick_with(&mut io).unwrap();
    assert_eq!(failed.calls().count(), 2);
    assert!(capture.coverage.image_failed, "an over-limit drain latches");
    let cause = capture
        .coverage_failure_cause()
        .expect("the latch records its cause");
    assert_eq!(
        cause.trigger,
        CoverageFailureTrigger::LegacyDrain {
            status: CollectionStatus::Complete,
            over_limit: true
        },
        "exact typed trigger"
    );
}

#[test]
fn coverage_cause_first_latch_wins_and_absent_without_latch() {
    use crate::events::{EventDrain, EventsDomain, RecordSource, record_bytes};
    use crate::semantics_edge::resources::SemanticResourcePool;
    use crate::semantics_objects::journal::joint_driver::RawJointQuantum;
    use std::collections::VecDeque;
    use std::ops::Deref;
    /// One lost reservation behind genuine records: a bounded loss,
    /// so the quantum fails scoped, never permanent.
    struct DiscardingRecords {
        queue: VecDeque<Vec<u8>>,
        discarded: u64,
    }
    impl RecordSource for DiscardingRecords {
        fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
            if let Some(record) = self.queue.pop_front() {
                return Some(record);
            }
            self.discarded = 1;
            None
        }
        fn discarded(&self) -> u64 {
            self.discarded
        }
    }
    struct Fault;
    impl crate::semantics_objects::journal::FaultEpoch for Fault {
        fn fault_epoch(&self) -> Result<u64, crate::semantics_objects::journal::FaultReadError> {
            Ok(0)
        }
    }
    // A healthy tick records no cause.
    let mut io = ScriptIo::small(NativeDomainId::mint());
    let mut capture = capture(&io);
    io.semantic_call("C_SignInit", 0, 0);
    io.semantic_call("C_Sign", 0, 0);
    let (mut primed, _, _) = retained_joint_quantum(&mut io);
    let joined = capture.tick_collected_with(&mut io, &mut primed).unwrap();
    assert_eq!(joined.calls().count(), 2);
    assert!(capture.coverage_failure_cause().is_none());
    // The scoped quantum twin sheds without latching and without a cause.
    io.semantic_call("C_Sign", 0, 0);
    let records: Vec<_> = io
        .records
        .drain(..)
        .map(|record| record_bytes(&record.base))
        .collect();
    let events = EventsDomain::test_standin(0xef01);
    let producers = crate::attach::SessionDrainProducers::test_pair(io.domain, events.clone());
    let mut drain = EventDrain::over_domain(
        DiscardingRecords {
            queue: records.into(),
            discarded: 0,
        },
        events,
    );
    let pool = SemanticResourcePool::default();
    let mut bounded = RawJointQuantum::collect(
        &mut drain,
        &p11scope_ebpf_common::object_wire::publish_object_descriptors(),
        4_096,
        &Fault,
        &producers,
        |bytes| pool.reserve(bytes),
    )
    .unwrap();
    let shed = capture.tick_collected_with(&mut io, &mut bounded).unwrap();
    assert_eq!(
        shed.calls().next().unwrap().route(),
        Route::Unknown(UnknownReason::CoverageFault),
        "the bounded quantum sheds its own tick"
    );
    assert!(!capture.coverage.image_failed, "a bounded loss never latches");
    assert!(
        capture.coverage_failure_cause().is_none(),
        "the scoped twin records no cause"
    );
    assert_eq!(io.raises, 0, "a bounded loss raises nothing");
    // A later permanent latch records its own cause once ...
    io.health
        .push_back(Err(HealthReadError::FaultCell(MapCellError {
            errno: Some(libc::EIO),
        })));
    let mut report = TickReport::default();
    assert!(!capture.audit(&mut io, &mut report));
    let first = capture
        .coverage_failure_cause()
        .expect("the latch records its cause");
    assert_eq!(io.raises, 1, "the first latch raises once");
    // ... and a second trigger neither replaces it nor raises again.
    let mut served = 0;
    capture.service_live_discovery_with(|| {
        served += 1;
        if served == 1 {
            Err(anyhow::anyhow!("scripted DISCOVERY transport error"))
        } else {
            Ok(None)
        }
    });
    assert!(!capture.audit(&mut io, &mut report));
    assert_eq!(
        capture.coverage_failure_cause().as_ref(),
        Some(&first),
        "the first cause wins"
    );
    assert_eq!(io.raises, 1, "a stale latch raises nothing new");
}

#[test]
fn coverage_cause_rendering_is_exact() {
    let at_ns = 1_234_567_890;
    let cases: Vec<(CoverageFailureCause, &str)> = vec![
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::DiscoveryTransport {
                    status: CollectionStatus::ReadError,
                },
                at_ns,
            },
            "discovery-transport status=read-error at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::DiscoveryTransport {
                    status: CollectionStatus::Malformed,
                },
                at_ns,
            },
            "discovery-transport status=malformed at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::Continuity(ImageQueryRefusal::Coverage),
                },
                at_ns,
            },
            "health-read read=continuity kind=coverage at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::FaultCell(MapCellError {
                        errno: Some(libc::EIO),
                    }),
                },
                at_ns,
            },
            "health-read read=fault-cell errno=5 at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::HealthRead {
                    error: HealthReadError::StickyCell(MapCellError { errno: None }),
                },
                at_ns,
            },
            "health-read read=sticky-cell errno=unknown at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::ReceiptRead {
                    refusal: CurrentReceiptRefusal::Audit,
                },
                at_ns,
            },
            "receipt-read refusal=audit at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::CollectedQuantum {
                    fault_error: Some(
                        crate::semantics_objects::journal::FaultReadError::Unreadable,
                    ),
                    counter_error: false,
                },
                at_ns,
            },
            "collected-quantum fault-error=unreadable counter-error=false at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::CollectedQuantum {
                    fault_error: Some(crate::semantics_objects::journal::FaultReadError::Saturated),
                    counter_error: true,
                },
                at_ns,
            },
            "collected-quantum fault-error=saturated counter-error=true at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::CollectedQuantum {
                    fault_error: None,
                    counter_error: true,
                },
                at_ns,
            },
            "collected-quantum fault-error=none counter-error=true at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::LegacyDrain {
                    status: CollectionStatus::ReadError,
                    over_limit: false,
                },
                at_ns,
            },
            "legacy-drain status=read-error over-limit=false at=1234567890",
        ),
        (
            CoverageFailureCause {
                trigger: CoverageFailureTrigger::LegacyDrain {
                    status: CollectionStatus::Complete,
                    over_limit: true,
                },
                at_ns,
            },
            "legacy-drain status=complete over-limit=true at=1234567890",
        ),
    ];
    for (cause, expected) in cases {
        assert_eq!(cause.to_string(), expected, "{cause:?}");
    }
}

#[test]
fn map_cell_error_reads_errno_through_anyhow_context() {
    // The production map-cell read wraps the aya syscall failure in
    // anyhow context ("INSTANCE_GEN map"); the closed record keeps
    // only the errno, never the chain text.
    let syscall = aya::sys::SyscallError {
        call: "bpf_map_lookup_elem",
        io_error: std::io::Error::from_raw_os_error(libc::EIO),
    };
    let error = anyhow::Error::new(aya::maps::MapError::from(syscall)).context("INSTANCE_GEN map");
    assert_eq!(
        MapCellError::from_read_error(&error),
        MapCellError {
            errno: Some(libc::EIO),
        },
        "the errno survives the map context"
    );
    let rendered = CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::FaultCell(MapCellError::from_read_error(&error)),
        },
        at_ns: 7,
    }
    .to_string();
    assert_eq!(
        rendered, "health-read read=fault-cell errno=5 at=7",
        "the rendering carries the fixed label plus errno only"
    );
    assert!(
        !rendered.contains("INSTANCE_GEN") && !rendered.contains("lookup"),
        "no chain text reaches the rendering: {rendered}"
    );
}

#[test]
fn map_cell_error_without_errno_is_unknown() {
    // A missing map (context only) or a type mismatch carries no
    // syscall errno; the closed record says so explicitly.
    for error in [
        anyhow::anyhow!("INSTANCE_GEN map"),
        anyhow::Error::new(aya::maps::MapError::InvalidValueSize {
            size: 3,
            expected: 8,
        }),
    ] {
        assert_eq!(
            MapCellError::from_read_error(&error),
            MapCellError { errno: None },
            "no errno in the chain: {error:#}"
        );
    }
    let rendered = CoverageFailureCause {
        trigger: CoverageFailureTrigger::HealthRead {
            error: HealthReadError::StickyCell(MapCellError { errno: None }),
        },
        at_ns: 7,
    }
    .to_string();
    assert_eq!(
        rendered, "health-read read=sticky-cell errno=unknown at=7",
        "a missing errno renders explicitly"
    );
}

#[test]
fn coverage_cause_continuity_labels_match_scan_refusal_vocabulary() {
    // The cause rendering mirrors SCAN_REFUSAL_LABELS without depending
    // on the presentation layer; the shared vocabulary must not drift.
    for refusal in [
        ImageQueryRefusal::Policy,
        ImageQueryRefusal::Coverage,
        ImageQueryRefusal::Custody,
        ImageQueryRefusal::Deadline,
        ImageQueryRefusal::Capacity,
        ImageQueryRefusal::Exhausted,
        ImageQueryRefusal::Stream,
        ImageQueryRefusal::Unknown,
        ImageQueryRefusal::Unstable,
        ImageQueryRefusal::Empty,
        ImageQueryRefusal::Fence,
        ImageQueryRefusal::Present,
    ] {
        assert_eq!(
            image_query_refusal_label(refusal),
            crate::inventory_semantics::image_query_refusal_label(refusal),
            "{refusal:?}"
        );
    }
}

/// Substituted lane I/O posing a latched (or healthy) capture for the
/// stop and row twins: the posed cause and the posed receipt refusal.
struct LatchedCauseOwner {
    cause: Option<CoverageFailureCause>,
    refusal: Option<CurrentReceiptRefusal>,
}

impl crate::inventory_semantics::LaneTestIo for LatchedCauseOwner {
    fn coverage_failure_cause(&self) -> Option<CoverageFailureCause> {
        self.cause.clone()
    }

    fn validate_current(
        &mut self,
        _receipt: &CurrentPartitionReceipt,
        _report: &mut TickReport,
    ) -> Result<(), CurrentReceiptRefusal> {
        match self.refusal {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    fn tick(
        &mut self,
        _domain: NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
    }

    fn refresh(
        &mut self,
        _pin: Arc<PidPin>,
        _slot: u32,
    ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), crate::inventory_semantics::SemanticRefusal>
    {
        Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(&mut self, domain: NativeDomainId) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        None
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome {
            records: 0,
            post_q: false,
            backlog: false,
            failed: false,
        }
    }
}
