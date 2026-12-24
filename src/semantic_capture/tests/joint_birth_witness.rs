// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>


#[test]
fn joint_retained_exec_birth_map_pressure_refuses_and_below_cap_mints() {
    // 6.05 step 2 mint gate (map pressure): a latched admission row
    // refuses with LatchTripped and a spent cap refuses with
    // SpentExhausted; one permit below the cap still mints. The latch
    // trips natively (admit/exec mismatch admits nothing); the cap
    // spends 2^24 real admits.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    use p11scope_ebpf_common::journal_marker::MARKER_ADMIT_CAP;
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (row, control, wins) = publisher.publish_stamped(&["0", "1", "0", "1"], sealed);
    assert_eq!(wins, 0, "mismatch admits nothing");
    assert_eq!(control.failed, 1, "mismatch trips the latch natively");
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::LatchTripped)
    );
    let (row, control, wins) = publisher.publish_stamped(&["0", "16777216"], sealed);
    assert_eq!(wins, MARKER_ADMIT_CAP);
    assert_eq!((control.spent, control.failed), (MARKER_ADMIT_CAP, 0));
    let mut rows = NativeBirthRows { row, control };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::SpentExhausted)
    );
    let (row, control, wins) = publisher.publish_stamped(&["0", "16777215"], sealed);
    assert_eq!(wins, MARKER_ADMIT_CAP - 1);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("one permit below the cap mints");
}

#[test]
fn joint_retained_exec_birth_unread_identity_refuses_and_empty_map_infers_no_flag() {
    // 6.05 step 2 mint gate (unread identity) and negative twin: an
    // unreadable marker or control row refuses with RowUnreadable. The
    // ordinary empty-map case — a process that never mutated watched
    // state has no PROC_EPOCH row — infers no marker flag: it refuses
    // instead of minting a birth with a defaulted word.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (good_row, good_control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut rows = UnreadableSideRows {
        row: None,
        control: Some(good_control),
    };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::RowUnreadable),
        "the ordinary empty map infers no marker flag"
    );
    let mut rows = UnreadableSideRows {
        row: Some(good_row),
        control: None,
    };
    assert_eq!(
        crate::attach::observe_retained_birth(
            &mut rows,
            harness.fixture.binding(),
            harness.fixture.attachment(),
            &binding,
            BirthKind::ExecMarker,
        ),
        Err(crate::attach::BirthObservationRefusal::RowUnreadable),
        "an unreadable control row infers no admission"
    );
    let mut rows = NativeBirthRows {
        row: good_row,
        control: good_control,
    };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("readable rows mint");
}

#[test]
fn joint_retained_exec_birth_invalid_marker_shapes_refuse() {
    // 6.05 step 2 mint gate (failed exec): marker words the native
    // publisher never emits (low bits 11, low bits 00 with high bits
    // set) refuse with MarkerNotReady. Step 1(c) covers unpublished,
    // DIRTY and READY-naming-another-exec; these are the corrupt shapes.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (mut row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    for word in [3u64, 4, 7, u64::MAX] {
        row.journal_bootstrap = word;
        let mut rows = NativeBirthRows { row, control };
        assert_eq!(
            crate::attach::observe_retained_birth(
                &mut rows,
                harness.fixture.binding(),
                harness.fixture.attachment(),
                &binding,
                BirthKind::ExecMarker,
            ),
            Err(crate::attach::BirthObservationRefusal::MarkerNotReady),
            "corrupt word {word:#x} cannot mint"
        );
    }
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut rows = NativeBirthRows { row, control };
    crate::attach::observe_retained_birth(
        &mut rows,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("the uncorrupted row mints");
}

#[test]
fn joint_retained_exec_marker_flip_mints_and_retains_across_rereads() {
    // 6.05 step 2 leader-row retention and flip: a READY row mints on
    // the first observe (flip) and still mints on a reread (retained,
    // not consumed); a DIRTY row refuses on every reread (live
    // stickiness). Retention is the row's own stability, not a cache.
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (_report, admitted) = harness.route(&mut quiet);
    quiet.classify_ordinary(&admitted).unwrap();
    let (_, _proof) = harness.ingest(quiet, &admitted);
    let publisher = NativePublisher::build();
    let binding = crate::attach::BirthAdmissionBinding::from_admitted(&admitted);
    let sealed = harness.fixture.attachment().generation();
    let (row, control, _) = publisher.publish_stamped(&["0", "0"], sealed);
    let mut first = NativeBirthRows { row, control };
    let evidence = crate::attach::observe_retained_birth(
        &mut first,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("the first observe mints the flip");
    let mut second = NativeBirthRows { row, control };
    let again = crate::attach::observe_retained_birth(
        &mut second,
        harness.fixture.binding(),
        harness.fixture.attachment(),
        &binding,
        BirthKind::ExecMarker,
    )
    .expect("a reread still mints: the row is retained, not consumed");
    assert_eq!(
        evidence.marker_word(),
        again.marker_word(),
        "retention rereads the same flipped word"
    );
    let (dirty_row, dirty_control, _) = publisher.publish_stamped(&["0", "0", "1"], sealed);
    assert_eq!(
        dirty_row.journal_bootstrap,
        p11scope_ebpf_common::journal_marker::MARKER_DIRTY
    );
    for reread in 0..2 {
        let mut rows = NativeBirthRows {
            row: dirty_row,
            control: dirty_control,
        };
        assert_eq!(
            crate::attach::observe_retained_birth(
                &mut rows,
                harness.fixture.binding(),
                harness.fixture.attachment(),
                &binding,
                BirthKind::ExecMarker,
            ),
            Err(crate::attach::BirthObservationRefusal::MarkerNotReady),
            "DIRTY stays refused on reread {reread}"
        );
    }
}

pub(super) fn actual_absence_birth_fixture() {
    use crate::semantics_objects::journal::tests::{NativeBirthRows, NativePublisher};
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut quiet = harness.collect();
    let (quiet_report, admitted) = harness.route(&mut quiet);
    assert!(quiet_report.observations.contains(&ObserveOutcome::New));
    quiet
        .classify_ordinary(&admitted)
        .expect("only real canonical C_GetSessionInfo admission narrows history");
    assert!(
        quiet.classify_ordinary(&admitted).is_err(),
        "classification cannot replay"
    );
    harness.ingest(quiet, &admitted);
    harness.io.local = 2;
    let negative = harness.absence();
    assert!(
        harness
            .adapter
            .quiet_sighting_at(harness.io.current_image, &negative.cut)
    );
    harness.io.local = 3;
    harness.push_create(1);
    let mut raw = harness.collect();
    let (report, admitted) = harness.route(&mut raw);
    let (collection, proof) = harness.ingest(raw, &admitted);
    let publisher = NativePublisher::build();
    let (row, control, _) = publisher.publish(&["0", "0", "0", "0", "1"]);
    let mut rows = NativeBirthRows { row, control };
    let witness = harness.birth(report, &admitted, &proof, Some(negative), &mut rows);
    assert_eq!(
        witness.receipt().birth_cut(),
        1,
        "quiet ordinal <= genuine cut < affecting BEGIN ordinal 2"
    );
    assert_eq!(
        harness.capture.router.instances_minted(),
        2,
        "old quiet incarnation never upgrades"
    );
    assert_eq!(
        harness.seal(
            collection,
            &witness,
            &mut rows,
            &mut crate::semantics_objects::ObjectSemantics::new()
        ),
        1
    );
}

#[test]
fn joint_quiet_classification_rejects_foreign_repeated_and_child_positions() {
    let mut harness = JointBirthHarness::new();
    harness.push_ordinary(ImageIdentity::default());
    let mut first = harness.collect();
    let (_, first_admitted) = harness.route(&mut first);
    // A second real H0 allocator in the same domain restarts at ordinal1;
    // exact allocation provenance still rejects the identical wire bytes.
    let mut foreign_capture = capture(&harness.io);
    let mut foreign_adapter = JournalAdapter::with_ledger(
        crate::semantics_objects::journal::JournalLimits::policy(),
        crate::semantics_objects::journal::StagingLedger::with_resources(harness.pool.reserver()),
    );
    let foreign_events = crate::events::EventsDomain::test_standin(0xb101);
    let foreign_producers =
        crate::attach::SessionDrainProducers::test_pair(harness.io.domain, foreign_events.clone());
    let foreign_ordinary_record = harness.ordinary(ImageIdentity::default(), 0, 0);

    let mut foreign_drain = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(
            [crate::events::record_bytes(&foreign_ordinary_record)],
            1,
        ),
        foreign_events,
    );
    let mut foreign_raw = crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect_bounded_with_adapter(&mut foreign_drain, &harness.rows, 4_096, None, &BirthFault, &foreign_producers, |bytes| harness.pool.reserve(bytes), &mut foreign_adapter).unwrap();
    let mut foreign_report = foreign_capture
        .tick_collected_with(&mut harness.io, &mut foreign_raw)
        .unwrap();
    let call = match foreign_report.take_outcomes().pop().unwrap() {
        TickOutcome::Call(call) => call,
        _ => panic!("call"),
    };
    let foreign_admitted = harness.fixture.admit_collected(call);
    assert_eq!(first_admitted.h0_ordinal(), foreign_admitted.h0_ordinal());
    assert!(first.classify_ordinary(&foreign_admitted).is_err());
    assert!(foreign_raw.classify_ordinary(&first_admitted).is_err());
    first.classify_ordinary(&first_admitted).unwrap();
    harness.ingest(first, &first_admitted);
    let child = ImageIdentity {
        task_cookie: 72,
        exec_id: 0,
    };
    harness.push_ordinary(child);
    let mut second = harness.collect();
    let (_, second_admitted) = harness.route(&mut second);
    assert!(second_admitted.h0_ordinal() > first_admitted.h0_ordinal());
    assert!(
        second.classify_ordinary(&first_admitted).is_err(),
        "consumed same-shaped admission is foreign"
    );
    second.classify_ordinary(&second_admitted).unwrap();
    harness.ingest(second, &second_admitted);
    let cut = harness
        .adapter
        .resolve_birth_cut(
            &harness.drain.consumption_cut().unwrap(),
            &harness.producers,
        )
        .unwrap();
    assert!(
        harness
            .adapter
            .quiet_sighting_at(harness.io.current_image, &cut)
    );
    assert!(
        !harness.adapter.quiet_sighting_at(child, &cut),
        "fork-child sighting always affects"
    );
}

#[test]
fn joint_birth_cut_requires_original_stream_prefix() {
    let mut harness = JointBirthHarness::new();
    let initial = harness.drain.consumption_cut().unwrap();
    let mut raw = harness.collect();
    harness
        .capture
        .tick_collected_with(&mut harness.io, &mut raw)
        .unwrap();
    // Unobserved movement is refused before the next collection consumes.
    harness.push_ordinary(ImageIdentity::default());
    harness.drain.poll(Some(1), |_| ControlFlow::Continue(()));
    let remaining = harness.drain.source().remaining();
    assert!(crate::semantics_objects::journal::joint_driver::RawJointQuantum::collect_bounded_with_adapter(&mut harness.drain, &harness.rows, 4_096, None, &BirthFault, &harness.producers, |bytes| harness.pool.reserve(bytes), &mut harness.adapter).is_err());
    assert_eq!(harness.drain.source().remaining(), remaining);
    let foreign = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records([], 0),
        crate::events::EventsDomain::test_standin(harness.producers.events_id()),
    );
    assert!(
        harness
            .adapter
            .resolve_birth_cut(&foreign.consumption_cut().unwrap(), &harness.producers)
            .is_err()
    );
    assert!(
        harness
            .adapter
            .resolve_birth_cut(&initial, &harness.producers)
            .is_ok(),
        "original boundary itself remains historical, never remapped to later movement"
    );
}

#[test]
fn joint_birth_witness_refuses_replaced_custody_provider_native_and_fence() {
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
    let native = harness.io.domain;
    harness.io.domain = NativeDomainId::mint();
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
    harness.io.domain = native;
    let original_pin = harness.capture.tasks.bindings.get_mut(&71).unwrap().pin.clone();
    harness.capture.tasks.bindings.get_mut(&71).unwrap().pin =
        Arc::new(PidPin::open(original_pin.pid()).unwrap());
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_err(),
        "same PID and scalar identity cannot replace the original Arc"
    );
    harness.capture.tasks.bindings.get_mut(&71).unwrap().pin = original_pin;
    let other = harness.io.watched[1].share();
    let original = std::mem::replace(&mut harness.io.watched[0], other);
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
    harness.io.watched[0] = original;
    let (wrong, control, _) = publisher.publish_stamped(&["0", "0"], closure + 1);
    let mut wrong_rows = NativeBirthRows {
        row: wrong,
        control,
    };
    assert_eq!(
        witness.fresh_evidence_with(
            &mut harness.io,
            &mut wrong_rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding()
        ),
        Err(crate::attach::BirthObservationRefusal::GenerationMismatch)
    );
    // Reads that finished after the scan slice prove the same.
    harness.io.receipt_advance = harness.capture.limits.scan_slice + Duration::from_millis(1);
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_ok(),
        "a late result is kept"
    );
    harness.io.receipt_advance = Duration::ZERO;
    assert!(
        witness
            .fresh_evidence_with(
                &mut harness.io,
                &mut rows,
                &harness.capture,
                harness.fixture.attachment(),
                harness.fixture.binding()
            )
            .is_ok(),
        "a later fresh read retains the original birth, not a renewed New"
    );
    harness.capture.audit_health(
        Health {
            fault: 1,
            sticky: 0,
        },
        &mut TickReport::default(),
    );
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
            .is_err(),
        "an original fence never follows a fault-era move"
    );
}

/// A fault-era move invalidates the retained partition receipt for
/// good: the recheck names the stale witness, not a contended
/// attempt, so delivery falls back promptly instead of retrying a
/// take that can never succeed.
#[test]
fn joint_birth_witness_stale_fence_refuses_witness_stale() {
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
    let fence_before = harness.capture.router.fence();
    harness.capture.audit_health(
        Health {
            fault: 1,
            sticky: 0,
        },
        &mut TickReport::default(),
    );
    harness.io.last_health.fault = 1;
    assert_ne!(
        harness.capture.router.fence(),
        fence_before,
        "precondition: the fault-era move advanced the router fence"
    );
    assert_eq!(
        witness.fresh_evidence_with(
            &mut harness.io,
            &mut rows,
            &harness.capture,
            harness.fixture.attachment(),
            harness.fixture.binding()
        ),
        Err(crate::attach::BirthObservationRefusal::WitnessStale),
        "a stale receipt fence is a definitive negative about the retained witness"
    );
}
