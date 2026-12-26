//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls whose beginning the journal lost. One that may have given a handle to
//! another key ends the history of the old key, wherever the call waits.

use super::*;
use crate::semantics_key_use::FeedMode;

const PID: fn() -> u32 = std::process::id;

/// One process whose first use of a handle has its key.
struct HandleScene {
    machine: MachineScene,
    sequence: u64,
    old_key: u64,
}

impl HandleScene {
    fn new() -> Self {
        let mut machine = MachineScene::with_initial_files_and_functions(
            1,
            &[0],
            &[
                "C_CreateObject",
                "C_SignInit",
                "C_DestroyObject",
                "C_CloseSession",
                "C_CloseAllSessions",
                "C_Finalize",
                "C_Logout",
                "C_WrapKeyAuthenticated",
                "C_Initialize",
                "C_SetAttributeValue",
                "C_OpenSession",
                "C_Login",
                "C_FindObjectsInit",
                "C_FindObjects",
                "C_GenerateKey",
            ],
            true,
        );
        machine.prime(1);
        let mut scene = Self {
            machine,
            sequence: 1,
            old_key: 0,
        };
        scene.known("C_SignInit");
        scene.commit();
        let registry = scene.machine.scene.real.scene.coordinator.registry();
        let rows = registry.keyuse_for_test().aggregates();
        scene.old_key = rows.keys().next().expect("a use with its key").object;
        assert_eq!(scene.uses_of_old_key(), 1);
        scene
    }

    fn encoded(&mut self, name: &str) -> ([u8; 224], [u8; 632]) {
        self.sequence += 1;
        self.machine.scene.encoded(PID(), 0, name, self.sequence)
    }

    fn push(&mut self, bytes: &[u8]) {
        let source = self.machine.scene.drain.source_mut();
        source.push_record(bytes.to_vec());
    }

    fn known(&mut self, name: &str) {
        let (begin, end) = self.encoded(name);
        self.push(&begin);
        self.push(&end);
    }

    /// Only the return of the call was seen.
    fn unknown(&mut self, name: &str) {
        let (_, end) = self.encoded(name);
        self.push(&end[24..392]);
    }

    fn commit(&mut self) {
        self.machine.published();
    }

    fn uses_of_old_key(&self) -> u64 {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let rows = registry.keyuse_for_test().aggregates().iter();
        rows.filter(|(key, _)| key.object == self.old_key)
            .map(|(_, row)| row.started)
            .sum()
    }

    /// Uses told with a key that is not the old one.
    fn uses_of_a_new_key(&self) -> u64 {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let rows = registry.keyuse_for_test().aggregates().iter();
        rows.filter(|(key, _)| key.object != self.old_key)
            .map(|(_, row)| row.started)
            .sum()
    }

    /// The lane of this fixture has no capture of its own, so the request for
    /// a new history is carried to the capture here, as a running lane does.
    fn carry_the_request(&mut self) {
        let real = &mut self.machine.scene.real;
        let asked = real.lane.reseed_rearm_calls_for_test();
        if let Some(image) = asked.last().copied() {
            let capture = &mut real.h0.0.borrow_mut().capture;
            capture.rearm_image_for_reseed(image);
        }
    }

    /// Reads what was pushed, `own` calls of this process, together with a
    /// call of another process that stays unsettled in this batch. The batch
    /// must end, so that the next one can settle that call.
    #[track_caller]
    fn batch_with_an_unsettled_process(&mut self, own: usize) {
        let other = OwnedStoppedChild::new();
        let image = ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        };
        let fixture = &mut self.machine;
        fixture.scene.real.bind(other.id(), image, 0);
        fixture.scene.push(other.id(), 0, "C_SignInit", 1);
        let mut raw = fixture.scene.collect_with_fault(&BirthFault);
        let first = {
            let mut h0 = fixture.scene.real.h0.0.borrow_mut();
            let HeldH0 {
                capture, io, stash, ..
            } = &mut *h0;
            io.script.fail_cookie = Some(image.task_cookie);
            let first = capture.tick_collected_with(io, &mut raw).unwrap();
            assert_eq!(first.calls().count(), own);
            assert!(first.awaiting_floor().is_some());
            io.script.fail_cookie = None;
            let mut rest = capture.tick_collected_with(io, &mut raw).unwrap();
            assert_eq!(rest.calls().count(), 1);
            assert_eq!(stash_refresh_report(stash, &mut rest).1, 0);
            first
        };
        let real = &mut fixture.scene.real;
        let domain = real.lane.domain();
        let first = SemanticBatch::from_tick_report(domain, first, Vec::new(), now_ns()).unwrap();
        let coordinator = &mut real.scene.coordinator;
        coordinator.stage_semantic_batch(first);
        coordinator
            .prepare_staged_semantic_batch(&mut real.lane, None)
            .unwrap();
        let grant = fixture.machine.retained_drain_grant_for_test().unwrap();
        let adapter = coordinator.joint_capture_mut().adapter_mut();
        let ingested = raw
            .ingest(adapter, &fixture.scene.producers, grant)
            .unwrap_or_else(|(_, reason)| panic!("{reason:?}"));
        claim_and_finish(&mut fixture.scene, &ingested);
        let real = &mut fixture.scene.real;
        let coordinator = &mut real.scene.coordinator;
        coordinator
            .commit_batch_with_semantics(false, Some(&mut real.lane))
            .unwrap();
        let attached = fixture.scene.attached.as_ref().unwrap();
        let mut frame = coordinator
            .audit_ingested_quantum(ingested, &fixture.scene.producers, attached, &BirthFault)
            .unwrap_or_else(|(_, reason)| panic!("{reason:?}"));
        let mut ports = coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        assert_eq!(
            frame.defer_pending_h3(&mut ports, &real.lane),
            Ok(QuantumSealProgress::AwaitFutureInput),
            "the next batch may come"
        );
        frame
            .finish_pending_h3(&mut ports, &real.lane)
            .unwrap_or_else(|(_, reason)| panic!("{reason:?}"));
    }

    fn mode(&self) -> FeedMode {
        watchdog_feed_states(&self.machine, 0)[0].1.0
    }

    fn waiting(&self) -> usize {
        watchdog_feed_states(&self.machine, 0)[0].1.1
    }

    fn fences(&self) -> usize {
        let coordinator = &self.machine.scene.real.scene.coordinator;
        let adapter = coordinator.joint_capture().adapter();
        adapter.fallback_fence_count_for_test()
    }

    /// The handle is used in this batch and in the next one.
    fn use_again(&mut self) {
        for _ in 0..2 {
            self.known("C_SignInit");
            self.commit();
        }
    }

    fn end(&self) -> End {
        let lane = &self.machine.scene.real.lane;
        End {
            uses_of_old_key: self.uses_of_old_key(),
            mode: self.mode(),
            fences: self.fences(),
            every_call_counted: self.machine.api_returns_total() == self.sequence,
            asks_for_a_new_one: !lane.reseed_rearm_calls_for_test().is_empty(),
        }
    }
}

/// How the history of the old key stands.
#[derive(Debug, PartialEq, Eq)]
struct End {
    uses_of_old_key: u64,
    mode: FeedMode,
    fences: usize,
    every_call_counted: bool,
    asks_for_a_new_one: bool,
}

/// No use under the old key after the first, and the history is closed once.
const OVER: End = End {
    uses_of_old_key: 1,
    mode: FeedMode::S1Only,
    fences: 1,
    every_call_counted: true,
    asks_for_a_new_one: true,
};

/// The report says which call ended the history, and when.
#[test]
fn the_unknown_call_that_ended_a_history_is_named_with_its_time() {
    use crate::semantics_objects::journal::joint_audit::FALLBACK_FENCED_SUBJECT;
    let mut scene = HandleScene::new();
    let (_, end) = scene.encoded("C_Logout");
    scene.push(&end[24..392]);
    let returned_ns = u64::from_le_bytes(end[24..32].try_into().unwrap());
    scene.use_again();
    let registry = scene.machine.scene.real.scene.coordinator.registry_mut();
    let staged = registry.staged_gaps_for_test().to_vec();
    let gaps: Vec<_> = (registry.gaps().iter().chain(&staged))
        .filter(|gap| gap.subject == FALLBACK_FENCED_SUBJECT)
        .map(|gap| gap.reason.clone())
        .collect();
    let cause = format!(" unknown_call=C_Logout keys_unknown_since_ns={returned_ns}");
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert!(gaps[0].ends_with(&cause), "{gaps:?}");
}

/// Every call of [`FREES_HANDLES`] in a course of events, then two uses.
#[track_caller]
fn assert_all_end_the_history(course: impl Fn(&mut HandleScene, &str)) {
    let ends = FREES_HANDLES.map(|name| {
        let mut scene = Box::new(HandleScene::new());
        course(&mut scene, name);
        scene.use_again();
        (name, scene.end())
    });
    assert_eq!(ends, FREES_HANDLES.map(|name| (name, OVER)));
}

/// Each of them may end the object behind a handle, and its number is free for
/// another key then. A logout ends the private objects of the session.
const FREES_HANDLES: [&str; 5] = [
    "C_DestroyObject",
    "C_CloseSession",
    "C_CloseAllSessions",
    "C_Finalize",
    "C_Logout",
];

/// A call without a model takes the waiting calls out of the queue, and the
/// next use starts tracking again in the same batch.
#[test]
fn an_unknown_call_that_waited_closes_the_old_key() {
    assert_all_end_the_history(|scene, name| {
        scene.unknown(name);
        scene.unknown("C_WrapKeyAuthenticated");
    });
}

/// What the call did to the object behind a handle, or to all of them, stays
/// unknown: a new start of the library, and an attribute that was changed.
#[test]
fn an_unknown_call_that_may_change_an_object_closes_the_old_key() {
    for name in ["C_Initialize", "C_SetAttributeValue"] {
        let mut scene = Box::new(HandleScene::new());
        scene.unknown(name);
        scene.use_again();
        assert_eq!(scene.end(), OVER, "{name}");
    }
}

/// These calls give out handles and take none back.
#[test]
fn a_history_goes_on_after_an_unknown_call_that_frees_no_handle() {
    for name in [
        "C_OpenSession",
        "C_Login",
        "C_FindObjectsInit",
        "C_FindObjects",
        "C_CreateObject",
        "C_GenerateKey",
    ] {
        let mut scene = Box::new(HandleScene::new());
        scene.unknown(name);
        scene.use_again();
        assert_eq!(scene.uses_of_old_key(), 3, "{name}");
        assert_eq!((scene.mode(), scene.fences()), (FeedMode::Joint, 0));
    }
}

/// A program that only goes on with its handle gets a key again: another one,
/// because nobody knows whether the handle still names the old object.
#[test]
fn a_later_use_gets_a_key_again() {
    for name in FREES_HANDLES {
        let mut scene = Box::new(HandleScene::new());
        scene.unknown(name);
        scene.commit();
        assert_eq!(scene.mode(), FeedMode::S1Only, "{name}");
        let passes = (1..=8).find(|_| {
            scene.carry_the_request();
            scene.known("C_SignInit");
            scene.commit();
            scene.uses_of_a_new_key() > 0
        });
        assert!(
            passes.is_some_and(|passes| passes <= 3),
            "{name}: a key again after {passes:?} passes"
        );
        assert_eq!(scene.mode(), FeedMode::Joint, "{name}");
        assert_eq!(scene.uses_of_old_key(), 1, "{name}");
        let told = scene.uses_of_a_new_key();
        scene.known("C_SignInit");
        scene.commit();
        assert_eq!(scene.uses_of_a_new_key(), told + 1, "{name}: and keeps it");
    }
}

/// Another process has a call whose state is not settled yet, so the batch
/// ends without a seal. An unknown call has nothing to check there; it must
/// not hold the batch, or the calls beside it lose their keys.
#[test]
fn an_unknown_call_does_not_hold_a_batch_that_waits_for_another_process() {
    let mut scene = HandleScene::new();
    scene.unknown("C_SignInit");
    scene.known("C_SignInit");
    scene.batch_with_an_unsettled_process(2);
    assert_eq!((scene.mode(), scene.waiting()), (FeedMode::Joint, 2));
}

/// Nor does one that was given up in an earlier batch.
#[test]
fn an_unknown_call_leaves_nothing_behind_that_holds_a_later_batch() {
    let mut scene = HandleScene::new();
    scene.unknown("C_SignInit");
    scene.commit();
    assert_eq!((scene.mode(), scene.waiting()), (FeedMode::Joint, 0));
    let owner = scene.machine.scene.real.scene.coordinator.joint_capture();
    let held = owner.adapter().seal_stage_diagnosis().claims_held;
    assert_eq!(held, 0, "no claim on a beginning that never comes");
    scene.known("C_SignInit");
    scene.batch_with_an_unsettled_process(1);
    assert_eq!((scene.mode(), scene.waiting()), (FeedMode::Joint, 1));
}

/// The same way out of the queue without a doubt: tracking goes on.
#[test]
fn a_known_history_goes_on_after_the_queue_was_given_up() {
    let mut scene = HandleScene::new();
    scene.known("C_SignInit");
    scene.unknown("C_WrapKeyAuthenticated");
    scene.known("C_SignInit");
    scene.commit();
    assert_eq!(scene.uses_of_old_key(), 2);
    assert_eq!(scene.mode(), FeedMode::Joint);
    assert_eq!(scene.fences(), 0);
}

/// The queue was given up before the unknown call, so it never waited.
#[test]
fn an_unknown_call_after_the_queue_was_given_up_closes_the_old_key() {
    assert_all_end_the_history(|scene, name| {
        scene.known("C_SignInit");
        scene.unknown("C_WrapKeyAuthenticated");
        scene.unknown(name);
    });
}

/// A loss drops the calls that wait and leaves the history open.
#[test]
fn an_unknown_destroy_dropped_by_a_loss_closes_the_old_key() {
    use crate::discovery::caller_registry::instance_input::tail_loss_from_negative;
    use crate::inventory_semantics::LaneNegative;
    let mut scene = HandleScene::new();
    let (begin, end) = scene.encoded("C_CreateObject");
    scene.push(&begin);
    scene.known("C_SignInit");
    scene.unknown("C_DestroyObject");
    scene.commit();
    assert_eq!(
        (scene.mode(), scene.waiting()),
        (FeedMode::Joint, 2),
        "both wait behind the running call"
    );
    let real = &mut scene.machine.scene.real;
    let domain = real.lane.domain();
    let registry = real.scene.coordinator.registry_mut();
    let feed = &registry.instance_semantic_edges().next().unwrap().feed;
    let ordinal = feed.staged_head_original().unwrap().0 + 1;
    let loss = tail_loss_from_negative(domain, &LaneNegative::CutBarrier { ordinal });
    registry.note_instance_semantic_loss(loss.unwrap().unwrap());
    scene.push(&end);
    scene.use_again();
    assert_eq!(scene.end(), OVER);
}

/// A break of the journal wipes what it knew of a waiting call. The break ends
/// the history itself, so the call needs no doubt of its own.
#[test]
fn a_known_destroy_wiped_by_a_break_closes_the_old_key() {
    let mut scene = HandleScene::new();
    let (begin, _) = scene.encoded("C_CreateObject");
    scene.push(&begin);
    let sequence = scene.sequence + 1;
    scene.sequence = sequence;
    let machine = &mut scene.machine;
    machine
        .scene
        .push_object(PID(), 0, "C_DestroyObject", sequence);
    scene.commit();
    assert_eq!((scene.mode(), scene.waiting()), (FeedMode::Joint, 1));
    let coordinator = &mut scene.machine.scene.real.scene.coordinator;
    let adapter = coordinator.joint_capture_mut().adapter_mut();
    adapter.break_stream_for_test();
    scene.use_again();
    assert_eq!(scene.uses_of_old_key(), 1, "no later use under the old key");
}

/// The feed of this process: mode, waiting calls, calls reduced with proof.
fn own_feed(fixture: &CanonicalFanoutScene) -> (FeedMode, usize, u64) {
    let registry = fixture.scene.real.scene.coordinator.registry();
    let mut records = registry.instance_semantic_edges();
    let record = records
        .find(|record| record.caller == fixture.births[0].0)
        .expect("this process keeps its feed");
    let feed = &record.feed;
    (feed.mode(), feed.staged_len(), feed.reduced())
}

/// The journal has the beginning of the older call and may still learn its end,
/// so nothing is passed: neither that call nor the known one behind it.
#[test]
fn a_known_call_behind_an_open_one_waits_with_it() {
    let mut fixture = CanonicalFanoutScene::prior_sealed();
    let pid = PID();
    fixture.push_admitted_without_end(pid, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignInit", 3);
    let fault = FrameFault::clean();
    let mut frame = fixture.audited(2, 2, &fault);
    let before = own_feed(&fixture);
    assert_eq!((before.0, before.1), (FeedMode::Joint, 2));
    let h0 = fixture.scene.real.h0.clone();
    let mut takes = NativeFrameBirths {
        h0: &h0,
        attached: &fixture.attached,
        retained: &mut fixture.births,
        seen: Vec::new(),
        unreadable: false,
    };
    let coordinator = &mut fixture.scene.real.scene.coordinator;
    let mut ports = coordinator
        .joint_frame_ports(&fixture.scene.producers)
        .unwrap();
    frame.bind_targets(&ports).unwrap();
    frame.seal_next(&mut ports, &mut takes, &fault).unwrap();
    assert_eq!(
        frame.deliver_next(&mut ports),
        Ok(QuantumSealProgress::LocalPending)
    );
    assert_eq!(own_feed(&fixture), before);
    let registry = fixture.scene.real.scene.coordinator.registry();
    let without_key = registry.calls_without_details_for_test();
    assert!(without_key.is_empty(), "{without_key:?}");
}

/// The capture can no longer prove anything, and one of the calls that wait is
/// one the journal does not have. All of them are counted without their keys.
#[test]
fn an_unknown_call_does_not_stop_the_end_of_the_capture() {
    for refusal in [
        BirthObservationRefusal::AuthorityExhausted,
        BirthObservationRefusal::CoverageFailed,
        BirthObservationRefusal::Stopped,
    ] {
        let mut fixture = CanonicalFanoutScene::prior_sealed();
        let pid = PID();
        fixture.scene.push(pid, 0, "C_SignInit", 2);
        let (_, unknown) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
        let source = fixture.scene.drain.source_mut();
        source.push_record(unknown[24..392].to_vec());
        fixture.scene.push(pid, 0, "C_SignInit", 4);
        let fault = FrameFault::clean();
        let mut frame = fixture.audited(3, 3, &fault);
        assert_eq!(own_feed(&fixture).1, 3);
        let mut takes = FailTakesAlways { refusal };
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        let mut ports = coordinator
            .joint_frame_ports(&fixture.scene.producers)
            .unwrap();
        frame.bind_targets(&ports).unwrap();
        let steps: Vec<_> = (0..16)
            .map(|_| {
                frame.seal_next(&mut ports, &mut takes, &fault)?;
                frame.deliver_next(&mut ports)
            })
            .take_while(|step| *step != Ok(QuantumSealProgress::Complete))
            .collect();
        assert!(steps.len() < 16, "{refusal:?}: {steps:?}");
        let feed = own_feed(&fixture);
        assert_eq!((feed.0, feed.1), (FeedMode::S1Only, 0), "{refusal:?}");
    }
}
